//! Arch backend: declaration from `.SRCINFO` when the recipe
//! carries one, else from the literal PKGBUILD assignments;
//! build delegated to `makepkg` in the prepared root. The
//! `.SRCINFO` reader judges the fields the declaration and
//! plan use and refuses an unknown key, a duplicate scalar,
//! or a value outside the modelled grammar, naming it.
//!
//! `PKGBUILD` is bash and is never evaluated here. OBS
//! rejects dotfile source names, so an OBS arch package
//! carries no `.SRCINFO`: the literal declaration judges the
//! metadata assignments with the dedicated bash parser and
//! refuses a non-literal value, a duplicate, or an
//! assignment outside the modelled top level and package
//! bodies, naming the variable.
//! The one recipe rewrite is the scheduler release stamp: a
//! concrete `<CI_CNT>.<B_CNT>` pkgrel replaces the single
//! literal top-level `pkgrel=` line in a staged copy makepkg
//! reads through `-p`. Stamping is modelled only for the
//! allowlist shape named in `stamp_pkgrel`: a recipe the
//! dedicated bash parser parses without error, built from
//! modelled node kinds, modelled builtins and shell modes,
//! and identifier-validated name positions. Outside that
//! shape stamping refuses naming the construct instead of
//! guessing. The parser never evaluates the recipe. One
//! residual class is modelled by that bound, not judged:
//! arithmetic value evaluation, where a value carried in
//! a variable (`x='pkgrel=2'; ((x))`, and the same value
//! reached through a subscript, a `[[ -eq ]]` operand,
//! `let`, an expansion offset, a declaration, `printf
//! -v`, or `unset` subscript, or `OPTIND` before
//! `getopts`) or computed as command output encoding an
//! assignment (`a[$(printf 'pkgrel\x5b0\x5d=2')]=99`,
//! where only `printf` interprets the format escapes) is
//! arithmetic-evaluated by bash and can reassign pkgrel.
//! Direct arithmetic text in those positions is judged,
//! ANSI-C escapes in it decoded to the characters bash
//! word-expands; a carried or computed value is not,
//! because refusing every arithmetic variable read or
//! command substitution would refuse ordinary recipes.
//! A literal default, alternate, or assign-default word
//! in judged text is judged as the literal value it
//! can carry concatenated with the surrounding text
//! (`${z:-pkg}rel[0]=2`), quoted, ANSI-C, translated,
//! escaped, and nested literal fragments included,
//! because that fragment is neither carried nor
//! computed; a word carrying a carried or computed
//! part, and the fragment an offset, pattern, trim,
//! case-modification, or error word produces from a
//! carried value, stay under the residual. An escaped
//! name or operator fragment and a brace-expansion
//! spelling in judged text refuse the same way: a word
//! position expands them before the arithmetic, an
//! arithmetic position rejects them, and the scan does
//! not split those positions.
//! A glob spelling inside a subscript is not expanded there and assigns
//! nothing, but an unquoted glob pattern in a name position is
//! pathname-expanded before the builtin sees it: a dynamic target,
//! unset name, or declaration name word whose pattern can match
//! `pkgrel` or a judged special name (`printf -v pkgre[l] 2` with a
//! `pkgrel` file present, attached-option and char-class spellings
//! included — equivalence, collating, and POSIX classes among
//! them, an unrecognized POSIX class name matching nothing so
//! its negation matches, and a multi-character or empty
//! equivalence or collating class, a non-ASCII equivalence
//! class, and a range with a non-ASCII or collating bound
//! refusing fail-closed — judged as the union of exact matching
//! (`nocaseglob` off in the C locale, where a negated class
//! naming the other case matches and an equivalence class
//! matches only its own character) and case-insensitive
//! matching (`nocaseglob` on, an equivalence class matching
//! its case equivalents in a non-C locale), POSIX classes
//! exact in both) refuses, while a quoted or escaped bracket
//! names the element, a pattern that cannot match in either
//! mode (`pkgre[x]`, `pkgre[!l]`, `pkgre[[.].]]`, `other[0]`)
//! stays modelled, a declaration name word the parser
//! cannot parse (`declare pkgre[[.].]]`) refusing under the
//! parse bound, and an assignment-like declaration or nameref
//! value word is not pathname-expanded. An option word in `printf`, `wait`, `jobs`, or `test` whose pattern
//! can match the assigning option form (`printf [-]vpkgrel 2`, `wait
//! [-]ppkgrel`, `jobs [-]x`, `test [-]v`) refuses the same way, because
//! bash pathname-expands it before the builtin parses its options. Bash
//! brace-expands a judged builtin's argument list before pathname
//! expansion and option parsing, so the argument sequence is judged
//! after brace expansion (`printf {-v,pkgrel} 2`, `read -p
//! {prompt,pkgrel}`, `mapfile -d {x,pkgrel}`, `wait {-p,pkgrel}`, `jobs
//! {-x,printf,-v,pkgrel,2}`, and `test {-v,a[pkgrel=2]}` refuse; a
//! brace argument that cannot reach an assigning form, `printf {%s,x}
//! hi` or `read -p {prompt,x}`, stays modelled). An ANSI-C,
//! translated, or literal default, alternate, or
//! assign-default part merged into a brace or glob word is
//! literal deterministic text, not a carried value, so the
//! merged word is judged on its brace and pathname expansion
//! the same way (`read -p $''{prompt,pkgrel}`,
//! `read -p ${z:-}{prompt,pkgrel}`,
//! `printf $''{-v,pkgrel} 2`, `test $''{-v,a[pkgrel=2]}`,
//! `test ${z:-}{-v,a[pkgrel=2]}`, `read -p $''[a-z]* x`,
//! `read -p ${z:-p}[a-z]* x`, and `printf $''[-]v pkgrel 2`
//! refuse; `echo $''{pkgrel=2,x}`,
//! `echo ${z:-}{pkgrel=2,x}`, and a
//! `printf -- $''{-v,pkgrel} 2` format assign nothing and
//! stay modelled).
//! Bash brace-expands before parameter expansion, but
//! then word-splits the concatenated result of every
//! part of a word on IFS and pathname-expands it, so a
//! literal default, alternate, or assign-default word
//! in a consumed option-argument, `getopts` optstring,
//! or `test` position is judged on one joined skeleton
//! over all its literal fragments plus the literal,
//! quoted, ANSI-C, and translated parts between and
//! around them: unquoted IFS whitespace or a glob
//! metacharacter in a fragment value, a glob
//! metacharacter in literal text joined to a fragment
//! value, or an assigning shape a non-default IFS
//! could isolate across a part boundary (`pkgrel`, a
//! judged special, or `-C` in a consumed position;
//! `-v`, `-a`, or `-o` in a `test` position) refuses
//! fail-closed (`read -p ${z:-*} x`,
//! `read -p ${z:-prompt,}${w:-pkgrel}`,
//! `read -p ${z:-prompt,}pkgrel`,
//! `mapfile -c 1 -d ${z:-x,}${w:--C} typeset`,
//! `getopts ${z:-a,}${w:-pkgrel} x -a`,
//! `test x = ${z:-x,}${w:--a} -v a[pkgrel=2]`); a
//! quoted fragment, quoted, escaped, or ANSI-C text, a
//! literal separator outside a fragment value, and a
//! plain multi-fragment word (`read -p
//! ${z:-pro}${w:-mpt} x`) stay modelled, as do `echo`
//! and `printf --` fragment values and carried or
//! computed values under the residual.
//! A brace expansion past the scan's word or depth bound refuses
//! fail-closed in every judged position, consumed option-argument,
//! `getopts` optstring, and `test` operator and operand included,
//! because the expanded sequence is literal text the scan cannot
//! judge whole; only a position whose expanded words assign
//! nothing, `echo` arguments or a `printf --` format, models it.
//! A glob pattern expands to one word per matching filename, so a pattern in an
//! option, operator, consumed option-argument, `getopts` optstring, or
//! shell-mode position that can match the assigning form and shift a
//! judged name into the following position or supply the following
//! words itself (`read -p [a-z]* x`, `mapfile -d [a-z]* x`, `test
//! [-a]*`, `printf *`, `jobs *`, `set *o posix`, `shopt *s lastpipe`)
//! refuses, with the `wait` cluster judged against its `-[nf]*p`
//! grammar and the `jobs` cluster against its known-option
//! grammar with `x` anywhere in the cluster.
//! Supply and shift are judged by word shape, not by a list of
//! assigning names: a `jobs` pattern that can match the `-x`
//! cluster and a command word, a `mapfile` consumed pattern that
//! can match `-C` with any identifier callback word after it or
//! supplied by the same expansion, and a `read` consumed or
//! `printf` separate-option pattern that can match an assigning
//! element form refuse the same way.
//! A pattern that cannot match the assigning form or matches
//! exactly one filename stays modelled, and a pattern
//! matching exactly one filename in a sequence position is
//! judged as the one word it expands to there: a `test`
//! conjunction pattern (`test x = x [-]a [-]v
//! a[pkgrel=2]`, the operator in any spelling) puts the
//! next word in operator position, a pattern that can
//! supply the conjunction and `-v` judges the following
//! operand (`test x = x [-][av] a[pkgrel=2]`), and a
//! modelled-cluster pattern in `wait`, `jobs`, `set`, `shopt`,
//! `read`, or `mapfile`, or a modelled prefix pattern in `command`,
//! `builtin`, or `time`, in any spelling including one the parser
//! splits into adjacent argument nodes (`wait [\-]n -p pkgrel`, `jobs
//! [\-]xl printf -v pkgrel 2`, `set [\+]e -o posix`, `shopt [\-]s
//! extglob lastpipe`, `read [\-]a pkgrel`, `command [\-]p set -o
//! posix`) keeps option parsing and its state alive for the following
//! words, so the sequence refuses where the expanded words assign and
//! stays modelled where they assign nothing (`test x = x [-]a [-]v
//! pkgrel`, `wait [\-]n %1`, `set [\+]e`, `command [\-]p set -o
//! pipefail`). `PS4` is
//! prompt-expanded for every modelled xtrace line, so a literal value assigned to it is judged as prompt-
//! expansion text and an expansion there assigning `pkgrel` refuses;
//! `PS0`, `PS1`, `PS2`, `PS3`, `PROMPT_COMMAND`, `TIMEFORMAT`,
//! `BASH_ENV`, `ENV`, and a `read -p` prompt assign nothing in a non-
//! interactive recipe and stay modelled. `RANDOM`, `SRANDOM`,
//! `HISTCMD`, and `OPTIND` carry an implicit integer attribute, so a
//! literal value assigned to one is judged as arithmetic text and an
//! assignment spelling there refuses, ordinary seeding (`RANDOM=1`,
//! `OPTIND=1`) staying modelled; the other special names (`SECONDS`,
//! `LINENO`, `COLUMNS`, `LINES`, `HISTSIZE`, `HISTFILESIZE`,
//! `MAILCHECK`, `TMOUT`, `OPTERR`, `SHLVL`, the `COMP_*`, array, and
//! readonly specials) assign nothing through that path. A dynamic
//! target, nameref target, loop variable, or fd allocation naming `PS4`
//! or an integer special refuses outright, because its value source is
//! not a literal assignment word the scan judges. The scan does not
//! track whether xtrace is later enabled, a promptvars or noglob mode,
//! an `unset`, a `declare +i`, or a local shadow of a judged special,
//! so a direct literal assignment spelling there refuses in those
//! shapes too; a carried or computed value assigned to a judged special
//! stays under the named residual.
//! The exact stamped artifact spec is the backstop for
//! that residual: collection fails
//! rather than shipping a wrong pkgrel. Expansion
//! pattern, trim, case-modification, and error-word
//! literal text assigns nothing and stays modelled,
//! while a nested expansion there is evaluated to build
//! the pattern and is judged on its evaluated parts. A
//! comment, heredoc, or case construct inside a command
//! substitution in judged arithmetic text or in one of
//! those pattern parts is outside the span lexer's bound
//! and refuses, whatever delimiter spelling the heredoc
//! carries; the same constructs in a plain command
//! substitution are the parser's nodes and stay modelled,
//! as do a herestring and a shift inside an arithmetic
//! expansion or command in such a substitution, while a
//! shift spelled at shell level there refuses
//! heredoc-shaped. A subscript is judged on its full
//! source text split at the matching close bracket, not
//! the parser's index node, which truncates a nested
//! subscript assignment at the nested close bracket, so
//! a herestring-bearing command substitution in a
//! subscript is judged on the assignment operator after
//! the nested subscript in every subscript position. A
//! `#` directly against a herestring operator in judged
//! text is scanned as the herestring word's text and
//! stays modelled; a spaced `#` there is a comment and
//! refuses. An escaped bracket in judged arithmetic
//! text (`a[pkgrel\[0\]=2]=99`) is normalised to the
//! bracket bash arithmetic-evaluates before judgement,
//! in every judged position, pattern literal text
//! excepted. A continuation in judged arithmetic text
//! is removed entirely, joining the surrounding text
//! as bash joins it, inside a quoted string or
//! substitution span included. An array element
//! subscript is judged from the array literal's source
//! text, so a backquote or whitespace inside the
//! subscript does not fragment the element the parser
//! surfaces, and an element after a continuation is
//! judged as the element bash evaluates. Words a
//! redirect interleaves into a command are judged as
//! that command's words in source order, declaration
//! and builtin arguments included. An assignment word
//! after the `time` keyword, redirect-interleaved or
//! with a quoted value or subscript part, is judged
//! on its subscript the same way a declaration
//! assignment word is, unless a command follows it and
//! it is only that command's environment prefix; a
//! wholly quoted or escaped assignment-shaped word
//! there is a command name and stays modelled. A valid
//! indirect read in a pattern part, the indirect-prefix
//! and special-name forms included, stays modelled; an
//! indirect form bash rejects
//! outright there refuses.
//! Provider-owns-root delegates to devtools instead:
//! `mkarchroot` creates the pristine chroot under the layout
//! build directory and `makechrootpkg -c` builds in a clean
//! copy of it, resolving dependencies with pacman from the
//! host repositories; the release stamp, which stages a
//! rewritten recipe copy engine-side, refuses in that mode.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use std::str::FromStr;

use std::collections::BTreeMap;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Claimed, ConfigFile, Declaration, Dependency, Input,
    InputSource, Output, PlanContext, RecipeBackend, StagingEntry, StagingSource, inside_sources,
    recipe_inside_sources, staged_dependencies, validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use buildcrab_core::runner::{PosixPath, RunAs, StepText};

use super::{
    ZeroEpoch, check_unique, provider_declaration_check, provider_dirs_step,
    provider_local_packages, provider_mode_requested, provider_plan, provider_root_arg,
    provider_spec, read_recipe, recipe_path, release_template_matches, reproducible_step_env,
    staged_recipe_dir, validate_bare_filename, validate_declared_source_url,
    validate_distro_settings, validate_recipe_name, validate_request, workdir,
};

/// Staged name of the release-stamped recipe copy beside the
/// staged `PKGBUILD`; makepkg reads it through `-p`, which
/// requires the build script in the directory makepkg is
/// called from. The engine refuses a config destination that
/// would overwrite a staged source file, so a source tree
/// already carrying this name refuses instead of being
/// silently replaced.
const STAMPED_RECIPE: &str = "PKGBUILD.buildcrab-stamped";

/// The Arch backend.
#[derive(Debug, Default)]
pub struct ArchBackend;

impl ArchBackend {
    pub fn new() -> Self {
        Self
    }
}

/// The PACKAGER identity rendered into TOPDIR/makepkg.conf:
/// the distro `packager` setting when one travels, else the
/// buildcrab default. One plain value only: it is rendered
/// inside double quotes in a shell-sourced config, so a
/// control character, quote, backslash, `$`, or backtick
/// refuses. Shared by init validation and planning, so a
/// value the plan would refuse refuses at init, before a
/// root is adopted, laid out, or marked.
fn validated_packager(request: &BuildRequest) -> Result<String, BackendError> {
    match request.distro().settings().get("packager") {
        None => Ok(buildcrab_core::reproducible::CANONICAL_PACKAGER.to_owned()),
        Some(values) => match values.as_slice() {
            [value]
                if !value.is_empty()
                    && !value.chars().any(|c| {
                        c.is_control() || c == '"' || c == '\\' || c == '$' || c == '`'
                    }) =>
            {
                Ok(value.clone())
            }
            _ => Err(BackendError::Unsupported(
                "distro setting \"packager\" must carry exactly \
                 one plain value"
                    .into(),
            )),
        },
    }
}

/// The effective pkgrel stamp: the request release, judged
/// against the distro `release` setting when one travels.
/// A buildconfig Release template (`<CI_CNT>.<B_CNT>`) is
/// the stamp opt-in stock honours: the concrete request
/// release must match it, never stamped as the template. A
/// concrete setting stamps itself and must agree with a
/// request release beside it. No setting: the request
/// release alone stamps, the JSON-surface contract.
fn effective_release_stamp(request: &BuildRequest) -> Result<Option<PackageRelease>, BackendError> {
    validate_distro_settings(request, &["release", "packager"])?;
    let Some(values) = request.distro().settings().get("release") else {
        return validate_release_stamp(request.release());
    };
    let [setting] = values.as_slice() else {
        return Err(BackendError::Unsupported(
            "distro setting \"release\" must carry exactly one value".into(),
        ));
    };
    if setting.contains('<') {
        return match request.release() {
            Some(release) if release_template_matches(setting, release) => {
                validate_release_stamp(Some(release))
            }
            Some(_) => Err(BackendError::Unsupported(
                "request release does not match the distro release \
                 template; refusing"
                    .into(),
            )),
            None => Err(BackendError::Unsupported(
                "distro release is a template needing the \
                 scheduler-substituted concrete release; refusing"
                    .into(),
            )),
        };
    }
    if let Some(release) = request.release()
        && setting != release
    {
        return Err(BackendError::Unsupported(
            "distro release setting conflicts with the request release".into(),
        ));
    }
    validate_release_stamp(Some(setting))
}

/// The target architecture token, judged the same way for
/// declaration and for the build command: lowercase ASCII
/// alphanumeric and underscore, never `any` (the recipe
/// arch wildcard, not a target).
fn parse_arch(request: &BuildRequest) -> Result<(), BackendError> {
    validate_request(request)?;
    if !valid_arch_token(request.arch()) {
        return Err(BackendError::Unsupported(
            "invalid Arch architecture".into(),
        ));
    }
    Ok(())
}

fn valid_arch_token(arch: &str) -> bool {
    arch != "any"
        && !arch.is_empty()
        && arch
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// A pkgrel: a decimal major with an optional decimal
/// minor (`1`, `1.2`). Canonical spelling is judged by the
/// caller comparing the rendered form with the literal, so
/// a leading-zero spelling refuses there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PackageRelease {
    major: u64,
    minor: Option<u64>,
}

impl FromStr for PackageRelease {
    type Err = ();
    fn from_str(text: &str) -> Result<Self, ()> {
        let (major, minor) = match text.split_once('.') {
            Some((major, minor)) => (major, Some(minor)),
            None => (text, None),
        };
        let parse = |part: &str| -> Result<u64, ()> {
            if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
                return Err(());
            }
            part.parse().map_err(|_| ())
        };
        Ok(PackageRelease {
            major: parse(major)?,
            minor: minor.map(parse).transpose()?,
        })
    }
}

impl std::fmt::Display for PackageRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.major)?;
        if let Some(minor) = self.minor {
            write!(f, ".{minor}")?;
        }
        Ok(())
    }
}

/// A package name: ASCII alphanumeric plus `-._@+`, never
/// starting with `-` or `.`.
fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '.'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '@' | '+'))
}

/// A dependency relation: a package name with an optional
/// version requirement (`name>=1.0`, `name=2:1.0-1`). The
/// version token is judged narrowly: ASCII alphanumeric
/// plus `._+~:-`, starting and ending alphanumeric, one
/// epoch colon at most. Anything else refuses rather than
/// guessing at a relation makepkg would read differently.
fn valid_package_relation(relation: &str) -> bool {
    let (name, requirement) = match relation.find(['<', '>', '=']) {
        Some(index) => (&relation[..index], Some(&relation[index..])),
        None => (relation, None),
    };
    if !valid_package_name(name) {
        return false;
    }
    let Some(requirement) = requirement else {
        return true;
    };
    let version = ["<=", ">=", "<", ">", "="]
        .iter()
        .find_map(|op| requirement.strip_prefix(op));
    let Some(version) = version else {
        return false;
    };
    !version.is_empty()
        && version.matches(':').count() <= 1
        && version
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && version
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | ':' | '-'))
}

/// The scheduler release stamp as a pkgrel: the concrete
/// `<CI_CNT>.<B_CNT>` form OBS substitutes from its release
/// template, judged by the `PackageRelease` parser. A
/// stamp without the minor counter, a non-canonical spelling
/// (`06.1`), or anything the parser refuses is not a stamp
/// this backend applies; it refuses naming the field rather
/// than passing an unvalidated value into the recipe.
fn validate_release_stamp(release: Option<&str>) -> Result<Option<PackageRelease>, BackendError> {
    let Some(release) = release else {
        return Ok(None);
    };
    let stamp = PackageRelease::from_str(release)
        .ok()
        .filter(|stamp| stamp.minor.is_some() && stamp.to_string() == release);
    match stamp {
        Some(stamp) => Ok(Some(stamp)),
        None => Err(BackendError::Unsupported(format!(
            "release {release:?} is not a concrete <CI_CNT>.<B_CNT> pkgrel stamp"
        ))),
    }
}

/// A lexical span inside judged arithmetic text: a
/// parameter, command, arithmetic, or process
/// substitution, an old-style arithmetic expansion, or a
/// quoted string. Brackets, braces, and parentheses
/// inside a span are that span's own text (a pattern, a
/// command, a string), not the nesting of the text
/// around it, so every counting or splitting scan over
/// arithmetic text skips spans whole.
#[derive(Clone, Copy, PartialEq)]
enum SpanKind {
    Brace,
    Paren,
    Bracket,
    SingleQuote,
    DoubleQuote,
    Backquote,
    AnsiCQuote,
}

/// The span opening at byte `index`, with its opener
/// length, when one opens there. Inside a double-quoted
/// span only the substitutions and the backquote form
/// open a nested span; a single quote or a process
/// substitution spelling there is literal text.
fn span_opener(text: &str, index: usize, in_double_quote: bool) -> Option<(SpanKind, usize)> {
    let bytes = text.as_bytes();
    match bytes.get(index) {
        Some(b'\'') if !in_double_quote => Some((SpanKind::SingleQuote, 1)),
        Some(b'"') if !in_double_quote => Some((SpanKind::DoubleQuote, 1)),
        Some(b'`') => Some((SpanKind::Backquote, 1)),
        Some(b'$') => match bytes.get(index + 1) {
            Some(b'{') => Some((SpanKind::Brace, 2)),
            Some(b'(') => Some((SpanKind::Paren, 2)),
            Some(b'[') => Some((SpanKind::Bracket, 2)),
            Some(b'\'') if !in_double_quote => Some((SpanKind::AnsiCQuote, 2)),
            Some(b'"') if !in_double_quote => Some((SpanKind::DoubleQuote, 2)),
            _ => None,
        },
        Some(b'<' | b'>') if !in_double_quote && bytes.get(index + 1) == Some(&b'(') => {
            Some((SpanKind::Paren, 2))
        }
        _ => None,
    }
}

/// The byte index just past the span opening at `start`,
/// or `None` when it does not close. Nested spans and
/// quotes are matched with an explicit stack, so nesting
/// depth is bounded by the text, not the call stack. A
/// plain `{` inside a parameter expansion does not nest
/// (the first unmatched `}` closes it, as in bash), a
/// plain `(` or `[` nests inside a parenthesis or
/// old-style arithmetic span, and an escaped character
/// is never a delimiter.
fn span_end(text: &str, start: usize) -> Option<usize> {
    let (kind, opener) = span_opener(text, start, false)?;
    let bytes = text.as_bytes();
    let mut stack = vec![kind];
    let mut index = start + opener;
    while index < bytes.len() {
        let kind = *stack.last()?;
        let byte = bytes[index];
        match kind {
            SpanKind::SingleQuote => {
                index += 1;
                if byte == b'\'' {
                    stack.pop();
                    if stack.is_empty() {
                        return Some(index);
                    }
                }
            }
            SpanKind::AnsiCQuote => {
                if byte == b'\\' {
                    index += 2;
                } else {
                    index += 1;
                    if byte == b'\'' {
                        stack.pop();
                        if stack.is_empty() {
                            return Some(index);
                        }
                    }
                }
            }
            SpanKind::Backquote => {
                if byte == b'\\' && matches!(bytes.get(index + 1), Some(b'$' | b'`' | b'\\')) {
                    index += 2;
                } else {
                    index += 1;
                    if byte == b'`' {
                        stack.pop();
                        if stack.is_empty() {
                            return Some(index);
                        }
                    }
                }
            }
            SpanKind::DoubleQuote => {
                if byte == b'\\' {
                    index += 2;
                } else if byte == b'"' {
                    index += 1;
                    stack.pop();
                    if stack.is_empty() {
                        return Some(index);
                    }
                } else if let Some((nested, opener)) = span_opener(text, index, true) {
                    stack.push(nested);
                    index += opener;
                } else {
                    index += 1;
                }
            }
            SpanKind::Brace | SpanKind::Paren | SpanKind::Bracket => {
                if byte == b'\\' {
                    index += 2;
                } else if let Some((nested, opener)) = span_opener(text, index, false) {
                    stack.push(nested);
                    index += opener;
                } else if matches!(
                    (kind, byte),
                    (SpanKind::Brace, b'}') | (SpanKind::Paren, b')') | (SpanKind::Bracket, b']')
                ) {
                    index += 1;
                    stack.pop();
                    if stack.is_empty() {
                        return Some(index);
                    }
                } else if matches!(
                    (kind, byte),
                    (SpanKind::Paren, b'(') | (SpanKind::Bracket, b'[')
                ) {
                    stack.push(kind);
                    index += 1;
                } else {
                    index += 1;
                }
            }
        }
    }
    None
}

/// Split a subscript body at its matching close bracket,
/// nesting counted: `rest` is the text after the opening
/// `[`, and the split is the subscript text and the tail
/// after the matching `]`. A nested subscript
/// (`pkgrel[b[0]]=2`) closes at the second `]`, not the
/// first, so the operator after the whole subscript is
/// the one judged. A bracket inside a span
/// (`pkgrel[${y/]/z}]=2`, `pkgrel[$(echo ])]=2`) is
/// pattern or command text and does not count. No
/// matching close is `None`.
fn split_subscript(rest: &str) -> Option<(&str, &str)> {
    let bytes = rest.as_bytes();
    let mut depth = 1usize;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'[' => {
                depth += 1;
                index += 1;
            }
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&rest[..index], &rest[index + 1..]));
                }
                index += 1;
            }
            _ => {
                if span_opener(rest, index, false).is_some() {
                    index = span_end(rest, index)?;
                } else {
                    index += 1;
                }
            }
        }
    }
    None
}

/// The role a part of an expansion plays when bash
/// evaluates it. An arithmetic part's literal text is
/// arithmetic-evaluated, directly or as the value string
/// an expansion carries into judged arithmetic text. A
/// pattern part (pattern,
/// trim, case-modification, or error word) only matches
/// or reports: its literal text assigns nothing, while a
/// nested expansion inside it is still evaluated to build
/// the pattern. Judgement follows the role uniformly at
/// every nesting level, so a nested subscript, offset, or
/// arithmetic expansion inside a pattern is judged the
/// same way as one in a default or replacement word.
#[derive(Clone, Copy, PartialEq)]
enum TextRole {
    Arithmetic,
    Pattern,
}

/// The operator part of a parameter expansion, by the
/// role its word plays.
#[derive(Clone, Copy, PartialEq)]
enum ExpansionOperator {
    None,
    /// `/` or `//`: a pattern and an optional replacement.
    Pattern,
    /// `#`, `##`, `%`, or `%%`: a trim pattern.
    Trim,
    /// `^`, `^^`, `,`, or `,,`: a case-modification pattern.
    CaseMod,
    /// `?` or `:?`: an error word.
    Error,
    /// `-`, `:-`, `+`, or `:+`: a default or alternate word.
    Word,
    /// `=` or `:=`: an assign-default word.
    Assign,
    /// `:`: a substring offset and length.
    Offset,
    /// `@`: a transformation operator letter.
    At,
    /// `*` or `@` after an indirect name with no
    /// subscript (`${!pre*}`, `${!pre@}`): an
    /// indirect-prefix read of the names matching the
    /// prefix. It carries no word part.
    IndirectPrefix,
}

/// The parts of the parameter expansion spanning a byte
/// range, as ranges into the same text.
struct ExpansionParts {
    indirect: bool,
    /// A `#` length marker after the indirect marker or
    /// before the name (`${!#pre*}`, `${#name}`).
    length: bool,
    name: (usize, usize),
    subscript: Option<(usize, usize)>,
    operator: ExpansionOperator,
    operator_range: (usize, usize),
    part: Option<(usize, usize)>,
    replacement: Option<(usize, usize)>,
}

/// Parse the parameter expansion spanning `start..end`
/// (`${...}`) into its name, subscript, operator, and
/// word parts. The name and subscript parsing mirrors
/// `check_expansion`. A subscript or pattern the span
/// lexer cannot match is `None`; callers fail closed on
/// it rather than guessing where the part ends.
fn parse_parameter_expansion(text: &str, start: usize, end: usize) -> Option<ExpansionParts> {
    let bytes = text.as_bytes();
    let inner_end = end - 1;
    let mut pos = start + 2;
    let indirect = bytes.get(pos) == Some(&b'!');
    if indirect {
        pos += 1;
    }
    let length = bytes.get(pos) == Some(&b'#')
        && bytes
            .get(pos + 1)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'*'));
    if bytes.get(pos) == Some(&b'#')
        && bytes
            .get(pos + 1)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'*'))
    {
        pos += 1;
    }
    let name_start = pos;
    while pos < inner_end && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
        pos += 1;
    }
    if pos == name_start && pos < inner_end {
        pos += text[pos..inner_end]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
    }
    let name = (name_start, pos);
    let mut subscript = None;
    if bytes.get(pos) == Some(&b'[') {
        let (index, tail) = split_subscript(&text[pos + 1..inner_end])?;
        subscript = Some((pos + 1, pos + 1 + index.len()));
        pos = inner_end - tail.len();
    }
    let rest = &text[pos..inner_end];
    let (operator, operator_len) = if indirect && subscript.is_none() && matches!(rest, "*" | "@") {
        (ExpansionOperator::IndirectPrefix, 1)
    } else if rest.starts_with("//") {
        (ExpansionOperator::Pattern, 2)
    } else if rest.starts_with('/') {
        (ExpansionOperator::Pattern, 1)
    } else if rest.starts_with("##") || rest.starts_with("%%") {
        (ExpansionOperator::Trim, 2)
    } else if rest.starts_with("^^") || rest.starts_with(",,") {
        (ExpansionOperator::CaseMod, 2)
    } else if rest.starts_with(":?") {
        (ExpansionOperator::Error, 2)
    } else if rest.starts_with(":-") || rest.starts_with(":+") {
        (ExpansionOperator::Word, 2)
    } else if rest.starts_with(":=") {
        (ExpansionOperator::Assign, 2)
    } else if rest.starts_with(['#', '%']) {
        (ExpansionOperator::Trim, 1)
    } else if rest.starts_with(['^', ',']) {
        (ExpansionOperator::CaseMod, 1)
    } else if rest.starts_with('?') {
        (ExpansionOperator::Error, 1)
    } else if rest.starts_with(['-', '+']) {
        (ExpansionOperator::Word, 1)
    } else if rest.starts_with('=') {
        (ExpansionOperator::Assign, 1)
    } else if rest.starts_with(':') {
        (ExpansionOperator::Offset, 1)
    } else if rest.starts_with('@') {
        (ExpansionOperator::At, 1)
    } else if rest.is_empty() {
        (ExpansionOperator::None, 0)
    } else {
        return None;
    };
    let part_start = pos + operator_len;
    let mut part = None;
    let mut replacement = None;
    if operator == ExpansionOperator::Pattern {
        // The first unescaped slash outside a nested span
        // or quote ends the pattern; the replacement word
        // after it carries a value.
        let mut index = part_start;
        while index < inner_end {
            if bytes[index] == b'\\' {
                index += 2;
            } else if bytes[index] == b'/' {
                break;
            } else if span_opener(text, index, false).is_some() {
                index = span_end(text, index).filter(|nested_end| *nested_end <= inner_end)?;
            } else {
                index += 1;
            }
        }
        part = Some((part_start, index));
        if index < inner_end {
            replacement = Some((index + 1, inner_end));
        }
    } else if !matches!(
        operator,
        ExpansionOperator::None | ExpansionOperator::IndirectPrefix
    ) {
        part = Some((part_start, inner_end));
    }
    Some(ExpansionParts {
        indirect,
        length,
        name,
        subscript,
        operator,
        operator_range: (pos, part_start),
        part,
        replacement,
    })
}

/// Whether the parenthesis span at `index` is an
/// arithmetic expansion (`$((...))`) rather than a
/// command or process substitution. Bash reads `$((` as
/// arithmetic first, so the interior is arithmetic text.
fn is_arithmetic_paren(text: &str, index: usize) -> bool {
    text[index..].starts_with("$((")
}

/// `text` with pattern literal text masked to spaces,
/// byte for byte: the pattern, trim, case-modification,
/// and error-word parts of every parameter expansion,
/// at every nesting level. That literal text only ever
/// matches or reports, so an assignment spelling inside
/// it (`${y/pkgrel=2/z}`, `${y#pkgrel=2}`) assigns
/// nothing. A nested expansion inside a pattern is
/// evaluated to build the pattern, so its evaluated
/// parts (a subscript, an offset, an arithmetic
/// expansion, a nested pattern recursively) stay judged,
/// while its own value literal (`${y/${q:-pkgrel=2}/w}`)
/// is pattern text and masks the same way. The
/// subscript, the offset and length, and the default,
/// assign, alternate, and replacement words carry a
/// value into the arithmetic and stay judged, as does
/// command substitution text, whose output does the
/// same.
fn mask_expansion_patterns(text: &str) -> String {
    let mut masked = text.as_bytes().to_vec();
    mask_patterns_in(text, 0, text.len(), &mut masked, 0, TextRole::Arithmetic);
    String::from_utf8(masked).unwrap_or_else(|_| text.to_owned())
}

fn mask_patterns_in(
    text: &str,
    start: usize,
    end: usize,
    masked: &mut [u8],
    depth: usize,
    role: TextRole,
) {
    if depth > 256 {
        return;
    }
    let bytes = text.as_bytes();
    let mut index = start;
    while index < end {
        if bytes[index] == b'\\' {
            let char_len = text[index + 1..end]
                .chars()
                .next()
                .map_or(0, char::len_utf8);
            if role == TextRole::Pattern {
                masked[index..(index + 1 + char_len).min(end)].fill(b' ');
            }
            index += 1 + char_len.max(1);
            continue;
        }
        let Some((kind, opener)) = span_opener(text, index, false) else {
            let char_len = text[index..end].chars().next().map_or(1, char::len_utf8);
            if role == TextRole::Pattern {
                masked[index..index + char_len].fill(b' ');
            }
            index += char_len;
            continue;
        };
        let Some(span_end) = span_end(text, index).filter(|span_end| *span_end <= end) else {
            return;
        };
        match kind {
            SpanKind::Brace => {
                mask_parameter_expansion(text, index, span_end, masked, depth, role);
            }
            SpanKind::SingleQuote | SpanKind::AnsiCQuote => {
                if role == TextRole::Pattern {
                    masked[index..span_end].fill(b' ');
                }
            }
            SpanKind::DoubleQuote => {
                if role == TextRole::Pattern {
                    masked[index..index + opener].fill(b' ');
                    masked[span_end - 1..span_end].fill(b' ');
                }
                mask_patterns_in(text, index + opener, span_end - 1, masked, depth + 1, role);
            }
            SpanKind::Backquote => {
                if role == TextRole::Pattern {
                    masked[index..span_end].fill(b' ');
                } else {
                    mask_patterns_in(
                        text,
                        index + opener,
                        span_end - 1,
                        masked,
                        depth + 1,
                        TextRole::Arithmetic,
                    );
                }
            }
            SpanKind::Paren => {
                if is_arithmetic_paren(text, index) {
                    mask_patterns_in(
                        text,
                        index + opener,
                        span_end - 1,
                        masked,
                        depth + 1,
                        TextRole::Arithmetic,
                    );
                } else if role == TextRole::Pattern {
                    // A command or process substitution
                    // inside a pattern runs in a subshell;
                    // its output is pattern text.
                    masked[index..span_end].fill(b' ');
                } else {
                    mask_patterns_in(
                        text,
                        index + opener,
                        span_end - 1,
                        masked,
                        depth + 1,
                        TextRole::Arithmetic,
                    );
                }
            }
            SpanKind::Bracket => {
                mask_patterns_in(
                    text,
                    index + opener,
                    span_end - 1,
                    masked,
                    depth + 1,
                    TextRole::Arithmetic,
                );
            }
        }
        index = span_end;
    }
}

/// Mask the pattern literal parts of the parameter
/// expansion spanning `start..end`, recursing into every
/// part by its role. In a pattern role the expansion's
/// own name, operator, and delimiters are pattern text
/// too; only its evaluated parts stay visible.
fn mask_parameter_expansion(
    text: &str,
    start: usize,
    end: usize,
    masked: &mut [u8],
    depth: usize,
    role: TextRole,
) {
    let Some(parts) = parse_parameter_expansion(text, start, end) else {
        if role == TextRole::Pattern {
            masked[start..end].fill(b' ');
        }
        return;
    };
    if role == TextRole::Pattern {
        masked[start..parts.name.1].fill(b' ');
        masked[parts.operator_range.0..parts.operator_range.1].fill(b' ');
        masked[end - 1..end].fill(b' ');
    }
    if let Some((index_start, index_end)) = parts.subscript {
        if role == TextRole::Pattern {
            masked[index_start - 1..index_start].fill(b' ');
            masked[index_end..index_end + 1].fill(b' ');
        }
        mask_patterns_in(
            text,
            index_start,
            index_end,
            masked,
            depth + 1,
            TextRole::Arithmetic,
        );
    }
    if let Some((part_start, part_end)) = parts.part {
        let part_role = match parts.operator {
            ExpansionOperator::Pattern
            | ExpansionOperator::Trim
            | ExpansionOperator::CaseMod
            | ExpansionOperator::Error => TextRole::Pattern,
            ExpansionOperator::Word | ExpansionOperator::Assign => role,
            ExpansionOperator::Offset => TextRole::Arithmetic,
            ExpansionOperator::At => {
                if role == TextRole::Pattern {
                    masked[part_start..part_end].fill(b' ');
                }
                TextRole::Pattern
            }
            ExpansionOperator::None | ExpansionOperator::IndirectPrefix => role,
        };
        if parts.operator != ExpansionOperator::At {
            mask_patterns_in(text, part_start, part_end, masked, depth + 1, part_role);
        }
    }
    if let Some((replacement_start, replacement_end)) = parts.replacement {
        mask_patterns_in(
            text,
            replacement_start,
            replacement_end,
            masked,
            depth + 1,
            role,
        );
    }
}

/// Whether a nested expansion in `text[start..end]`
/// directly assigns `pkgrel` when bash evaluates it: an
/// assign-default expansion naming `pkgrel` or an
/// indirect name, a subscript, offset, or arithmetic
/// expansion whose arithmetic text assigns, or an
/// indirect expansion whose value carries into judged
/// arithmetic text. The scan follows evaluation nesting
/// by role, so a nested expansion inside a pattern,
/// trim, case-modification, or error word is judged on
/// its evaluated parts while its value literal and an
/// indirect read there stay modelled. A command or
/// process substitution runs in a subshell and is not
/// descended into; the parser's own walk judges the
/// constructs it surfaces there. An expansion the span
/// lexer cannot match fails closed.
fn nested_expansion_assigns(
    text: &str,
    start: usize,
    end: usize,
    depth: usize,
    role: TextRole,
) -> bool {
    nested_expansion_assign_kind(text, start, end, depth, role) != AssignKind::None
}

/// How a nested expansion assigns: directly, or through
/// an indirect expansion whose value the arithmetic
/// evaluates and the scan cannot see.
#[derive(Clone, Copy, PartialEq)]
enum AssignKind {
    None,
    Direct,
    Indirect,
}

fn nested_expansion_assign_kind(
    text: &str,
    start: usize,
    end: usize,
    depth: usize,
    role: TextRole,
) -> AssignKind {
    if depth > 256 {
        return AssignKind::Direct;
    }
    let bytes = text.as_bytes();
    let mut index = start;
    while index < end {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        let Some((kind, opener)) = span_opener(text, index, false) else {
            index += 1;
            continue;
        };
        let Some(span_end) = span_end(text, index).filter(|span_end| *span_end <= end) else {
            return AssignKind::Direct;
        };
        let assigns = match kind {
            SpanKind::Brace => {
                let Some(parts) = parse_parameter_expansion(text, index, span_end) else {
                    return AssignKind::Direct;
                };
                if parts.operator == ExpansionOperator::Assign
                    && (parts.indirect || &text[parts.name.0..parts.name.1] == "pkgrel")
                {
                    return AssignKind::Direct;
                }
                // An indirect form bash rejects outright
                // (`${!#pre*}`, `${!pre@*}`: a length marker
                // on an indirect expansion, or a
                // transformation operator whose part is not
                // one letter) is not a modelled read in a
                // pattern part, where the parser surfaces
                // no node for it. The valid indirect and
                // indirect-prefix reads (`${!r}`, `${!*}`,
                // `${!@}`, `${!pre*}`, `${!pre@}`,
                // `${!r@Q}`) stay modelled there.
                if parts.indirect
                    && (parts.length
                        || (parts.operator == ExpansionOperator::At
                            && !parts.part.is_some_and(|(part_start, part_end)| {
                                part_end - part_start == 1
                                    && bytes[part_start].is_ascii_alphabetic()
                            })))
                {
                    return AssignKind::Direct;
                }
                if parts.indirect && role == TextRole::Arithmetic {
                    return AssignKind::Indirect;
                }
                if let Some((index_start, index_end)) = parts.subscript
                    && pkgrel_assign_op_inner(&text[index_start..index_end], depth + 1)
                {
                    return AssignKind::Direct;
                }
                if let Some((part_start, part_end)) = parts.part {
                    let part_assigns = match parts.operator {
                        ExpansionOperator::Pattern
                        | ExpansionOperator::Trim
                        | ExpansionOperator::CaseMod
                        | ExpansionOperator::Error => nested_expansion_assign_kind(
                            text,
                            part_start,
                            part_end,
                            depth + 1,
                            TextRole::Pattern,
                        ),
                        ExpansionOperator::Word | ExpansionOperator::Assign => {
                            nested_expansion_assign_kind(
                                text,
                                part_start,
                                part_end,
                                depth + 1,
                                role,
                            )
                        }
                        ExpansionOperator::Offset => {
                            if pkgrel_assign_op_inner(&text[part_start..part_end], depth + 1) {
                                AssignKind::Direct
                            } else {
                                AssignKind::None
                            }
                        }
                        ExpansionOperator::At
                        | ExpansionOperator::None
                        | ExpansionOperator::IndirectPrefix => AssignKind::None,
                    };
                    if part_assigns != AssignKind::None {
                        return part_assigns;
                    }
                }
                parts.replacement.map_or(
                    AssignKind::None,
                    |(replacement_start, replacement_end)| {
                        nested_expansion_assign_kind(
                            text,
                            replacement_start,
                            replacement_end,
                            depth + 1,
                            role,
                        )
                    },
                )
            }
            SpanKind::Paren if is_arithmetic_paren(text, index) => {
                if pkgrel_assign_op_inner(&text[index + opener..span_end - 1], depth + 1) {
                    AssignKind::Direct
                } else {
                    AssignKind::None
                }
            }
            SpanKind::Bracket => {
                if pkgrel_assign_op_inner(&text[index + opener..span_end - 1], depth + 1) {
                    AssignKind::Direct
                } else {
                    AssignKind::None
                }
            }
            SpanKind::DoubleQuote => {
                nested_expansion_assign_kind(text, index + opener, span_end - 1, depth + 1, role)
            }
            SpanKind::SingleQuote
            | SpanKind::AnsiCQuote
            | SpanKind::Backquote
            | SpanKind::Paren => AssignKind::None,
        };
        if assigns != AssignKind::None {
            return assigns;
        }
        index = span_end;
    }
    AssignKind::None
}

/// Whether `text` carries a comment, heredoc, or case
/// construct inside a command or process substitution
/// (backquote form included). The span lexer matches
/// parentheses and brackets by nesting alone, so a `)`
/// or `]` in a comment, a heredoc body, or a case
/// pattern is not the span's own nesting and the span
/// cannot be matched exactly. Judged arithmetic text
/// and expansion pattern text refuse that shape instead
/// of guessing where the span ends; the same constructs
/// in a plain command substitution are the parser's
/// nodes and stay modelled, as do ordinary command
/// substitution bracket reads (`$(echo ] >&2; echo 0)`).
fn unlexable_command_substitution(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        let Some((kind, opener)) = span_opener(text, index, false) else {
            index += 1;
            continue;
        };
        match kind {
            SpanKind::SingleQuote | SpanKind::AnsiCQuote => {
                let Some(span_end) = span_end(text, index) else {
                    return false;
                };
                index = span_end;
            }
            SpanKind::Backquote => {
                let interior_end = span_end(text, index).map_or(bytes.len(), |end| end - 1);
                if command_text_unlexable(text, index + opener, interior_end) {
                    return true;
                }
                index += opener;
            }
            SpanKind::Paren if !is_arithmetic_paren(text, index) => {
                let interior_end = span_end(text, index).map_or(bytes.len(), |end| end - 1);
                if command_text_unlexable(text, index + opener, interior_end) {
                    return true;
                }
                index += opener;
            }
            _ => index += opener,
        }
    }
    false
}

/// Whether the shell text of one command substitution
/// carries a comment, heredoc, or case construct at
/// shell level. Nested spans and quotes are skipped
/// whole: a `#` inside a parameter expansion is pattern
/// text, and a nested command substitution is judged by
/// its own interior. An arithmetic command is skipped
/// the same way, so a shift or a variable named `case`
/// there is not a heredoc or a case construct. A `<<`
/// at shell level outside those skipped spans is a
/// heredoc operator whatever delimiter word follows it
/// (`<<123`, `<<+EOF`, `<<.EOF`, `<<:EOF`, `<<$EOF`,
/// `<<=EOF`, `<<-123`, a quoted delimiter): bash accepts
/// a digit- or punctuation-starting delimiter, so the
/// delimiter spelling is not judged. A herestring
/// (`<<<`) is one operator and carries no body, whatever
/// word follows it; a `#` directly against the operator
/// (`<<<#x`) is scanned as that word's text, not a
/// comment, while a spaced `#` after it is a comment and
/// refuses. A shift spelled at shell level
/// outside a skipped arithmetic span or command (an
/// assignment subscript, a C-style `for` header, a test
/// subscript) is heredoc-shaped to this scan and refuses
/// the same way; the shift forms inside `$((...))`,
/// `$[...]`, and `((...))` are skipped spans and stay
/// modelled.
fn command_text_unlexable(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let mut index = start;
    let mut command_position = true;
    let mut previous: Option<u8> = None;
    while index < end {
        let byte = bytes[index];
        if byte == b'\\' {
            // A continuation is removed: it neither
            // ends the command position nor separates
            // the words around it, so a case construct,
            // heredoc, or comment after one is judged
            // where bash reads it.
            if bytes.get(index + 1) == Some(&b'\n') {
                index += 2;
            } else if bytes.get(index + 1) == Some(&b'\r') && bytes.get(index + 2) == Some(&b'\n') {
                index += 3;
            } else {
                index += 2;
                command_position = false;
                previous = Some(b'x');
            }
            continue;
        }
        if let Some((_, opener)) = span_opener(text, index, false) {
            match span_end(text, index).filter(|span_end| *span_end <= end) {
                Some(span_end) => index = span_end,
                None => index += opener,
            }
            command_position = false;
            previous = Some(b'x');
            continue;
        }
        if byte == b'(' && bytes.get(index + 1) == Some(&b'(') && command_position {
            // An arithmetic command: skip to its matching
            // close, counting plain parentheses and
            // skipping nested spans whole.
            let mut depth = 0usize;
            while index < end {
                if span_opener(text, index, false).is_some()
                    && let Some(span_end) =
                        span_end(text, index).filter(|span_end| *span_end <= end)
                {
                    index = span_end;
                    continue;
                }
                match bytes[index] {
                    b'\\' => index += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            index += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            command_position = false;
            previous = Some(b')');
            continue;
        }
        if byte == b'#'
            && previous.is_none_or(|previous| {
                matches!(
                    previous,
                    b' ' | b'\t'
                        | b'\n'
                        | b'\r'
                        | b';'
                        | b'&'
                        | b'|'
                        | b'('
                        | b')'
                        | b'{'
                        | b'}'
                        | b'<'
                        | b'>'
                )
            })
        {
            return true;
        }
        if byte == b'<' && bytes.get(index + 1) == Some(&b'<') {
            if bytes.get(index + 2) == Some(&b'<') {
                // A herestring: one operator, no body. The
                // word after it is scanned as ordinary
                // shell text, so a heredoc redirect beside
                // it (`<<<x<<EOF`) still refuses. A `#`
                // directly against the operator is that
                // word's text (`<<<#x`), not a comment:
                // bash reads it as a comment and the
                // substitution then assigns nothing, so
                // modelling the word cannot hide an
                // assignment, as long as the word run ends
                // at whitespace or a shell operator. A run
                // ending at a span delimiter (`<<<#x)`,
                // `<<<#]`) could hide that delimiter in
                // the comment bash reads, so it refuses
                // the same way a comment does.
                index += 3;
                if bytes.get(index) == Some(&b'#') {
                    index += 1;
                    let word_start = index;
                    while index < end
                        && !matches!(
                            bytes[index],
                            b' ' | b'\t'
                                | b'\n'
                                | b'\r'
                                | b';'
                                | b'&'
                                | b'|'
                                | b'<'
                                | b'>'
                                | b'('
                                | b')'
                                | b'['
                                | b']'
                                | b'{'
                                | b'}'
                                | b'\''
                                | b'"'
                                | b'`'
                                | b'$'
                                | b'\\'
                        )
                    {
                        index += 1;
                    }
                    if index == word_start
                        || (index < end
                            && !matches!(
                                bytes[index],
                                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'<' | b'>'
                            ))
                    {
                        return true;
                    }
                    command_position = false;
                    previous = Some(b'x');
                    continue;
                }
                command_position = false;
                previous = Some(b'<');
                continue;
            }
            // A heredoc operator, whatever delimiter word
            // follows it.
            return true;
        }
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let word_start = index;
            while index < end && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
                index += 1;
            }
            let word = &text[word_start..index];
            if command_position
                && word == "case"
                && bytes
                    .get(index)
                    .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
            {
                return true;
            }
            command_position = matches!(
                word,
                "if" | "while" | "until" | "then" | "do" | "else" | "elif" | "time" | "coproc"
            );
            previous = Some(b'x');
            continue;
        }
        command_position = match byte {
            b';' | b'&' | b'|' | b'\n' | b'(' | b'{' | b'!' => true,
            b' ' | b'\t' | b'\r' => command_position,
            _ => false,
        };
        previous = Some(byte);
        index += 1;
    }
    false
}

/// `text` with structural quote characters removed and
/// escaped brackets normalised: the quotes of a quoted
/// string in the arithmetic text itself
/// (`"pkgrel"=2`, `pkg"rel"=2`,
/// `pkgrel"["b[0]"]"=2`), which bash strips before
/// arithmetic evaluation, and a backslash-escaped
/// bracket (`pkgrel\[0\]=2`), which bash
/// arithmetic-evaluates as the bracket it escapes, in
/// the text itself, inside a quoted string there
/// (`"pkgrel\[0\]=2"`), and inside a substitution
/// span whose output or decoded value carries into the
/// arithmetic (`$(echo pkgrel\[0\]=2)`,
/// `$'pkgrel\[0\]=2'` in an array subscript). A
/// continuation is removed entirely, as bash removes
/// it, joining the surrounding text: between the
/// subscript and its operator
/// (`[pkgrel[0] \\\n = 2]`, where the space already
/// present stays) and inside a quoted string or
/// substitution span splitting the name or operator
/// (`"pkg\\\nrel[0]=2"`, `"pkgrel[0]+\\\n=2"`). An
/// ANSI-C quoted part is decoded to the characters
/// bash word-expands before arithmetic evaluation
/// (`$'pkgrel\x5b0\x5d=2'` in an array subscript is
/// `pkgrel[0]=2`), so an encoded assignment spelling
/// is judged as the assignment it is. Encoding only
/// a command interprets (a `printf` format escape) is
/// computed command output, the residual named in
/// `stamp_pkgrel`, and is not decoded here. A literal
/// default, alternate, or assign-default word is
/// normalised to the literal value it can carry into
/// the arithmetic (`${z:-pkg}rel[0]=2` is judged as
/// `pkgrel[0]=2`, a quoted, ANSI-C, translated,
/// escaped, continuation-joined, or nested literal
/// fragment in the word included), because that
/// fragment is neither a carried variable value nor
/// computed command output: a word carrying a carried
/// or computed part (`${z:-$w}rel`, `${z:-$(echo
/// pkg)}rel`) is not literal and stays under the
/// residual, as do the carried fragments an offset,
/// pattern, trim, case-modification, or error word
/// produces. Judging the literal word over-refuses
/// only where the variable in fact carries another
/// value and the concatenated spelling assigns; a
/// literal read (`${z:-0}`, `${z:-pkg}rel`) carries
/// no operator and stays modelled. An escaped name or
/// operator character is normalised to the character
/// it escapes (`p\kgrel[0]=2` in an array element or
/// a declaration word, where bash word expansion
/// removes the escape before arithmetic evaluation),
/// and an escaped dollar is judged as the expansion
/// it spells into the arithmetic. Expansion pattern
/// literal text is masked before this runs, so a
/// pattern bracket spelling there stays masked.
/// Quotes inside a substitution span stay, because
/// they delimit that span's own text and removing them
/// would break the span matching the subscript scan
/// relies on; only the escaped brackets inside the
/// span normalise.
/// Nesting past the bound is copied verbatim; the
/// nested-expansion judgement refuses that depth on
/// its own.
fn normalise_arithmetic_text(text: &str) -> String {
    normalise_arithmetic_text_inner(text, 0, true)
}

fn normalise_arithmetic_text_inner(text: &str, depth: usize, strip_quotes: bool) -> String {
    if depth > 256 {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut normalised = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 1 < bytes.len() {
            if bytes[index + 1] == b'\n' {
                index += 2;
            } else if bytes[index + 1] == b'\r' && bytes.get(index + 2) == Some(&b'\n') {
                index += 3;
            } else if bytes[index + 1] == b'$' {
                // An escaped dollar spells the expansion
                // after it into the arithmetic
                // (`\${z:-pkg}rel[0]=2` in an array
                // element): judge that expansion, not
                // the escape.
                index += 1;
            } else if bytes[index + 1].is_ascii_alphanumeric()
                || matches!(
                    bytes[index + 1],
                    b'_' | b'['
                        | b']'
                        | b'='
                        | b'+'
                        | b'-'
                        | b'*'
                        | b'/'
                        | b'%'
                        | b'<'
                        | b'>'
                        | b'&'
                        | b'|'
                        | b'^'
                )
            {
                normalised.push(bytes[index + 1] as char);
                index += 2;
            } else {
                let ch_len = text[index + 1..].chars().next().map_or(1, char::len_utf8);
                normalised.push_str(&text[index..index + 1 + ch_len]);
                index += 1 + ch_len;
            }
            continue;
        }
        let Some((kind, opener)) = span_opener(text, index, false) else {
            let ch_len = text[index..].chars().next().map_or(1, char::len_utf8);
            normalised.push_str(&text[index..index + ch_len]);
            index += ch_len;
            continue;
        };
        let Some(span_end) = span_end(text, index) else {
            normalised.push_str(&text[index..]);
            break;
        };
        if kind == SpanKind::Brace
            && let Some(literal) = literal_expansion_value(text, index, span_end, depth)
        {
            normalised.push_str(&normalise_arithmetic_text_inner(&literal, depth + 1, true));
            index = span_end;
            continue;
        }
        let quote = matches!(
            kind,
            SpanKind::SingleQuote | SpanKind::DoubleQuote | SpanKind::AnsiCQuote
        );
        if !(quote && strip_quotes) {
            normalised.push_str(&text[index..index + opener]);
        }
        if kind == SpanKind::AnsiCQuote {
            // The decoded characters are arithmetic
            // text themselves: a default fragment the
            // escapes spell (`$'${z:-pkg}rel[0]=2'` in
            // an array element) is judged as the
            // assignment it expands to.
            let decoded = decode_ansi_c(&text[index + opener..span_end - 1]);
            normalised.push_str(&normalise_arithmetic_text_inner(&decoded, depth + 1, true));
        } else {
            normalised.push_str(&normalise_arithmetic_text_inner(
                &text[index + opener..span_end - 1],
                depth + 1,
                false,
            ));
        }
        if !(quote && strip_quotes) {
            normalised.push_str(&text[span_end - 1..span_end]);
        }
        index = span_end;
    }
    normalised
}

/// The literal value a default, alternate, or
/// assign-default expansion spanning `start..end` can
/// carry into judged arithmetic text, when its word is
/// literal: plain text, quoted, ANSI-C, translated,
/// escaped, and continuation-joined fragments, and a
/// nested literal default word, decoded to the
/// characters bash word-expands. A word carrying a
/// variable value, a command or arithmetic
/// substitution, an indirect or length form, or any
/// other expansion operator is not literal and is
/// `None`: that fragment is the carried or computed
/// residual named in `stamp_pkgrel`, not judged here.
/// The subscript of a literal word is judged by the
/// nested-expansion scan on the original text, so
/// normalising the word away cannot hide it.
fn literal_expansion_value(text: &str, start: usize, end: usize, depth: usize) -> Option<String> {
    let parts = parse_parameter_expansion(text, start, end)?;
    if parts.indirect
        || parts.length
        || parts.name.0 == parts.name.1
        || !matches!(
            parts.operator,
            ExpansionOperator::Word | ExpansionOperator::Assign
        )
    {
        return None;
    }
    let (part_start, part_end) = parts.part?;
    literal_word(&text[part_start..part_end], depth + 1)
}

/// The literal characters of one expansion word, or
/// `None` when any part of it is carried or computed.
fn literal_word(text: &str, depth: usize) -> Option<String> {
    if depth > 256 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut literal = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            match bytes.get(index + 1) {
                None => {
                    literal.push('\\');
                    index += 1;
                }
                Some(b'\n') => index += 2,
                Some(b'\r') if bytes.get(index + 2) == Some(&b'\n') => index += 3,
                Some(_) => {
                    let ch_len = text[index + 1..].chars().next().map_or(1, char::len_utf8);
                    literal.push_str(&text[index + 1..index + 1 + ch_len]);
                    index += 1 + ch_len;
                }
            }
            continue;
        }
        if bytes[index] == b'$' && span_opener(text, index, false).is_none() {
            // A simple or special expansion carries a
            // variable value: the named residual.
            return None;
        }
        let Some((kind, opener)) = span_opener(text, index, false) else {
            let ch_len = text[index..].chars().next().map_or(1, char::len_utf8);
            literal.push_str(&text[index..index + ch_len]);
            index += ch_len;
            continue;
        };
        let span_end = span_end(text, index)?;
        match kind {
            SpanKind::SingleQuote => {
                literal.push_str(&text[index + opener..span_end - 1]);
            }
            SpanKind::DoubleQuote => {
                literal.push_str(&literal_word(
                    &text[index + opener..span_end - 1],
                    depth + 1,
                )?);
            }
            SpanKind::AnsiCQuote => {
                literal.push_str(&decode_ansi_c(&text[index + opener..span_end - 1]));
            }
            SpanKind::Brace => {
                literal.push_str(&literal_expansion_value(text, index, span_end, depth)?);
            }
            SpanKind::Paren | SpanKind::Bracket | SpanKind::Backquote => return None,
        }
        index = span_end;
    }
    Some(literal)
}

/// Whether one raw word carries only literal text
/// and literal default, alternate, or assign-default
/// fragments (`${z:-}{prompt,pkgrel}`,
/// `"${z:-p}"[a-z]*`): the fragment is neither carried
/// nor computed, so a brace or glob word merged with
/// it is judged on its expansion the same way an
/// ANSI-C or translated merged word is, while a word
/// carrying a carried or computed part stays under
/// the residual named in `stamp_pkgrel`.
fn literal_fragment_word(raw: &str) -> bool {
    raw.contains("${") && literal_word(raw, 0).is_some()
}

/// The judged position a literal fragment word sits in,
/// for the assigning shapes its value can supply there.
#[derive(Clone, Copy, PartialEq)]
enum FragmentValuePosition {
    Consumed,
    Test,
}

/// Whether one raw word in a consumed option-argument,
/// `getopts` optstring, or `test` position word-splits
/// or pathname-expands into an assigning form through
/// an unquoted literal default, alternate, or
/// assign-default fragment: brace expansion runs before
/// parameter expansion, but bash then word-splits the
/// concatenated result of every part of the word, so
/// the word is judged on one joined skeleton over all
/// its literal fragments plus the literal, quoted,
/// ANSI-C, and translated parts between and around
/// them. A separator at one fragment's end isolating
/// an assigning shape the next fragment or a literal
/// suffix supplies (`read -p ${z:-prompt,}${w:-pkgrel}`,
/// `read -p ${z:-prompt,}pkgrel`,
/// `mapfile -c 1 -d ${z:-x,}${w:--C} typeset`,
/// `test x = ${z:-x,}${w:--a} -v a[pkgrel=2]`), a shape
/// split across parts (`read -p ${z:-prompt,pkg}${w:-rel}`),
/// unquoted IFS whitespace or a glob metacharacter in a
/// fragment value, and a glob metacharacter in literal
/// text joined to a fragment value refuse fail-closed;
/// a quoted fragment, quoted, escaped, or ANSI-C text,
/// a literal separator outside a fragment value, a
/// plain multi-fragment word (`read -p
/// ${z:-pro}${w:-mpt} x`), and a carried or computed
/// part under the residual named in `stamp_pkgrel`
/// stay modelled.
fn literal_fragment_value_assigns(raw: &str, position: FragmentValuePosition) -> bool {
    let joined = joined_word_skeleton(raw);
    if !joined.has_unquoted_fragment {
        return false;
    }
    if joined.unlexable {
        return true;
    }
    joined_skeleton_assigns(&joined.chars, position)
}

/// One character of a joined word skeleton: the
/// character bash word-expands to, whether word
/// splitting applies to it (an unquoted character of a
/// literal fragment value), and whether pathname
/// expansion applies to it (that, or an unquoted
/// literal character of the word). A quoted, escaped,
/// ANSI-C, or translated character carries neither; a
/// carried or computed part is one placeholder
/// character carrying neither, so a shape it could
/// supply stays under the residual.
type JoinedChar = (char, bool, bool);

struct JoinedSkeleton {
    chars: Vec<JoinedChar>,
    has_unquoted_fragment: bool,
    unlexable: bool,
}

/// The joined skeleton of one raw word, in word order.
fn joined_word_skeleton(raw: &str) -> JoinedSkeleton {
    let bytes = raw.as_bytes();
    let mut joined = JoinedSkeleton {
        chars: Vec::new(),
        has_unquoted_fragment: false,
        unlexable: false,
    };
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            match raw[index + 1..].chars().next() {
                None => {
                    joined.chars.push(('\\', false, false));
                    index += 1;
                }
                Some('\n') => index += 2,
                Some('\r') if bytes.get(index + 2) == Some(&b'\n') => index += 3,
                Some(ch) => {
                    joined.chars.push((ch, false, false));
                    index += 1 + ch.len_utf8();
                }
            }
            continue;
        }
        let Some((kind, opener)) = span_opener(raw, index, false) else {
            if bytes[index] == b'$' {
                joined.chars.push(('\u{fffd}', false, false));
                index += 1;
                // A simple or special expansion is one
                // carried part, its name included.
                let name_len = raw[index..]
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                    .map(char::len_utf8)
                    .sum::<usize>();
                index += if name_len > 0 {
                    name_len
                } else {
                    raw[index..].chars().next().map_or(0, char::len_utf8)
                };
                continue;
            }
            let ch = raw[index..].chars().next().unwrap_or('\u{fffd}');
            joined.chars.push((ch, false, true));
            index += ch.len_utf8();
            continue;
        };
        let Some(end) = span_end(raw, index) else {
            joined.unlexable = true;
            break;
        };
        match kind {
            SpanKind::Brace => {
                let literal_part = parse_parameter_expansion(raw, index, end).and_then(|parts| {
                    if parts.indirect
                        || parts.length
                        || parts.name.0 == parts.name.1
                        || !matches!(
                            parts.operator,
                            ExpansionOperator::Word | ExpansionOperator::Assign
                        )
                    {
                        return None;
                    }
                    let (part_start, part_end) = parts.part?;
                    literal_word(&raw[part_start..part_end], 0).map(|_| (part_start, part_end))
                });
                match literal_part {
                    Some((part_start, part_end)) => {
                        joined.has_unquoted_fragment = true;
                        match fragment_part_skeleton(&raw[part_start..part_end], 0) {
                            Some(skeleton) => joined.chars.extend(
                                skeleton
                                    .into_iter()
                                    .map(|(ch, unquoted)| (ch, unquoted, unquoted)),
                            ),
                            // A literal part the skeleton
                            // cannot lex refuses fail-closed
                            // rather than being judged as
                            // one literal word.
                            None => joined.unlexable = true,
                        }
                    }
                    None => joined.chars.push(('\u{fffd}', false, false)),
                }
            }
            SpanKind::SingleQuote => {
                joined.chars.extend(
                    raw[index + opener..end - 1]
                        .chars()
                        .map(|ch| (ch, false, false)),
                );
            }
            SpanKind::AnsiCQuote => {
                joined.chars.extend(
                    decode_ansi_c(&raw[index + opener..end - 1])
                        .chars()
                        .map(|ch| (ch, false, false)),
                );
            }
            SpanKind::DoubleQuote => {
                joined
                    .chars
                    .extend(double_quoted_joined_skeleton(&raw[index + opener..end - 1]));
            }
            SpanKind::Paren | SpanKind::Bracket | SpanKind::Backquote => {
                joined.chars.push(('\u{fffd}', false, false));
            }
        }
        index = end;
    }
    joined
}

/// The characters of double-quoted or translated text
/// in a joined word, all quoted: a nested literal
/// fragment contributes its value's characters quoted,
/// a carried or computed part one placeholder.
fn double_quoted_joined_skeleton(text: &str) -> Vec<JoinedChar> {
    let bytes = text.as_bytes();
    let mut chars = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && matches!(
                bytes.get(index + 1),
                Some(b'$' | b'`' | b'"' | b'\\' | b'\n')
            )
        {
            if bytes[index + 1] != b'\n' {
                chars.push((bytes[index + 1] as char, false, false));
            }
            index += 2;
            continue;
        }
        let Some((kind, _opener)) = span_opener(text, index, true) else {
            if bytes[index] == b'$' {
                chars.push(('\u{fffd}', false, false));
                index += 1;
                let name_len = text[index..]
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                    .map(char::len_utf8)
                    .sum::<usize>();
                index += if name_len > 0 {
                    name_len
                } else {
                    text[index..].chars().next().map_or(0, char::len_utf8)
                };
                continue;
            }
            let ch = text[index..].chars().next().unwrap_or('\u{fffd}');
            chars.push((ch, false, false));
            index += ch.len_utf8();
            continue;
        };
        let Some(end) = span_end(text, index) else {
            chars.push(('\u{fffd}', false, false));
            break;
        };
        let literal_part = if kind == SpanKind::Brace {
            parse_parameter_expansion(text, index, end).and_then(|parts| {
                if parts.indirect
                    || parts.length
                    || parts.name.0 == parts.name.1
                    || !matches!(
                        parts.operator,
                        ExpansionOperator::Word | ExpansionOperator::Assign
                    )
                {
                    return None;
                }
                let (part_start, part_end) = parts.part?;
                literal_word(&text[part_start..part_end], 0).map(|_| (part_start, part_end))
            })
        } else {
            None
        };
        match literal_part.and_then(|(part_start, part_end)| {
            fragment_part_skeleton(&text[part_start..part_end], 0)
        }) {
            Some(skeleton) => {
                chars.extend(
                    skeleton
                        .into_iter()
                        .map(|(ch, _unquoted)| (ch, false, false)),
                );
            }
            None => chars.push(('\u{fffd}', false, false)),
        }
        index = end;
    }
    chars
}

/// Whether one joined word skeleton splits or
/// pathname-expands into an assigning form: unquoted
/// IFS whitespace in a fragment value, a glob
/// metacharacter pathname expansion applies to in a
/// word carrying a split-subject character, or an
/// assigning shape preceded by a split-subject
/// character a non-default IFS could split on,
/// wherever in the joined word each part sits.
fn joined_skeleton_assigns(skeleton: &[JoinedChar], position: FragmentValuePosition) -> bool {
    let any_split = skeleton.iter().any(|(_, split, _)| *split);
    for (index, (ch, split, glob)) in skeleton.iter().enumerate() {
        if *split && matches!(ch, ' ' | '\t' | '\n') {
            return true;
        }
        if *glob && any_split {
            if matches!(ch, '*' | '?') {
                return true;
            }
            if *ch == '['
                && skeleton[index + 1..]
                    .iter()
                    .any(|(next, _, _)| *next == ']')
            {
                return true;
            }
            if matches!(ch, '+' | '@' | '!')
                && skeleton
                    .get(index + 1)
                    .is_some_and(|(next, _, next_glob)| *next == '(' && *next_glob)
            {
                return true;
            }
        }
    }
    let text: String = skeleton.iter().map(|(ch, _, _)| ch).collect();
    let shapes: Vec<&str> = match position {
        FragmentValuePosition::Consumed => {
            let mut shapes = vec!["pkgrel", PROMPT_EVALUATED_NAME, "-C"];
            shapes.extend(INTEGER_SPECIAL_NAMES);
            shapes
        }
        FragmentValuePosition::Test => vec!["pkgrel", "-v", "-a", "-o"],
    };
    for shape in shapes {
        let mut start = 0;
        while let Some(found) = text[start..].find(shape) {
            let at = start + found;
            if at > 0 {
                let previous = text[..at].chars().count() - 1;
                if skeleton[previous].1 {
                    return true;
                }
            }
            start = at + shape.len();
        }
    }
    false
}

/// The characters of one literal fragment value with
/// their quoting: an unquoted character word-splits
/// and pathname-expands, a quoted, escaped, or ANSI-C
/// character is literal. A nested literal fragment
/// contributes its own value's characters; a nested
/// fragment inside double quotes contributes them
/// quoted. `None` when a part is carried or computed.
fn fragment_part_skeleton(text: &str, depth: usize) -> Option<Vec<(char, bool)>> {
    if depth > 256 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut skeleton = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            let next = text[index + 1..].chars().next()?;
            if next != '\n' && next != '\r' {
                skeleton.push((next, false));
            }
            index += 1 + next.len_utf8();
            continue;
        }
        let Some((kind, opener)) = span_opener(text, index, false) else {
            if bytes[index] == b'$' {
                return None;
            }
            let ch = text[index..].chars().next()?;
            skeleton.push((ch, true));
            index += ch.len_utf8();
            continue;
        };
        let end = span_end(text, index)?;
        match kind {
            SpanKind::SingleQuote => {
                skeleton.extend(text[index + opener..end - 1].chars().map(|ch| (ch, false)));
            }
            SpanKind::AnsiCQuote => {
                skeleton.extend(
                    decode_ansi_c(&text[index + opener..end - 1])
                        .chars()
                        .map(|ch| (ch, false)),
                );
            }
            SpanKind::DoubleQuote => {
                skeleton.extend(double_quoted_skeleton(
                    &text[index + opener..end - 1],
                    depth + 1,
                )?);
            }
            SpanKind::Brace => {
                let parts = parse_parameter_expansion(text, index, end)?;
                if parts.indirect
                    || parts.length
                    || parts.name.0 == parts.name.1
                    || !matches!(
                        parts.operator,
                        ExpansionOperator::Word | ExpansionOperator::Assign
                    )
                {
                    return None;
                }
                let (part_start, part_end) = parts.part?;
                skeleton.extend(fragment_part_skeleton(
                    &text[part_start..part_end],
                    depth + 1,
                )?);
            }
            SpanKind::Paren | SpanKind::Bracket | SpanKind::Backquote => return None,
        }
        index = end;
    }
    Some(skeleton)
}

/// The characters of double-quoted text inside a
/// literal fragment value, all quoted: a nested
/// literal fragment's value does not split or expand
/// there.
fn double_quoted_skeleton(text: &str, depth: usize) -> Option<Vec<(char, bool)>> {
    if depth > 256 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut skeleton = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && matches!(
                bytes.get(index + 1),
                Some(b'$' | b'`' | b'"' | b'\\' | b'\n')
            )
        {
            if bytes[index + 1] != b'\n' {
                skeleton.push((bytes[index + 1] as char, false));
            }
            index += 2;
            continue;
        }
        let Some((kind, _opener)) = span_opener(text, index, true) else {
            if bytes[index] == b'$' {
                return None;
            }
            let ch = text[index..].chars().next()?;
            skeleton.push((ch, false));
            index += ch.len_utf8();
            continue;
        };
        let end = span_end(text, index)?;
        if kind != SpanKind::Brace {
            return None;
        }
        let parts = parse_parameter_expansion(text, index, end)?;
        if parts.indirect
            || parts.length
            || parts.name.0 == parts.name.1
            || !matches!(
                parts.operator,
                ExpansionOperator::Word | ExpansionOperator::Assign
            )
        {
            return None;
        }
        let (part_start, part_end) = parts.part?;
        skeleton.extend(
            fragment_part_skeleton(&text[part_start..part_end], depth + 1)?
                .into_iter()
                .map(|(ch, _unquoted)| (ch, false)),
        );
        index = end;
    }
    Some(skeleton)
}

/// The shell words of one `[ ... ]` command's source
/// text, split at top-level whitespace with quoted and
/// expansion spans kept whole, so each word's joined
/// skeleton is judged on its own parts and never
/// across a word boundary.
fn shell_words(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut words = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let start = index;
        while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
            if bytes[index] == b'\\' {
                index += 1 + text[index + 1..].chars().next().map_or(0, char::len_utf8);
            } else if span_opener(text, index, false).is_some() {
                index = span_end(text, index).unwrap_or(bytes.len());
            } else {
                index += text[index..].chars().next().map_or(1, char::len_utf8);
            }
        }
        words.push(text[start..index].to_owned());
    }
    words
}

/// Whether one `[ ... ]` word, judged on its
/// brace-expanded forms the way a `test` word is,
/// splits or pathname-expands into an assigning form
/// through a literal fragment. A brace expansion past
/// the bound carrying a literal fragment refuses
/// fail-closed, as in a `test` position.
fn bracket_word_fragment_assigns(raw: &str) -> bool {
    match brace_expand_word(raw) {
        Ok(Some(words)) => words
            .iter()
            .any(|word| literal_fragment_value_assigns(word, FragmentValuePosition::Test)),
        Ok(None) => literal_fragment_value_assigns(raw, FragmentValuePosition::Test),
        Err(()) => literal_fragment_word(raw),
    }
}

/// The characters an ANSI-C quoted part word-expands
/// to, for judgement: hex, octal, and unicode escapes
/// decode to the character they name, a named escape
/// to its control character, and any other escaped
/// character to itself (the arithmetic evaluation of
/// the decoded string reads `\[` as the bracket it
/// escapes). A continuation joins the surrounding
/// text. A malformed escape decodes to a replacement
/// character, which spells no name or operator, rather
/// than guessing a character bash would not produce.
fn decode_ansi_c(content: &str) -> String {
    let mut decoded = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            decoded.push(ch);
            continue;
        }
        let Some(escape) = chars.next() else {
            decoded.push('\\');
            break;
        };
        match escape {
            '\n' => {}
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
            }
            'a' => decoded.push('\u{7}'),
            'b' => decoded.push('\u{8}'),
            'e' | 'E' => decoded.push('\u{1b}'),
            'f' => decoded.push('\u{c}'),
            'n' => decoded.push('\n'),
            'r' => decoded.push('\r'),
            't' => decoded.push('\t'),
            'v' => decoded.push('\u{b}'),
            'c' => match chars.next() {
                // Bash `\cX` is the control character X
                // names (`\c?` is DEL, any other ASCII X
                // is X & 0x1f); a missing or non-ASCII X
                // names no character and decodes to the
                // replacement, which spells no name or
                // operator.
                Some('?') => decoded.push('\u{7f}'),
                Some(named) if named.is_ascii() => {
                    decoded.push(char::from_u32(named as u32 & 0x1f).unwrap_or('\u{fffd}'));
                }
                _ => decoded.push('\u{fffd}'),
            },
            'x' | 'u' | 'U' => {
                let digits = match escape {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut value = 0u32;
                let mut taken = 0;
                while taken < digits && chars.peek().is_some_and(|next| next.is_ascii_hexdigit()) {
                    value = value * 16 + chars.next().unwrap().to_digit(16).unwrap();
                    taken += 1;
                }
                // A unicode escape names its character
                // only at full width; a short one is a
                // different code point, not the bracket
                // or letter its digits suggest.
                let full = escape == 'x' && taken > 0 || taken == digits;
                match full.then(|| char::from_u32(value)).flatten() {
                    Some(named) if named.is_ascii() => decoded.push(named),
                    _ => decoded.push('\u{fffd}'),
                }
            }
            '0'..='7' => {
                let mut value = escape.to_digit(8).unwrap();
                for _ in 0..2 {
                    match chars.peek().and_then(|next| next.to_digit(8)) {
                        Some(digit) => {
                            value = value * 8 + digit;
                            chars.next();
                        }
                        None => break,
                    }
                }
                match char::from_u32(value) {
                    Some(named) if named.is_ascii() => decoded.push(named),
                    _ => decoded.push('\u{fffd}'),
                }
            }
            other => decoded.push(other),
        }
    }
    decoded
}

/// Whether `text` assigns `pkgrel` through an operator
/// after the name, as in arithmetic and `let` forms:
/// `pkgrel = 2`, `pkgrel+=1`, `pkgrel++`, `++pkgrel`,
/// `pkgrel[0]=2`, `pkgrel[b[0]]=2`,
/// `pkgrel[${y/]/z}]=2`. Comparisons
/// (`pkgrel == 2`, `pkgrel[b[0]] == 2`) and longer names
/// (`mypkgrel=2`, `x"pkgrel"=2`) do not assign `pkgrel`.
/// Expansion pattern literal text is masked first, and
/// the rest is judged quote- and escape-normalised,
/// while a quoted read (`"pkgrel"`, `"0"`) carries no
/// operator and stays modelled. A quote beside the
/// name or the operator inside a substitution span
/// (`${y:-"pkgrel"=2}`) is skipped the same way. A
/// nested expansion assigning through its evaluated
/// parts, a literal default, alternate, or
/// assign-default fragment concatenated with the rest
/// of the name or the operator, an escaped name or
/// operator fragment, a brace-expansion spelling, and
/// a comment, heredoc, or case construct inside a
/// command substitution the span lexer cannot match
/// refuse the same way, so every judged arithmetic
/// text position shares the one judgement.
fn pkgrel_assign_op(text: &str) -> bool {
    pkgrel_assign_op_inner(text, 0)
}

fn pkgrel_assign_op_inner(text: &str, depth: usize) -> bool {
    if depth > 256 || unlexable_command_substitution(text) {
        return true;
    }
    pkgrel_assign_op_flat(text)
        || nested_expansion_assigns(text, 0, text.len(), depth, TextRole::Arithmetic)
}

fn pkgrel_assign_op_flat(text: &str) -> bool {
    let masked = mask_expansion_patterns(text);
    let normalised = normalise_arithmetic_text(&masked);
    if brace_expansion_spelling(&normalised) {
        return true;
    }
    let text = normalised.as_str();
    let bytes = text.as_bytes();
    let name_char = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut start = 0;
    while let Some(found) = text[start..].find("pkgrel") {
        let index = start + found;
        // A quote adjoining the name continues it when a
        // name character sits on the quote's other side
        // (`x"pkgrel"`, `pkgrel"x"`).
        let mut before = index;
        while before > 0 && matches!(bytes[before - 1], b'"' | b'\'') {
            before -= 1;
        }
        let before_ok = before == 0 || !name_char(bytes[before - 1]);
        let after = index + "pkgrel".len();
        let mut after_name = after;
        while after_name < bytes.len() && matches!(bytes[after_name], b'"' | b'\'') {
            after_name += 1;
        }
        let after_ok = after_name >= bytes.len() || !name_char(bytes[after_name]);
        if before_ok && after_ok {
            let before = text[..index].trim_end_matches([' ', '\t', '\n', '\r', '"', '\'']);
            if before.ends_with("++") || before.ends_with("--") {
                return true;
            }
            let mut rest = text[after..].trim_start_matches([' ', '\t', '\n', '\r', '"', '\'']);
            while let Some(subscript) = rest.strip_prefix('[')
                && let Some((_, tail)) = split_subscript(subscript)
            {
                rest = tail.trim_start_matches([' ', '\t', '\n', '\r', '"', '\'']);
            }
            // The operator may itself be quote-split
            // (`"+"=2` inside a substitution span).
            let operator: String = rest
                .chars()
                .filter(|ch| !matches!(ch, '"' | '\''))
                .take(3)
                .collect();
            if operator.starts_with("++")
                || operator.starts_with("--")
                || operator.starts_with("+=")
                || operator.starts_with("-=")
                || operator.starts_with("*=")
                || operator.starts_with("/=")
                || operator.starts_with("%=")
                || operator.starts_with("<<=")
                || operator.starts_with(">>=")
                || operator.starts_with("&=")
                || operator.starts_with("|=")
                || operator.starts_with("^=")
                || (operator.starts_with('=') && !operator.starts_with("=="))
            {
                return true;
            }
        }
        start = after;
    }
    false
}

/// Whether normalised judged arithmetic text carries a
/// brace-expansion spelling (`{pkg,}rel[0]=2`,
/// `{1..2}`): a word position bash brace-expands
/// before the arithmetic (`printf -v
/// a[{pkg,}rel[0]=2]`, a declaration or unset target)
/// assigns through the expanded word, while an
/// arithmetic position rejects the spelling outright,
/// and the scan does not split those positions, so the
/// spelling refuses in judged text. A parameter
/// expansion brace is not a brace expansion: the
/// carried case-modification fragment (`${w,,}rel`)
/// stays under the residual, and pattern literal text
/// is masked before this runs.
fn brace_expansion_spelling(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'{'
            && (index == 0 || bytes[index - 1] != b'$')
            && let Some(close) = text[index + 1..].find(['{', '}'])
            && bytes[index + 1 + close] == b'}'
        {
            let interior = &text[index + 1..index + 1 + close];
            if interior.contains(',') || interior.contains("..") {
                return true;
            }
        }
        index += 1;
    }
    false
}

/// Whether `name` is a shell identifier, the only form a
/// name position may carry in the modelled shape. A brace
/// or glob expansion, a subscript spelling, or any other
/// word form in a name position is unmodelled: bash
/// expands it before the builtin sees the name, so the
/// literal text does not name the variable assigned.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Whether `name` is a modelled command word: a literal
/// external command, path, or recipe function name. A
/// brace, glob, tilde, or other expansion spelling is
/// unmodelled, as is any character bash would expand or
/// split before the command runs. The `:` and `[`
/// builtins and the `.` source form are the modelled
/// punctuation names; `.` then refuses as a sourced file.
fn is_command_word(name: &str) -> bool {
    matches!(name, ":" | "[" | ".")
        || (!name.is_empty()
            && name.chars().all(|ch| {
                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '+')
            }))
}

/// The one prompt name bash prompt-expands in a
/// non-interactive recipe: `PS4`, expanded for every
/// xtrace line when `set -x` is modelled. The other
/// prompt and evaluated-string names assign nothing
/// there: `PS0`, `PS1`, and `PS2` are interactive
/// prompts, `PS3` is the `select` prompt and is not
/// expansion-evaluated, `PROMPT_COMMAND` runs only
/// interactively, `TIMEFORMAT` is a format string with
/// no expansion, `BASH_ENV` and `ENV` name a child
/// shell's startup file and evaluate nothing in the
/// sourcing shell, and a `read -p` prompt is not
/// expanded. The evaluated-string builtins (`trap`,
/// `eval`, a sourced file, a `mapfile` callback,
/// `compgen`, `complete`, `bind`, `history`, `fc`,
/// `alias`, `coproc`, `enable`, `jobs -x`) and the
/// integer and trace declaration attributes refuse in
/// their own checks.
const PROMPT_EVALUATED_NAME: &str = "PS4";

/// The special names carrying an implicit integer
/// attribute: a string assigned to one is
/// arithmetic-evaluated, so `RANDOM='pkgrel=2'`
/// assigns `pkgrel` the same way an explicit
/// `declare -i` value would. The other special names
/// assign nothing through that path: `SECONDS`,
/// `LINENO`, `EPOCHSECONDS`, and `EPOCHREALTIME` are
/// dynamic values an assignment does not evaluate,
/// `COLUMNS`, `LINES`, `HISTSIZE`, `HISTFILESIZE`,
/// `MAILCHECK`, `TMOUT`, `OPTERR`, `SHLVL`, and the
/// `COMP_*` completion names hold the assigned string
/// unevaluated, the array and readonly specials
/// (`FUNCNAME`, `BASH_SOURCE`, `PIPESTATUS`,
/// `DIRSTACK`, `GROUPS`, `PPID`, `UID`, `EUID`,
/// `SHELLOPTS`, `BASHOPTS`, `BASH_VERSINFO`) assign
/// nothing, and the remaining names are ordinary
/// string variables.
const INTEGER_SPECIAL_NAMES: &[&str] = &["RANDOM", "SRANDOM", "HISTCMD", "OPTIND"];

/// Whether `name` is a judged special: the
/// prompt-evaluated name or an integer-special name.
/// A literal assignment to one is judged on its value
/// text; a dynamic target, nameref target, loop
/// variable, or fd allocation naming one refuses,
/// because that value source is not a literal
/// assignment word the scan judges.
fn judged_special_name(name: &str) -> bool {
    name == PROMPT_EVALUATED_NAME || INTEGER_SPECIAL_NAMES.contains(&name)
}

/// Whether a literal `PS4` value prompt-expands to an
/// assignment to `pkgrel`: an arithmetic expansion, a
/// subscript, offset, or assign-default expansion
/// naming `pkgrel`, judged on the expansion's
/// evaluated parts the same way a pattern part is.
/// Prompt text itself (`pkgrel=2`, `+ $LINENO`), a
/// pattern literal, an indirect read, and a command or
/// backquote substitution (a subshell) assign nothing.
/// Single quotes do not quote in a prompt string, so
/// they are removed before judging; a carried value
/// (`PS4=$x`, `${x@P}` of a carried `x`) is the named
/// residual, not judged here.
fn prompt_value_assigns(value: &str) -> bool {
    let unquoted: String = value.chars().filter(|ch| *ch != '\'').collect();
    nested_expansion_assigns(&unquoted, 0, unquoted.len(), 0, TextRole::Pattern)
}

/// One token of an unquoted pathname pattern in a name
/// position, with quoted and escaped characters kept
/// literal: bash pathname-expands the word before the
/// builtin sees the target, so `pkgre[l]` names the
/// `pkgrel` file in the build directory, while
/// `'pkgre[l]'` and `pkgre\[l\]` name the element.
enum GlobToken {
    Literal(char),
    AnyChar,
    AnySequence,
    Class {
        negated: bool,
        items: Vec<GlobClassItem>,
    },
    /// An extglob group (`@(...)`, `?(...)`, `*(...)`,
    /// `+(...)`, `!(...)`): pathname expansion matches
    /// one filename against the alternatives the way
    /// the operator repeats them, so `pkgre@(l)` names
    /// `pkgrel` and `+(-v)` names `-v` when extglob is
    /// enabled. The scan does not track the mode, so
    /// the group is judged as a pattern either way.
    Extglob {
        operator: char,
        alternatives: Vec<Vec<GlobToken>>,
    },
}

#[derive(Clone)]
enum GlobClassItem {
    Char(char),
    /// A collating class spelling `[.c.]`: it matches
    /// `c`, and it can bound a range the way a plain
    /// character can (`[[.a.]-z]`, `[a-[.z.]]`), but a
    /// range it bounds is judged in locale collation
    /// order, not codepoint order, so that range
    /// refuses fail-closed under both polarities.
    Collating(char),
    /// An equivalence class spelling `[=c=]`: it
    /// matches `c` and, in a non-C locale, its
    /// equivalents, the other case of `c` among them
    /// (`[[=L=]]` matches `l` there, only `L` in the
    /// C locale) and the other punctuation characters
    /// when `c` is punctuation (`[[=!=]]` matches `-`
    /// there), and it cannot bound a range:
    /// `[[=a=]-z]` is a literal word in bash. A
    /// non-ASCII equivalence character can have an
    /// ASCII equivalent (`[[=ł=]]` matches `l`), so
    /// it refuses fail-closed under both polarities.
    Equivalence(char),
    Range {
        low: char,
        high: char,
        /// A collating spelling bounds the range on
        /// either side: bash judges it in locale
        /// collation order (`[a-[.0.]]` matches `l`
        /// where digits collate after letters, and
        /// `[!a-[.~.]]` matches where `~` collates
        /// before them), which the scan does not
        /// evaluate.
        collating_bound: bool,
    },
    Posix(String),
    /// A multi-character or empty equivalence or
    /// collating class the scan does not evaluate: it
    /// can match, fail-closed under both polarities.
    /// A range with a non-ASCII bound is the same
    /// class: it is judged in locale collation order
    /// (`[[.à.]-[.ÿ.]]` matches `l` in a non-C
    /// locale), which the scan does not evaluate.
    Unknown,
}

impl GlobClassItem {
    /// Whether the item refuses fail-closed under
    /// both polarities: negation must not invert it
    /// into match-nothing.
    fn unknown(&self) -> bool {
        match self {
            Self::Unknown => true,
            Self::Equivalence(ch) => !ch.is_ascii(),
            Self::Range {
                low,
                high,
                collating_bound,
            } => *collating_bound || !low.is_ascii() || !high.is_ascii(),
            _ => false,
        }
    }

    /// Whether the item matches `candidate` in one
    /// modelled mode. The folded mode is
    /// `nocaseglob` on, where a character, collating,
    /// equivalence, or range item matches
    /// case-insensitively; the exact mode is
    /// `nocaseglob` off in the C locale, where it
    /// matches only as written and an equivalence
    /// class matches only its own character. A POSIX
    /// class matches exactly in both modes
    /// (`[[:upper:]]` does not match `l` even under
    /// `nocaseglob`). Can-match is the union of the
    /// two modes: folding membership before negation
    /// would miss `pkgre[!L]`, whose negated class
    /// matches `l` exactly and assigns `pkgrel`.
    fn matches(&self, candidate: char, folded: bool, turkish: bool) -> bool {
        match self {
            Self::Char(ch) | Self::Collating(ch) => {
                if folded {
                    candidate.eq_ignore_ascii_case(ch)
                } else {
                    candidate == *ch
                }
            }
            Self::Equivalence(ch) => {
                if folded {
                    candidate.eq_ignore_ascii_case(ch)
                        || (ch.is_ascii_punctuation() && candidate.is_ascii_punctuation())
                } else {
                    candidate == *ch
                }
            }
            Self::Range { low, high, .. } => {
                if folded {
                    // Bash folds candidate and bounds to
                    // lower only: an upper-fold disjunct
                    // is redundant for a positive range
                    // and unsound under negation, where
                    // `[!#-^]` matches `M` folded to `m`
                    // outside the range. In a Turkish
                    // locale `I` has no single-byte lower
                    // fold and stays `I` while the bounds
                    // fold, so `[!A-Z]` matches `I` and
                    // `[#-A]` matches it there; that fold
                    // is a separate modelled mode, judged
                    // whole like the others, because
                    // negation must not mix locales.
                    let fold = |ch: char| {
                        if turkish && ch == 'I' {
                            'I'
                        } else {
                            ch.to_ascii_lowercase()
                        }
                    };
                    (fold(*low)..=fold(*high)).contains(&fold(candidate))
                } else {
                    (*low..=*high).contains(&candidate)
                }
            }
            Self::Posix(class) => match class.as_str() {
                "alpha" => candidate.is_ascii_alphabetic(),
                "alnum" => candidate.is_ascii_alphanumeric(),
                "digit" => candidate.is_ascii_digit(),
                "upper" => candidate.is_ascii_uppercase(),
                "lower" => candidate.is_ascii_lowercase(),
                "space" | "blank" => candidate.is_ascii_whitespace(),
                "punct" => candidate.is_ascii_punctuation(),
                "cntrl" => candidate.is_ascii_control(),
                "print" => candidate.is_ascii_graphic() || candidate == ' ',
                "graph" => candidate.is_ascii_graphic(),
                "xdigit" => candidate.is_ascii_hexdigit(),
                "word" => candidate.is_ascii_alphanumeric() || candidate == '_',
                "ascii" => candidate.is_ascii(),
                // Bash recognizes only the class names
                // above; an unrecognized name is an
                // empty class, so its negation matches.
                _ => false,
            },
            Self::Unknown => true,
        }
    }
}

/// The index of the `]` closing the bracket
/// expression opening at `start`, or `None` when it
/// never closes: the first unescaped `]` that is
/// not the first character after an optional
/// negation, skipping a POSIX, equivalence, or
/// collating class spelling whole, whose inner `]`
/// does not close the bracket (`[[.].]]` is one
/// class matching `]`), and an escaped character
/// whole (`[-avz0-9\[\]=]*` is one class matching
/// `-`, `a`, `v`, `z`, a digit, `[`, `]`, or `=`).
fn glob_class_close(chars: &[char], start: usize) -> Option<usize> {
    let mut end = start + 1;
    if matches!(chars.get(end), Some('!' | '^')) {
        end += 1;
    }
    if chars.get(end) == Some(&']') {
        end += 1;
    }
    while end < chars.len() {
        if chars[end] == '\\' && end + 1 < chars.len() {
            end += 2;
            continue;
        }
        if chars[end] == '$' && chars.get(end + 1) == Some(&'{') {
            // A parameter expansion inside the class is
            // one span: a `]` in its word does not close
            // the bracket (`[${z:-]}a]`).
            let tail: String = chars[end..].iter().collect();
            if let Some(span) = span_end(&tail, 0) {
                end += tail[..span].chars().count();
                continue;
            }
        }
        if chars[end] == '[' && matches!(chars.get(end + 1), Some(':' | '=' | '.')) {
            let marker = chars[end + 1];
            let mut class_end = end + 2;
            while class_end + 1 < chars.len()
                && !(chars[class_end] == marker && chars[class_end + 1] == ']')
            {
                class_end += 1;
            }
            if class_end + 1 < chars.len() {
                end = class_end + 2;
                continue;
            }
        }
        if chars[end] == ']' {
            return Some(end);
        }
        end += 1;
    }
    None
}

/// The pathname-pattern tokens of one raw word, with
/// quoted and escaped characters kept literal. An
/// extglob operator group is one token carrying its
/// alternatives' tokens; a group nested past the
/// bound is an any-sequence, fail-closed, rather than
/// a literal the scan would judge as one filename.
fn glob_tokens(raw: &str) -> Vec<GlobToken> {
    glob_tokens_depth(raw, 0)
}

/// The literal value of the parameter expansion at
/// the head of `chars`, and its length in characters,
/// when it is a literal default, alternate, or
/// assign-default fragment: the value decodes to
/// literal text in the merged pattern bash
/// pathname-expands (`${z:-p}[a-z]*` is `p[a-z]*`).
/// Unquoted IFS whitespace or a glob metacharacter
/// inside the value itself splits or expands before
/// that pattern judgement, so a consumed or `test`
/// word carrying one refuses in
/// `literal_fragment_value_assigns` first, and every
/// other judged position refuses the fragment as
/// indirect.
fn literal_fragment_at(chars: &[char]) -> Option<(String, usize)> {
    if chars.first() != Some(&'$') || chars.get(1) != Some(&'{') {
        return None;
    }
    let tail: String = chars.iter().collect();
    let end = span_end(&tail, 0)?;
    let value = literal_expansion_value(&tail, 0, end, 0)?;
    Some((value, tail[..end].chars().count()))
}

fn glob_tokens_depth(raw: &str, depth: usize) -> Vec<GlobToken> {
    let chars: Vec<char> = raw.chars().collect();
    let mut tokens: Vec<GlobToken> = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if matches!(chars[index], '?' | '*' | '+' | '@' | '!')
            && chars.get(index + 1) == Some(&'(')
            && let Some(close) = extglob_close(&chars, index + 1)
        {
            if depth > 16 {
                tokens.push(GlobToken::AnySequence);
            } else {
                let interior: String = chars[index + 2..close].iter().collect();
                let alternatives = split_extglob_alternatives(&interior)
                    .iter()
                    .map(|alternative| glob_tokens_depth(alternative, depth + 1))
                    .collect();
                tokens.push(GlobToken::Extglob {
                    operator: chars[index],
                    alternatives,
                });
            }
            index = close + 1;
            continue;
        }
        // An ANSI-C part merged into a pattern decodes
        // to literal characters before pathname
        // expansion (`$''[a-z]*` is the pattern
        // `[a-z]*`, `$'[-]v'` is the literal word
        // `[-]v`); an escape that could decode to an
        // arbitrary character is an any-character token,
        // fail-closed. A translated part contributes its
        // literal text the same way, the empty part
        // nothing.
        if chars[index] == '$' && chars.get(index + 1) == Some(&'\'') {
            let mut end = index + 2;
            while end < chars.len() && chars[end] != '\'' {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            let content: String = chars[index + 2..end.min(chars.len())].iter().collect();
            for unit in ansi_c_units(&content) {
                tokens.push(match unit {
                    Some(ch) => GlobToken::Literal(ch),
                    None => GlobToken::AnyChar,
                });
            }
            index = end + 1;
            continue;
        }
        if chars[index] == '$' && chars.get(index + 1) == Some(&'"') {
            index += 2;
            while index < chars.len() && chars[index] != '"' {
                if let Some((value, span)) = literal_fragment_at(&chars[index..]) {
                    tokens.extend(value.chars().map(GlobToken::Literal));
                    index += span;
                } else if chars[index] == '\\'
                    && matches!(chars.get(index + 1), Some('$' | '`' | '"' | '\\'))
                {
                    tokens.push(GlobToken::Literal(chars[index + 1]));
                    index += 2;
                } else if chars[index] == '\\' && chars.get(index + 1) == Some(&'\n') {
                    index += 2;
                } else {
                    tokens.push(GlobToken::Literal(chars[index]));
                    index += 1;
                }
            }
            index += 1;
            continue;
        }
        // A literal default, alternate, or assign-default
        // fragment merged into a pattern decodes to its
        // literal value before pathname expansion
        // (`${z:-p}[a-z]*` is the pattern `p[a-z]*`,
        // `${z:-}[-a]*` the pattern `[-a]*`); a carried
        // or computed expansion part stays the residual
        // and is literal pattern text here.
        if let Some((value, span)) = literal_fragment_at(&chars[index..]) {
            tokens.extend(value.chars().map(GlobToken::Literal));
            index += span;
            continue;
        }
        match chars[index] {
            '\'' => {
                index += 1;
                while index < chars.len() && chars[index] != '\'' {
                    tokens.push(GlobToken::Literal(chars[index]));
                    index += 1;
                }
                index += 1;
            }
            '"' => {
                index += 1;
                while index < chars.len() && chars[index] != '"' {
                    if let Some((value, span)) = literal_fragment_at(&chars[index..]) {
                        tokens.extend(value.chars().map(GlobToken::Literal));
                        index += span;
                    } else if chars[index] == '\\'
                        && matches!(chars.get(index + 1), Some('$' | '`' | '"' | '\\'))
                    {
                        tokens.push(GlobToken::Literal(chars[index + 1]));
                        index += 2;
                    } else if chars[index] == '\\' && chars.get(index + 1) == Some(&'\n') {
                        index += 2;
                    } else {
                        tokens.push(GlobToken::Literal(chars[index]));
                        index += 1;
                    }
                }
                index += 1;
            }
            '\\' => {
                if let Some(next) = chars.get(index + 1) {
                    if *next != '\n' {
                        tokens.push(GlobToken::Literal(*next));
                    }
                    index += 2;
                } else {
                    index += 1;
                }
            }
            '*' => {
                if !matches!(tokens.last(), Some(GlobToken::AnySequence)) {
                    tokens.push(GlobToken::AnySequence);
                }
                index += 1;
            }
            '?' => {
                tokens.push(GlobToken::AnyChar);
                index += 1;
            }
            '[' => {
                let Some(close) = glob_class_close(&chars, index) else {
                    tokens.push(GlobToken::Literal('['));
                    index += 1;
                    continue;
                };
                // A literal fragment inside the class
                // contributes its value's characters as
                // class members and range bounds
                // (`[${z:-a}-z]` is the class `[a-z]`).
                let decoded_content: Vec<char> = {
                    let raw_content = &chars[index + 1..close];
                    let mut decoded = Vec::new();
                    let mut at = 0;
                    while at < raw_content.len() {
                        if let Some((value, span)) = literal_fragment_at(&raw_content[at..]) {
                            decoded.extend(value.chars());
                            at += span;
                        } else {
                            decoded.push(raw_content[at]);
                            at += 1;
                        }
                    }
                    decoded
                };
                let content = &decoded_content[..];
                let (negated, content) = match content.first() {
                    Some('!' | '^') => (true, &content[1..]),
                    _ => (false, content),
                };
                fn class_atom(content: &[char], at: usize) -> (GlobClassItem, usize) {
                    if content[at] == '\\' && at + 1 < content.len() {
                        return (GlobClassItem::Char(content[at + 1]), at + 2);
                    }
                    if content[at] == '[' && matches!(content.get(at + 1), Some(':' | '=' | '.')) {
                        let marker = content[at + 1];
                        let mut class_end = at + 2;
                        while class_end + 1 < content.len()
                            && !(content[class_end] == marker && content[class_end + 1] == ']')
                        {
                            class_end += 1;
                        }
                        if class_end + 1 < content.len() {
                            let name = &content[at + 2..class_end];
                            let item = match (marker, name) {
                                (':', _) => GlobClassItem::Posix(name.iter().collect()),
                                ('.', [ch]) => GlobClassItem::Collating(*ch),
                                ('=', [ch]) => GlobClassItem::Equivalence(*ch),
                                _ => GlobClassItem::Unknown,
                            };
                            return (item, class_end + 2);
                        }
                    }
                    (GlobClassItem::Char(content[at]), at + 1)
                }
                fn range_bound(item: &GlobClassItem) -> Option<(char, bool)> {
                    match item {
                        GlobClassItem::Char(ch) => Some((*ch, false)),
                        GlobClassItem::Collating(ch) => Some((*ch, true)),
                        _ => None,
                    }
                }
                let mut items = Vec::new();
                let mut at = 0;
                while at < content.len() {
                    let (item, next) = class_atom(content, at);
                    if let Some((low, low_collating)) = range_bound(&item)
                        && content.get(next) == Some(&'-')
                        && next + 1 < content.len()
                    {
                        let (high_item, after) = class_atom(content, next + 1);
                        if let Some((high, high_collating)) = range_bound(&high_item) {
                            items.push(GlobClassItem::Range {
                                low,
                                high,
                                collating_bound: low_collating || high_collating,
                            });
                            at = after;
                            continue;
                        }
                    }
                    items.push(item);
                    at = next;
                }
                tokens.push(GlobToken::Class { negated, items });
                index = close + 1;
            }
            ch => {
                tokens.push(GlobToken::Literal(ch));
                index += 1;
            }
        }
    }
    tokens
}

/// The index of the `)` closing the extglob group
/// opening at `open`, respecting nested groups,
/// quotes, escapes, and bracket classes, or `None`
/// when it never closes and the operator is literal.
fn extglob_close(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut index = open;
    while index < chars.len() {
        if chars[index] == '$' && chars.get(index + 1) == Some(&'{') {
            // A parameter expansion inside the group is
            // one span: a parenthesis in its word is not
            // the group's nesting.
            let tail: String = chars[index..].iter().collect();
            if let Some(span) = span_end(&tail, 0) {
                index += tail[..span].chars().count();
                continue;
            }
        }
        match chars[index] {
            '\\' => index += 1,
            '\'' => {
                index += 1;
                while index < chars.len() && chars[index] != '\'' {
                    index += 1;
                }
            }
            '"' => {
                index += 1;
                while index < chars.len() && chars[index] != '"' {
                    if chars[index] == '\\' {
                        index += 1;
                    }
                    index += 1;
                }
            }
            '[' => {
                if let Some(close) = glob_class_close(chars, index) {
                    index = close;
                }
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Split an extglob group's interior at its top-level
/// `|` separators, respecting nested groups, quotes,
/// escapes, and bracket classes.
fn split_extglob_alternatives(interior: &str) -> Vec<String> {
    let chars: Vec<char> = interior.chars().collect();
    let mut alternatives = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] == '$' && chars.get(index + 1) == Some(&'{') {
            let tail: String = chars[index..].iter().collect();
            if let Some(span) = span_end(&tail, 0) {
                index += tail[..span].chars().count();
                continue;
            }
        }
        match chars[index] {
            '\\' => index += 1,
            '\'' => {
                index += 1;
                while index < chars.len() && chars[index] != '\'' {
                    index += 1;
                }
            }
            '"' => {
                index += 1;
                while index < chars.len() && chars[index] != '"' {
                    if chars[index] == '\\' {
                        index += 1;
                    }
                    index += 1;
                }
            }
            '[' => {
                if let Some(close) = glob_class_close(&chars, index) {
                    index = close;
                }
            }
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '|' if depth == 0 => {
                alternatives.push(chars[start..index].iter().collect());
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    alternatives.push(chars[start..].iter().collect());
    alternatives
}

/// Whether a token list carries an unquoted glob
/// metacharacter: a word without one is the literal
/// name itself, judged as a name, not as a pattern.
fn glob_tokens_have_meta(tokens: &[GlobToken]) -> bool {
    tokens.iter().any(|token| {
        matches!(
            token,
            GlobToken::AnyChar
                | GlobToken::AnySequence
                | GlobToken::Class { .. }
                | GlobToken::Extglob { .. }
        )
    })
}

/// The candidate positions one token list can reach
/// matching from `start` in one modelled mode: every
/// end position whose substring the whole token list
/// matches. An extglob group repeats its alternatives
/// the way its operator names, and a negated group
/// matches any substring no alternative matches.
fn glob_match_ends(
    tokens: &[GlobToken],
    candidate: &[char],
    start: usize,
    folded: bool,
    turkish: bool,
) -> std::collections::BTreeSet<usize> {
    let mut reachable = vec![vec![false; candidate.len() + 1]; tokens.len() + 1];
    reachable[0][start] = true;
    for (at, token) in tokens.iter().enumerate() {
        for used in start..=candidate.len() {
            if !reachable[at][used] {
                continue;
            }
            match token {
                GlobToken::AnySequence => {
                    for slot in reachable[at + 1].iter_mut().skip(used) {
                        *slot = true;
                    }
                }
                GlobToken::Literal(ch) => {
                    if candidate.get(used).is_some_and(|got| {
                        if folded {
                            got.eq_ignore_ascii_case(ch)
                        } else {
                            got == ch
                        }
                    }) {
                        reachable[at + 1][used + 1] = true;
                    }
                }
                GlobToken::AnyChar => {
                    if used < candidate.len() {
                        reachable[at + 1][used + 1] = true;
                    }
                }
                GlobToken::Class { negated, items } => {
                    if let Some(got) = candidate.get(used)
                        && (items.iter().any(GlobClassItem::unknown)
                            || items.iter().any(|item| item.matches(*got, folded, turkish))
                                != *negated)
                    {
                        reachable[at + 1][used + 1] = true;
                    }
                }
                GlobToken::Extglob {
                    operator,
                    alternatives,
                } => {
                    let alternative_ends = |from: usize| -> std::collections::BTreeSet<usize> {
                        alternatives
                            .iter()
                            .flat_map(|alternative| {
                                glob_match_ends(alternative, candidate, from, folded, turkish)
                            })
                            .collect()
                    };
                    let ends: std::collections::BTreeSet<usize> = match operator {
                        '@' => alternative_ends(used),
                        '?' => alternative_ends(used).into_iter().chain([used]).collect(),
                        '*' | '+' => {
                            let mut seen = std::collections::BTreeSet::new();
                            let mut frontier: Vec<usize> = if *operator == '*' {
                                vec![used]
                            } else {
                                alternative_ends(used).into_iter().collect()
                            };
                            while let Some(from) = frontier.pop() {
                                if seen.insert(from) {
                                    frontier.extend(alternative_ends(from));
                                }
                            }
                            seen
                        }
                        _ => {
                            let matched = alternative_ends(used);
                            (used..=candidate.len())
                                .filter(|end| !matched.contains(end))
                                .collect()
                        }
                    };
                    for end in ends {
                        reachable[at + 1][end] = true;
                    }
                }
            }
        }
    }
    (start..=candidate.len())
        .filter(|end| reachable[tokens.len()][*end])
        .collect()
}

/// Whether the raw word `raw`, pathname-expanded as
/// bash expands an unquoted word in a name position,
/// can match `candidate`: a glob char class, `*`, `?`,
/// or an extglob group in an unquoted part matches, a
/// quoted or escaped character is literal, and
/// can-match is the union of exact matching
/// (`nocaseglob` off in the C locale) and
/// case-insensitive matching (`nocaseglob` on),
/// because the recipe can set either mode and either
/// locale. Equivalence, collating, and POSIX class
/// spellings are judged on the characters they match
/// in each mode, an unrecognized POSIX class name
/// matching nothing so its negation matches, and a
/// multi-character or empty equivalence or collating
/// class, a non-ASCII equivalence class, and a range
/// with a non-ASCII or collating bound matching
/// fail-closed under both polarities. A pattern that
/// cannot match in either mode (`pkgre[x]`,
/// `pkgre[!l]`, `pkgre[[.].]]`, `other[0]`) names an
/// element or another variable and stays modelled.
fn glob_word_can_match(raw: &str, candidate: &str) -> bool {
    let tokens = glob_tokens(raw);
    if !glob_tokens_have_meta(&tokens) {
        return false;
    }
    let candidate: Vec<char> = candidate.chars().collect();
    [(false, false), (true, false), (true, true)]
        .into_iter()
        .any(|(folded, turkish)| {
            glob_match_ends(&tokens, &candidate, 0, folded, turkish).contains(&candidate.len())
        })
}

/// Whether the raw pattern word `raw` can expand to
/// more than one word: pathname expansion produces
/// one word per matching filename, so a pattern whose
/// language holds two filenames can shift a following
/// word out of the position the scan judged, or
/// supply the following word itself. A pattern
/// matching exactly one filename in every modelled
/// mode (`[-]1`, `[1]23`) expands to that one word; a
/// class with two possible characters, a `*`, a `?`,
/// an extglob repetition, and a literal letter beside
/// a metacharacter (the other case matches under
/// `nocaseglob`, so both files can match) can each
/// produce a second word.
fn glob_multi_match_capable(raw: &str) -> bool {
    fn tokens_multi(tokens: &[GlobToken]) -> bool {
        tokens.iter().any(|token| match token {
            GlobToken::AnyChar | GlobToken::AnySequence => true,
            GlobToken::Literal(ch) => ch.is_ascii_alphabetic(),
            GlobToken::Class { negated, items } => {
                let possible = (33u8..=126)
                    .map(char::from)
                    .filter(|candidate| {
                        items.iter().any(GlobClassItem::unknown)
                            || [(false, false), (true, false), (true, true)]
                                .into_iter()
                                .any(|(folded, turkish)| {
                                    items
                                        .iter()
                                        .any(|item| item.matches(*candidate, folded, turkish))
                                        != *negated
                                })
                    })
                    .count();
                possible > 1
            }
            GlobToken::Extglob {
                operator,
                alternatives,
            } => {
                *operator != '@'
                    || alternatives.len() > 1
                    || alternatives
                        .iter()
                        .any(|alternative| tokens_multi(alternative))
            }
        })
    }
    let tokens = glob_tokens(raw);
    glob_tokens_have_meta(&tokens) && tokens_multi(&tokens)
}

/// One assigning word shape a glob pattern is judged
/// against as a language, not as one candidate
/// filename: an option cluster grammar (`-[nf]*p`), an
/// element target whose subscript assigns
/// (`a[pkgrel=2]`), an assignment word
/// (`pkgrel=2`), a format word. A pattern that can
/// match any string of the shape can expand to a word
/// of that shape, whatever its exact spelling.
enum GlobShape {
    Literal(&'static str),
    LiteralOwned(String),
    OneOf(&'static str),
    IdentifierStart,
    IdentifierPart,
    DataStart,
    Any,
    Seq(Vec<GlobShape>),
    Alt(Vec<GlobShape>),
    Star(Box<GlobShape>),
    Plus(Box<GlobShape>),
}

struct ShapeNfa {
    transitions: Vec<Vec<(ShapePred, usize)>>,
    epsilon: Vec<Vec<usize>>,
    start: usize,
    accept: usize,
}

#[derive(Clone)]
enum ShapePred {
    Exact(char),
    OneOf(&'static str),
    IdentifierStart,
    IdentifierPart,
    DataStart,
    Any,
    Class {
        negated: bool,
        items: Vec<GlobClassItem>,
    },
}

impl ShapePred {
    fn matches(&self, candidate: char) -> bool {
        match self {
            Self::Exact(ch) => candidate == *ch || candidate.eq_ignore_ascii_case(ch),
            Self::OneOf(set) => set.contains(candidate),
            Self::IdentifierStart => candidate.is_ascii_alphabetic() || candidate == '_',
            Self::IdentifierPart => candidate.is_ascii_alphanumeric() || candidate == '_',
            Self::DataStart => candidate != '-' && candidate != '/',
            Self::Any => candidate != '/',
            Self::Class { negated, items } => {
                items.iter().any(GlobClassItem::unknown)
                    || [(false, false), (true, false), (true, true)]
                        .into_iter()
                        .any(|(folded, turkish)| {
                            items
                                .iter()
                                .any(|item| item.matches(candidate, folded, turkish))
                                != *negated
                        })
            }
        }
    }
}

impl ShapeNfa {
    fn new() -> Self {
        Self {
            transitions: vec![Vec::new()],
            epsilon: vec![Vec::new()],
            start: 0,
            accept: 0,
        }
    }

    fn state(&mut self) -> usize {
        self.transitions.push(Vec::new());
        self.epsilon.push(Vec::new());
        self.transitions.len() - 1
    }

    fn fragment(&mut self, shape: &GlobShape) -> (usize, usize) {
        match shape {
            GlobShape::Literal(text) => {
                let start = self.state();
                let mut at = start;
                for ch in text.chars() {
                    let next = self.state();
                    self.transitions[at].push((ShapePred::Exact(ch), next));
                    at = next;
                }
                (start, at)
            }
            GlobShape::LiteralOwned(text) => {
                let start = self.state();
                let mut at = start;
                for ch in text.chars() {
                    let next = self.state();
                    self.transitions[at].push((ShapePred::Exact(ch), next));
                    at = next;
                }
                (start, at)
            }
            GlobShape::OneOf(set) => self.pred_fragment(ShapePred::OneOf(set)),
            GlobShape::IdentifierStart => self.pred_fragment(ShapePred::IdentifierStart),
            GlobShape::IdentifierPart => self.pred_fragment(ShapePred::IdentifierPart),
            GlobShape::DataStart => self.pred_fragment(ShapePred::DataStart),
            GlobShape::Any => self.pred_fragment(ShapePred::Any),
            GlobShape::Seq(parts) => {
                let start = self.state();
                let mut at = start;
                for part in parts {
                    let (part_start, part_end) = self.fragment(part);
                    self.epsilon[at].push(part_start);
                    at = part_end;
                }
                (start, at)
            }
            GlobShape::Alt(parts) => {
                let start = self.state();
                let end = self.state();
                for part in parts {
                    let (part_start, part_end) = self.fragment(part);
                    self.epsilon[start].push(part_start);
                    self.epsilon[part_end].push(end);
                }
                (start, end)
            }
            GlobShape::Star(inner) => {
                let start = self.state();
                let end = self.state();
                let (inner_start, inner_end) = self.fragment(inner);
                self.epsilon[start].push(inner_start);
                self.epsilon[start].push(end);
                self.epsilon[inner_end].push(inner_start);
                self.epsilon[inner_end].push(end);
                (start, end)
            }
            GlobShape::Plus(inner) => {
                let (inner_start, inner_end) = self.fragment(inner);
                let end = self.state();
                self.epsilon[inner_end].push(inner_start);
                self.epsilon[inner_end].push(end);
                (inner_start, end)
            }
        }
    }

    fn pred_fragment(&mut self, pred: ShapePred) -> (usize, usize) {
        let start = self.state();
        let end = self.state();
        self.transitions[start].push((pred, end));
        (start, end)
    }

    fn glob_fragment(&mut self, tokens: &[GlobToken]) -> (usize, usize) {
        let start = self.state();
        let mut at = start;
        for token in tokens {
            let (token_start, token_end) = match token {
                GlobToken::Literal(ch) => self.pred_fragment(ShapePred::Exact(*ch)),
                GlobToken::AnyChar => self.pred_fragment(ShapePred::Any),
                GlobToken::AnySequence => self.fragment(&GlobShape::Star(Box::new(GlobShape::Any))),
                GlobToken::Class { negated, items } => self.pred_fragment(ShapePred::Class {
                    negated: *negated,
                    items: items.clone(),
                }),
                GlobToken::Extglob {
                    operator,
                    alternatives,
                } => {
                    if *operator == '!' {
                        self.fragment(&GlobShape::Star(Box::new(GlobShape::Any)))
                    } else {
                        let start = self.state();
                        let end = self.state();
                        for alternative in alternatives {
                            let (alt_start, alt_end) = self.glob_fragment(alternative);
                            self.epsilon[start].push(alt_start);
                            self.epsilon[alt_end].push(end);
                            if matches!(operator, '*' | '+') {
                                self.epsilon[alt_end].push(alt_start);
                            }
                        }
                        if matches!(operator, '?' | '*') {
                            self.epsilon[start].push(end);
                        }
                        (start, end)
                    }
                }
            };
            self.epsilon[at].push(token_start);
            at = token_end;
        }
        (start, at)
    }

    fn closure(&self, states: &mut std::collections::BTreeSet<usize>) {
        let mut frontier: Vec<usize> = states.iter().copied().collect();
        while let Some(state) = frontier.pop() {
            for next in &self.epsilon[state] {
                if states.insert(*next) {
                    frontier.push(*next);
                }
            }
        }
    }
}

/// Whether the raw pattern word `raw` can match some
/// string of `shape`: the product of the pattern NFA
/// and the shape NFA is non-empty. A word with no
/// glob metacharacter is one literal filename, judged
/// as that literal elsewhere, and matches no shape
/// here.
fn glob_can_match_shape(raw: &str, shape: &GlobShape) -> bool {
    let tokens = glob_tokens(raw);
    if !glob_tokens_have_meta(&tokens) {
        return false;
    }
    let mut pattern_nfa = ShapeNfa::new();
    let (pattern_start, pattern_accept) = pattern_nfa.glob_fragment(&tokens);
    pattern_nfa.start = pattern_start;
    pattern_nfa.accept = pattern_accept;
    let mut shape_nfa = ShapeNfa::new();
    let (shape_start, shape_accept) = shape_nfa.fragment(shape);
    shape_nfa.start = shape_start;
    shape_nfa.accept = shape_accept;
    let mut seen: std::collections::BTreeSet<(usize, usize)> = std::collections::BTreeSet::new();
    let mut frontier = vec![(pattern_nfa.start, shape_nfa.start)];
    while let Some((pattern_state, shape_state)) = frontier.pop() {
        let mut pattern_states = std::collections::BTreeSet::from([pattern_state]);
        pattern_nfa.closure(&mut pattern_states);
        let mut shape_states = std::collections::BTreeSet::from([shape_state]);
        shape_nfa.closure(&mut shape_states);
        for pattern_at in &pattern_states {
            for shape_at in &shape_states {
                if !seen.insert((*pattern_at, *shape_at)) {
                    continue;
                }
                if *pattern_at == pattern_nfa.accept && *shape_at == shape_nfa.accept {
                    return true;
                }
                for (pattern_pred, pattern_next) in &pattern_nfa.transitions[*pattern_at] {
                    for (shape_pred, shape_next) in &shape_nfa.transitions[*shape_at] {
                        let shares_char = (33u8..=126).map(char::from).any(|candidate| {
                            pattern_pred.matches(candidate) && shape_pred.matches(candidate)
                        });
                        if shares_char {
                            frontier.push((*pattern_next, *shape_next));
                        }
                    }
                }
            }
        }
    }
    false
}

/// The judged names as one shape alternative:
/// `pkgrel` and the judged specials.
fn judged_name_shape() -> GlobShape {
    GlobShape::Alt(
        std::iter::once("pkgrel")
            .chain(std::iter::once(PROMPT_EVALUATED_NAME))
            .chain(INTEGER_SPECIAL_NAMES.iter().copied())
            .map(GlobShape::Literal)
            .collect(),
    )
}

/// An element target whose subscript assigns
/// `pkgrel` (`a[pkgrel=2]`, `a[++pkgrel]`): a dynamic
/// target or test `-v` operand of that shape assigns
/// through the subscript bash arithmetic-evaluates,
/// and a glob pattern that can match the shape can
/// expand to such a target.
fn element_assign_shape() -> GlobShape {
    GlobShape::Seq(vec![
        GlobShape::IdentifierStart,
        GlobShape::Star(Box::new(GlobShape::IdentifierPart)),
        GlobShape::Literal("["),
        GlobShape::Star(Box::new(GlobShape::Any)),
        GlobShape::Alt(vec![
            GlobShape::Seq(vec![
                GlobShape::Literal("pkgrel"),
                GlobShape::Alt(vec![
                    GlobShape::Literal("="),
                    GlobShape::Literal("+="),
                    GlobShape::Literal("-="),
                    GlobShape::Literal("*="),
                    GlobShape::Literal("/="),
                    GlobShape::Literal("%="),
                    GlobShape::Literal("++"),
                    GlobShape::Literal("--"),
                ]),
            ]),
            GlobShape::Seq(vec![
                GlobShape::Alt(vec![GlobShape::Literal("++"), GlobShape::Literal("--")]),
                GlobShape::Literal("pkgrel"),
            ]),
        ]),
        GlobShape::Star(Box::new(GlobShape::Any)),
        GlobShape::Literal("]"),
    ])
}

/// An assignment word naming `pkgrel` or a judged
/// special, or an element assignment whose subscript
/// assigns (`pkgrel=2`, `PS4=...`, `a[pkgrel=2]=99`):
/// a declaration name word of that shape assigns, and
/// a glob pattern that is not itself assignment-like
/// in the source is pathname-expanded into it.
fn assignment_shape() -> GlobShape {
    GlobShape::Alt(vec![
        GlobShape::Seq(vec![
            judged_name_shape(),
            GlobShape::Alt(vec![GlobShape::Literal("="), GlobShape::Literal("+=")]),
            GlobShape::Star(Box::new(GlobShape::Any)),
        ]),
        GlobShape::Seq(vec![
            judged_name_shape(),
            GlobShape::Literal("["),
            GlobShape::Star(Box::new(GlobShape::Any)),
            GlobShape::Literal("]"),
            GlobShape::Alt(vec![GlobShape::Literal("="), GlobShape::Literal("+=")]),
            GlobShape::Star(Box::new(GlobShape::Any)),
        ]),
        GlobShape::Seq(vec![
            element_assign_shape(),
            GlobShape::Alt(vec![GlobShape::Literal("="), GlobShape::Literal("+=")]),
            GlobShape::Star(Box::new(GlobShape::Any)),
        ]),
    ])
}

/// A command word shape: an identifier-start word
/// (`let`, `typeset`, `pkgrel=2`) or a dot word
/// (`.`/`./script`). A pattern that can match this
/// shape can supply a command bash runs, whatever
/// builtin or function name it spells, so supply
/// judgements use the shape, not a name list.
fn command_word_shape() -> GlobShape {
    GlobShape::Alt(vec![
        GlobShape::Seq(vec![
            GlobShape::IdentifierStart,
            GlobShape::Star(Box::new(GlobShape::Any)),
        ]),
        GlobShape::Seq(vec![
            GlobShape::Literal("."),
            GlobShape::Star(Box::new(GlobShape::Any)),
        ]),
    ])
}

/// An identifier word shape, or the dot builtin: a
/// `mapfile` callback name bash evaluates per line
/// with the index and line as arguments, so any
/// identifier there can assign through those
/// arguments, not only a listed builtin name.
fn callback_word_shape() -> GlobShape {
    GlobShape::Alt(vec![
        GlobShape::Seq(vec![
            GlobShape::IdentifierStart,
            GlobShape::Star(Box::new(GlobShape::IdentifierPart)),
        ]),
        GlobShape::Literal("."),
    ])
}

/// A data word bash reads as a format or argument,
/// not as an option: a lone dash or a word not
/// starting with one.
fn data_word_shape() -> GlobShape {
    GlobShape::Alt(vec![
        GlobShape::Literal("-"),
        GlobShape::Seq(vec![
            GlobShape::DataStart,
            GlobShape::Star(Box::new(GlobShape::Any)),
        ]),
    ])
}

/// Whether the raw name word `raw`, with the literal
/// option prefix `prefix` an attached target carries
/// (`-v` in `-vpkgre[l]`), pathname-expands to
/// `pkgrel` or to a judged special name.
fn glob_name_word_assigns(raw: &str, prefix: &str) -> bool {
    std::iter::once("pkgrel")
        .chain(std::iter::once(PROMPT_EVALUATED_NAME))
        .chain(INTEGER_SPECIAL_NAMES.iter().copied())
        .any(|name| glob_word_can_match(raw, &format!("{prefix}{name}")))
}

/// The brace expansion of one raw word, in bash's
/// order, or `None` when the word carries no brace
/// expansion: bash brace-expands before pathname
/// expansion and option parsing, so `{-v,pkgrel}` is
/// the two words `-v` and `pkgrel` wherever it sits,
/// and a judged builtin's argument list is judged on
/// the expanded sequence. Quoted, escaped, and
/// parameter-expansion braces do not expand, a group
/// with no comma or sequence is literal, and nested
/// and repeated groups expand as bash expands them.
/// An expansion past the word bound is an error the
/// caller refuses fail-closed, not a truncated list.
fn brace_expand_word(raw: &str) -> Result<Option<Vec<String>>, ()> {
    brace_expand_word_depth(raw, 0)
}

fn brace_expand_word_depth(raw: &str, depth: usize) -> Result<Option<Vec<String>>, ()> {
    if depth > 32 {
        return Err(());
    }
    let Some((open, close, alternatives)) = brace_group(raw) else {
        return Ok(None);
    };
    let prefix = &raw[..open];
    let suffix = &raw[close + 1..];
    let mut expanded = Vec::new();
    for alternative in alternatives {
        let word = format!("{prefix}{alternative}{suffix}");
        match brace_expand_word_depth(&word, depth + 1)? {
            Some(words) => expanded.extend(words),
            None => expanded.push(word),
        }
        if expanded.len() > 256 {
            return Err(());
        }
    }
    Ok(Some(expanded))
}

/// The first expandable brace group in `raw`: its
/// opening and closing byte indices and its
/// alternatives, or `None` when no unquoted group
/// carries a top-level comma or a sequence. A
/// sequence group generates its values here, bounded
/// the same way the expansion is.
fn brace_group(raw: &str) -> Option<(usize, usize, Vec<String>)> {
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'\'' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    index += 1;
                }
                index += 1;
            }
            b'"' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    if bytes[index] == b'\\' {
                        index += 1;
                    }
                    index += 1;
                }
                index += 1;
            }
            b'$' if matches!(bytes.get(index + 1), Some(b'{' | b'(' | b'\'' | b'"')) => {
                index = span_end(raw, index).unwrap_or(bytes.len());
            }
            b'{' => {
                if let Some(close) = brace_close(raw, index) {
                    let interior = &raw[index + 1..close];
                    if let Some(alternatives) = brace_alternatives(interior) {
                        return Some((index, close, alternatives));
                    }
                    if let Some(values) = brace_sequence(interior) {
                        return Some((index, close, values));
                    }
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    None
}

/// The byte index of the `}` closing the brace group
/// opening at `open`, respecting nested groups,
/// quotes, escapes, and expansion spans.
fn brace_close(raw: &str, open: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut index = open;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'\'' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    index += 1;
                }
                index += 1;
            }
            b'"' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    if bytes[index] == b'\\' {
                        index += 1;
                    }
                    index += 1;
                }
                index += 1;
            }
            b'$' if matches!(bytes.get(index + 1), Some(b'{' | b'(' | b'\'' | b'"')) => {
                index = span_end(raw, index).unwrap_or(bytes.len());
            }
            b'{' => {
                depth += 1;
                index += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    None
}

/// Split a brace group's interior at its top-level
/// commas, or `None` when it carries none and is not
/// a sequence: `{x}` is a literal word.
fn brace_alternatives(interior: &str) -> Option<Vec<String>> {
    let bytes = interior.as_bytes();
    let mut alternatives = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut index = 0usize;
    let mut comma = false;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'\'' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    index += 1;
                }
                index += 1;
            }
            b'"' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    if bytes[index] == b'\\' {
                        index += 1;
                    }
                    index += 1;
                }
                index += 1;
            }
            b'$' if matches!(bytes.get(index + 1), Some(b'{' | b'(' | b'\'' | b'"')) => {
                index = span_end(interior, index).unwrap_or(bytes.len());
            }
            b'{' => {
                depth += 1;
                index += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            b',' if depth == 0 => {
                comma = true;
                alternatives.push(interior[start..index].to_owned());
                start = index + 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    if !comma {
        return None;
    }
    alternatives.push(interior[start..].to_owned());
    Some(alternatives)
}

/// The values of a brace sequence group (`{1..3}`,
/// `{a..z..2}`, `{01..03}`), or `None` when the
/// interior is not a sequence bash expands, or the
/// sequence is past the word bound: a sequence
/// supplies no judged name, so an over-bound sequence
/// staying literal in the judged sequence assigns
/// nothing the bound names.
fn brace_sequence(interior: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = interior.split("..").collect();
    let (start, end, step) = match parts.as_slice() {
        [start, end] => (*start, *end, None),
        [start, end, step] => (*start, *end, Some(*step)),
        _ => return None,
    };
    // Endpoints and the step parse as i64, the shape
    // bash arithmetic carries; the sequence arithmetic
    // runs in i128 so extreme endpoints and an
    // i64::MIN step judge mathematically instead of
    // overflowing or wrapping.
    let step: i128 = match step {
        Some(step) => i128::from(step.parse::<i64>().ok().filter(|step| *step != 0)?),
        None => 1,
    };
    if let (Ok(start_num), Ok(end_num)) = (start.parse::<i64>(), end.parse::<i64>()) {
        let (start_num, end_num) = (i128::from(start_num), i128::from(end_num));
        let step = if end_num >= start_num {
            step.abs()
        } else {
            -step.abs()
        };
        let count = ((end_num - start_num) / step).unsigned_abs() + 1;
        if count > 256 {
            return None;
        }
        let width = [start, end]
            .iter()
            .filter(|endpoint| {
                endpoint.len() > 1 && endpoint.trim_start_matches('-').starts_with('0')
            })
            .map(|endpoint| endpoint.len())
            .max()
            .unwrap_or(0);
        Some(
            (0..count)
                .map(|offset| {
                    let value = start_num + offset as i128 * step;
                    if width > 0 {
                        format!("{value:0width$}")
                    } else {
                        value.to_string()
                    }
                })
                .collect(),
        )
    } else {
        let start_char = single_char(start)?;
        let end_char = single_char(end)?;
        if !start_char.is_ascii_alphabetic() || !end_char.is_ascii_alphabetic() {
            return None;
        }
        let (start_num, end_num) = (i128::from(start_char as u32), i128::from(end_char as u32));
        let step = if end_num >= start_num {
            step.abs()
        } else {
            -step.abs()
        };
        let count = ((end_num - start_num) / step).unsigned_abs() + 1;
        if count > 256 {
            return None;
        }
        Some(
            (0..count)
                .map(|offset| {
                    u32::try_from(start_num + offset as i128 * step)
                        .ok()
                        .and_then(char::from_u32)
                        .unwrap_or('?')
                        .to_string()
                })
                .collect(),
        )
    }
}

fn single_char(text: &str) -> Option<char> {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) => Some(ch),
        _ => None,
    }
}

/// The syntax node kinds the modelled shape is built
/// from. A node kind outside this list refuses: the scan
/// judges every construct it stamps, and a construct it
/// does not name is not modelled by default.
const MODELLED_NODE_KINDS: &[&str] = &[
    "ansi_c_string",
    "arithmetic_expansion",
    "array",
    "binary_expression",
    "brace_expression",
    "c_style_for_statement",
    "case_item",
    "case_statement",
    "command",
    "command_name",
    "command_substitution",
    "comment",
    "compound_statement",
    "concatenation",
    "declaration_command",
    "do_group",
    "elif_clause",
    "else_clause",
    "expansion",
    "extglob_pattern",
    "file_descriptor",
    "file_redirect",
    "for_statement",
    "function_definition",
    "heredoc_body",
    "heredoc_content",
    "heredoc_end",
    "heredoc_redirect",
    "heredoc_start",
    "herestring_redirect",
    "if_statement",
    "list",
    "negated_command",
    "number",
    "parenthesized_expression",
    "pipeline",
    "postfix_expression",
    "prefix_expression",
    "process_substitution",
    "program",
    "raw_string",
    "redirected_statement",
    "regex",
    "simple_expansion",
    "special_variable_name",
    "string",
    "string_content",
    "subscript",
    "subshell",
    "ternary_expression",
    "test_command",
    "test_operator",
    "translated_string",
    "unary_expression",
    "unset_command",
    "variable_assignment",
    "variable_assignments",
    "variable_name",
    "while_statement",
    "word",
];

/// The modelled form of one shell word: a literal name the
/// scan can judge, or a form whose value it cannot see
/// (indirect expansion) or must not decode (ANSI-C and
/// translated quoting, whose escapes can spell a name the
/// literal text does not show). A brace expansion past
/// the word or depth bound is its own form, never an
/// indirect carried value: the expanded sequence is
/// literal text the scan cannot judge whole, so every
/// judged position refuses it fail-closed, and only a
/// position whose expanded words assign nothing (`echo`
/// arguments, a `printf --` format) models it.
#[derive(Clone)]
enum WordForm {
    Literal(String),
    Indirect,
    AnsiC,
    Translated,
    BraceOverflow,
}

/// One argument word of a judged builtin, after brace
/// expansion: bash brace-expands the argument list
/// before pathname expansion and option parsing, so
/// the builtin checks judge the expanded sequence
/// (`printf {-v,pkgrel} 2` is `printf -v pkgrel 2`,
/// `read -p {prompt,pkgrel}` is a prompt and a
/// target), while a brace argument that cannot reach
/// an assigning form (`printf {%s,x} hi`,
/// `read -p {prompt,x}`) stays modelled on the same
/// sequence. The raw word is kept for the pathname
/// judgement, which runs after brace expansion on
/// each expanded word.
#[derive(Clone)]
struct ArgWord<'t> {
    raw: String,
    form: WordForm,
    kind: &'t str,
    node: Option<tree_sitter::Node<'t>>,
}

impl ArgWord<'_> {
    fn literal(&self) -> Option<&str> {
        match &self.form {
            WordForm::Literal(text) => Some(text),
            _ => None,
        }
    }
}

/// Context a node sits in, for assignment judgement: an
/// assignment inside a conditional block, subshell, group,
/// pipeline, or arithmetic context is not the modelled
/// top-level literal.
#[derive(Clone, Copy, Default)]
struct Ctx {
    conditional: bool,
    subshell: bool,
    grouped: bool,
    joined: bool,
    negated: bool,
    arithmetic: bool,
}

/// The stamp scan over one parsed recipe. The bash parser
/// (`tree-sitter-bash`) decides syntax — heredoc bodies,
/// multiline strings, continuations between words, and
/// argument position are its nodes, not a line scan — and
/// this walk judges only the modelled shape over that
/// tree. Nothing is evaluated.
/// The role a target name plays: a dynamic assignment
/// target and a nameref target naming a judged special
/// refuse, an unset name does not.
#[derive(Clone, Copy, PartialEq)]
enum TargetKind {
    Assign,
    Unset,
    Nameref,
}

struct Scan<'a> {
    source: &'a str,
    /// Byte offset of the first function definition; the
    /// header before it carries the stricter bound.
    header_end: usize,
    /// Byte range of the single modelled literal
    /// assignment, once found.
    literal: Option<(usize, usize)>,
    declared: &'a PackageRelease,
}

impl Scan<'_> {
    fn refuse(&self, reason: &str) -> BackendError {
        BackendError::Unsupported(format!("PKGBUILD pkgrel is {reason}; refusing to stamp it"))
    }

    fn text(&self, node: tree_sitter::Node<'_>) -> &str {
        &self.source[node.byte_range()]
    }

    fn children<'t>(&self, node: tree_sitter::Node<'t>) -> Vec<tree_sitter::Node<'t>> {
        let mut cursor = node.walk();
        node.children(&mut cursor).collect()
    }

    fn named_children<'t>(&self, node: tree_sitter::Node<'t>) -> Vec<tree_sitter::Node<'t>> {
        let mut cursor = node.walk();
        node.named_children(&mut cursor).collect()
    }

    fn arguments<'t>(&self, node: tree_sitter::Node<'t>) -> Vec<tree_sitter::Node<'t>> {
        let mut cursor = node.walk();
        node.children_by_field_name("argument", &mut cursor)
            .collect()
    }

    /// The modelled form of a word node. Quoting that only
    /// groups a literal (`'eval'`, `e''val`, `\eval`) is
    /// normalised; a word carrying an expansion is
    /// indirect, and ANSI-C or translated quoting is its
    /// own class. A node kind the shape does not model as
    /// a literal word is indirect, never literal by
    /// default. Concatenation parts are judged with an
    /// explicit stack, so nesting depth is bounded by the
    /// refusal below rather than the call stack.
    fn word_form(&self, node: tree_sitter::Node<'_>) -> WordForm {
        let mut literal = String::new();
        let mut stack = vec![(node, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            if depth > 256 {
                return WordForm::Indirect;
            }
            match node.kind() {
                "ansi_c_string" => return WordForm::AnsiC,
                "translated_string" => return WordForm::Translated,
                "expansion"
                | "simple_expansion"
                | "command_substitution"
                | "arithmetic_expansion"
                | "process_substitution" => return WordForm::Indirect,
                "raw_string" => {
                    let text = self.text(node);
                    literal.push_str(
                        text.strip_prefix('\'')
                            .and_then(|rest| rest.strip_suffix('\''))
                            .unwrap_or(text),
                    );
                }
                "string" => {
                    // A double-quoted word carrying only
                    // literal content (`"a[0]"`, `"pkgrel"`)
                    // is a literal the scan can judge; a
                    // word carrying an expansion is indirect.
                    if self
                        .named_children(node)
                        .iter()
                        .any(|child| child.kind() != "string_content")
                    {
                        return WordForm::Indirect;
                    }
                    let text = self.text(node);
                    let inner = text
                        .strip_prefix('"')
                        .and_then(|rest| rest.strip_suffix('"'))
                        .unwrap_or(text);
                    literal.push_str(&unescape(inner));
                }
                "command_name" | "concatenation" => {
                    let children = self.named_children(node);
                    if children.is_empty() && node.kind() == "command_name" {
                        continue;
                    }
                    for child in children.into_iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
                "word"
                | "number"
                | "variable_name"
                | "special_variable_name"
                | "extglob_pattern"
                | "regex"
                | "brace_expression"
                | "heredoc_start"
                | "file_descriptor" => {
                    let text = self.text(node);
                    if text.contains('$') {
                        return WordForm::Indirect;
                    }
                    literal.push_str(&unescape(text));
                }
                _ => return WordForm::Indirect,
            }
        }
        WordForm::Literal(literal)
    }

    /// A word in a name position (command name, dynamic
    /// target, declaration name) must be a literal the scan
    /// can judge: ANSI-C and translated quoting can spell
    /// the name through escapes, an expansion hides it, and
    /// a continuation splitting the word is unmodelled.
    fn literal_name(
        &self,
        node: tree_sitter::Node<'_>,
        ansi: &'static str,
        translated: &'static str,
        indirect: &'static str,
    ) -> Result<String, BackendError> {
        if self.text(node).contains("\\\n") || self.text(node).contains("\\\r\n") {
            return Err(self.refuse("joined by a continuation splitting a word"));
        }
        match self.word_form(node) {
            WordForm::Literal(name) => Ok(name),
            WordForm::AnsiC => Err(self.refuse(ansi)),
            WordForm::Translated => Err(self.refuse(translated)),
            WordForm::Indirect | WordForm::BraceOverflow => Err(self.refuse(indirect)),
        }
    }

    /// Judge a literal assignment to a judged special
    /// name on its value text: a `PS4` value as
    /// prompt-expansion text, an integer-special value
    /// as arithmetic text. The value word's literal
    /// characters are judged when it has them, quoted,
    /// ANSI-C, translated, escaped, and literal
    /// default-fragment forms included; a carried or
    /// computed value (`PS4=$x`, `RANDOM=$x`, an encoded
    /// command output) is the named residual and stays
    /// modelled, while a direct assignment spelling in
    /// the value source (`RANDOM=$(echo pkgrel=2)`)
    /// refuses the same way it does in judged
    /// arithmetic text. The scan does not track whether
    /// xtrace is later enabled, a promptvars or noglob
    /// mode, an `unset`, a `declare +i`, or a local
    /// shadow of the special, so a direct literal
    /// assignment spelling refuses in those shapes too.
    fn judge_special_assignment(&self, name: &str, value_source: &str) -> Result<(), BackendError> {
        if !judged_special_name(name) {
            return Ok(());
        }
        let assigns = match literal_word(value_source, 0) {
            Some(value) => self.special_value_assigns(name, &value),
            None => pkgrel_assign_op(value_source),
        };
        if assigns {
            return Err(self.refuse(&format!(
                "assigned through a literal value assigned to {name}"
            )));
        }
        Ok(())
    }

    /// Judge an already-decoded literal value assigned
    /// to a judged special name, from a quoted
    /// declaration assignment word.
    fn judge_special_literal(&self, name: &str, value: &str) -> Result<(), BackendError> {
        if judged_special_name(name) && self.special_value_assigns(name, value) {
            return Err(self.refuse(&format!(
                "assigned through a literal value assigned to {name}"
            )));
        }
        Ok(())
    }

    fn special_value_assigns(&self, name: &str, value: &str) -> bool {
        if name == PROMPT_EVALUATED_NAME {
            prompt_value_assigns(value)
        } else {
            pkgrel_assign_op(value)
        }
    }

    /// A dynamic-assignment target word (`printf -v`,
    /// `read`, `mapfile`, `getopts`, `wait -p`), judged
    /// on the brace-expanded sequence: an
    /// identifier-validated literal name, or an element
    /// of one whose subscript assigns nothing, is
    /// modelled unless it names `pkgrel` or a judged
    /// special. An unquoted glob pattern that can match
    /// `pkgrel` or a judged special name refuses,
    /// because bash pathname-expands it first
    /// (`printf -v pkgre[l] 2` with a `pkgrel` file
    /// present), and in a position whose element
    /// subscript bash arithmetic-evaluates (`printf -v`,
    /// `read`) a pattern that can match an assigning
    /// element form (`[a-c]*` naming `a[pkgrel=2]`)
    /// refuses the same way; a quoted or escaped
    /// bracket is an element subscript and a pattern
    /// that cannot match in either modelled mode
    /// (`pkgre[x]`, `pkgre[!l]`, `pkgre[[.].]]`,
    /// `other[0]`) stays modelled. An indirect or
    /// escape-quoted target refuses as its class.
    fn check_target_word(
        &self,
        word: &ArgWord<'_>,
        assigned: &'static str,
        indirect: &'static str,
        unmodelled: &'static str,
        element_assigns: bool,
    ) -> Result<(), BackendError> {
        match &word.form {
            WordForm::Literal(name) => self.check_target_text(
                name,
                assigned,
                unmodelled,
                TargetKind::Assign,
                Some((&word.raw, "")),
                element_assigns,
            ),
            WordForm::AnsiC => {
                Err(self.refuse("assigned through ANSI-C quoting in a dynamic target"))
            }
            WordForm::Translated => {
                Err(self.refuse("assigned through translated quoting in a dynamic target"))
            }
            WordForm::Indirect | WordForm::BraceOverflow => Err(self.refuse(indirect)),
        }
    }

    /// Judge one target name text. `raw` is the raw word
    /// and its literal option prefix when bash
    /// pathname-expands the word before the builtin sees
    /// it (a dynamic target, an unset name); an
    /// assignment-like declaration or nameref value word
    /// is not pathname-expanded and carries no raw word.
    fn check_target_text(
        &self,
        name: &str,
        assigned: &'static str,
        unmodelled: &'static str,
        kind: TargetKind,
        raw: Option<(&str, &str)>,
        element_assigns: bool,
    ) -> Result<(), BackendError> {
        if let Some((raw, prefix)) = raw {
            if glob_name_word_assigns(raw, prefix) {
                return Err(self.refuse(unmodelled));
            }
            if element_assigns
                && glob_can_match_shape(
                    raw,
                    &GlobShape::Seq(vec![
                        GlobShape::LiteralOwned(prefix.to_owned()),
                        element_assign_shape(),
                    ]),
                )
            {
                return Err(self.refuse(unmodelled));
            }
        }
        let (base, subscript) = match name.split_once('[') {
            Some((base, rest)) => match split_subscript(rest) {
                Some((index, "")) if !index.is_empty() => (base, Some(index)),
                _ => {
                    let chars: Vec<char> = name.chars().collect();
                    match glob_class_close(&chars, base.chars().count()) {
                        Some(close)
                            if close == chars.len() - 1 && close > base.chars().count() + 1 =>
                        {
                            (base, Some(&name[base.len() + 1..name.len() - 1]))
                        }
                        _ => return Err(self.refuse(unmodelled)),
                    }
                }
            },
            None => (name, None),
        };
        if !is_identifier(base) {
            return Err(self.refuse(unmodelled));
        }
        if base == "pkgrel" {
            return Err(self.refuse(assigned));
        }
        if kind != TargetKind::Unset && judged_special_name(base) {
            return Err(self.refuse(&format!("assigned through a target naming {base}")));
        }
        if let Some(index) = subscript {
            self.judge_arithmetic_text(index, assigned)?;
        }
        Ok(())
    }

    /// Judge one arithmetic-evaluating text position: the
    /// text bash arithmetic-evaluates there (an expansion
    /// offset or length, a subscript, a test `-v` operand
    /// subscript, a string literal inside an arithmetic
    /// context) refuses when it directly assigns `pkgrel`,
    /// including through a nested expansion's evaluated
    /// parts inside a pattern, or carries an indirect
    /// expansion whose value the arithmetic evaluates. An
    /// indirect read inside a pattern builds the pattern
    /// and stays modelled, as does a bare variable read in
    /// the same position, the value-evaluation residual
    /// named in `stamp_pkgrel`.
    fn judge_arithmetic_text(&self, text: &str, reason: &'static str) -> Result<(), BackendError> {
        if pkgrel_assign_op(text) {
            return Err(self.refuse(reason));
        }
        Ok(())
    }

    /// Judge the subscript of one assignment word
    /// (`a[pkgrel=2]=99`, `a[pkgrel[0]=2]+=99`): the
    /// subscript is arithmetic text bash evaluates when
    /// the assignment runs, whether the word reaches
    /// the scan as a quoted declaration word or after
    /// the `time` keyword. A name-only element word
    /// (`a[pkgrel=2]`) evaluates no subscript. A word
    /// whose subscript cannot be split exactly because
    /// a command substitution inside it carries a
    /// comment, heredoc, or case construct refuses
    /// instead of skipping the judgement: the split is
    /// what tells an assignment word from a name-only
    /// element.
    fn judge_assignment_word_subscript(&self, name: &str) -> Result<(), BackendError> {
        if let Some((_, rest)) = name.split_once('[') {
            match split_subscript(rest) {
                Some((index, tail)) if tail.starts_with('=') || tail.starts_with("+=") => {
                    self.judge_arithmetic_text(index, "assigned by arithmetic in a subscript")?;
                }
                Some((_, "")) => {}
                _ if unlexable_command_substitution(name) => {
                    return Err(self.refuse("assigned by arithmetic in a subscript"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Judge an assignment word naming a judged special
    /// (`time PS4='$((pkgrel=2)) '`, a declaration
    /// assignment word) on its value text, split at the
    /// operator after the name and any subscript.
    fn judge_assignment_word_special(&self, text: &str) -> Result<(), BackendError> {
        let Some(name) = assignment_word_name(text) else {
            return Ok(());
        };
        if !judged_special_name(name) {
            return Ok(());
        }
        let rest = &text[name.len()..];
        let rest = match rest.strip_prefix('[') {
            Some(subscript) => match split_subscript(subscript) {
                Some((_, tail)) => tail,
                None => return Ok(()),
            },
            None => rest,
        };
        let value = rest
            .strip_prefix("+=")
            .or_else(|| rest.strip_prefix('='))
            .unwrap_or(rest);
        self.judge_special_assignment(name, value)
    }

    /// Judge every element subscript of one array
    /// literal from its source text. The parser's named
    /// children fragment an element whose subscript
    /// carries a backquote or whitespace
    /// (`a=([pkgrel[`echo 0`]=2]=99)`,
    /// `a=([pkgrel[0] = 2]=99)`), so no fragment is the
    /// element bash evaluates. The source scan judges
    /// an element subscript whole, split at its matching
    /// close bracket with spans skipped, wherever an
    /// element starts: at the opening parenthesis or
    /// after whitespace or a comment. A bracket inside
    /// a value word, a quoted string, or a substitution
    /// span is that value's text and assigns nothing,
    /// and an element with no assignment tail
    /// (`a=([pkgrel=2])`) is a glob value, not a
    /// subscript assignment.
    fn check_array(&self, node: tree_sitter::Node<'_>) -> Result<(), BackendError> {
        let text = self.text(node);
        let bytes = text.as_bytes();
        let mut index = 0;
        let mut boundary = true;
        while index < bytes.len() {
            let byte = bytes[index];
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                boundary = true;
                index += 1;
                continue;
            }
            if byte == b'#' && boundary {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                continue;
            }
            if byte == b'(' && index == 0 {
                boundary = true;
                index += 1;
                continue;
            }
            if byte == b'[' && boundary {
                match split_subscript(&text[index + 1..]) {
                    Some((element, tail)) => {
                        if tail.starts_with('=') || tail.starts_with("+=") {
                            self.judge_arithmetic_text(
                                element,
                                "assigned by arithmetic in a subscript",
                            )?;
                        }
                        index += 1 + element.len() + 1;
                    }
                    None if unlexable_command_substitution(text) => {
                        return Err(self.refuse("assigned by arithmetic in a subscript"));
                    }
                    None => index += 1,
                }
                boundary = false;
                continue;
            }
            if byte == b'\\' {
                // A continuation is removed, not a word
                // character: the boundary state before it
                // stands, so an element after it
                // (`b=(x \\\n[pkgrel=2]=99)`) is judged
                // as the element bash evaluates. An
                // escaped space or other escaped
                // character joins the word instead.
                if bytes.get(index + 1) == Some(&b'\n') {
                    index += 2;
                } else if bytes.get(index + 1) == Some(&b'\r')
                    && bytes.get(index + 2) == Some(&b'\n')
                {
                    index += 3;
                } else {
                    index += 2;
                    boundary = false;
                }
                continue;
            }
            if span_opener(text, index, false).is_some() {
                match span_end(text, index) {
                    Some(end) => index = end,
                    None => index += 1,
                }
                boundary = false;
                continue;
            }
            let ch_len = text[index..].chars().next().map_or(1, char::len_utf8);
            index += ch_len;
            boundary = false;
        }
        Ok(())
    }

    /// A test `-v` operand is a name position: a literal
    /// name or element whose subscript assigns nothing is
    /// a modelled read, including `pkgrel` itself; an
    /// element subscript assigning `pkgrel`, and an
    /// indirect or escape-quoted operand, refuse.
    fn check_test_v_operand(&self, node: tree_sitter::Node<'_>) -> Result<(), BackendError> {
        match self.word_form(node) {
            WordForm::Literal(text) => {
                if let Some((_, rest)) = text.split_once('[') {
                    let index = split_subscript(rest).map_or(rest, |(index, _)| index);
                    self.judge_arithmetic_text(index, "assigned by arithmetic in a test command")?;
                }
                Ok(())
            }
            WordForm::AnsiC => {
                Err(self.refuse("assigned through ANSI-C quoting in a test -v operand"))
            }
            WordForm::Translated => {
                Err(self.refuse("assigned through translated quoting in a test -v operand"))
            }
            WordForm::Indirect | WordForm::BraceOverflow => {
                Err(self.refuse("assigned through an indirect test -v operand"))
            }
        }
    }

    /// The words one redirect node carries past its
    /// destination: a file redirect's second and later
    /// destination words and a heredoc redirect's
    /// argument words are the command's following words
    /// (`time >/dev/null a[pkgrel=2]=99`,
    /// `printf <<EOF -v pkgrel x`), not destinations.
    fn redirect_extra_words<'t>(&self, node: tree_sitter::Node<'t>) -> Vec<tree_sitter::Node<'t>> {
        match node.kind() {
            "file_redirect" => {
                let mut cursor = node.walk();
                node.children_by_field_name("destination", &mut cursor)
                    .skip(1)
                    .collect()
            }
            "heredoc_redirect" => self.arguments(node),
            _ => Vec::new(),
        }
    }

    /// The command a redirected statement's trailing
    /// words belong to, through a negation, a pipeline
    /// or list's last command, and a nested redirected
    /// statement's body.
    fn redirect_target<'t>(&self, node: tree_sitter::Node<'t>) -> tree_sitter::Node<'t> {
        match node.kind() {
            "negated_command" => self
                .named_children(node)
                .first()
                .map_or(node, |child| self.redirect_target(*child)),
            "pipeline" | "list" => self
                .named_children(node)
                .last()
                .map_or(node, |child| self.redirect_target(*child)),
            "redirected_statement" => node
                .child_by_field_name("body")
                .map_or(node, |body| self.redirect_target(body)),
            _ => node,
        }
    }

    /// Walk the tree in source order, refusing the first
    /// construct outside the modelled shape. The traversal
    /// is iterative with an explicit stack and a depth
    /// bound, so unmodelled nesting refuses naming the
    /// syntax instead of overflowing the call stack. A
    /// node kind outside the modelled list refuses.
    fn walk(&mut self, root: tree_sitter::Node<'_>) -> Result<(), BackendError> {
        // The last stack element carries the words a
        // redirect interleaves into a command
        // (`declare >/dev/null pkgrel=2`,
        // `time >/dev/null a[pkgrel=2]=99`): the parser
        // surfaces them as extra redirect destinations,
        // not arguments, and bash runs them as the
        // command's words all the same, so they travel
        // with the command node they belong to.
        let mut stack = vec![(root, "", Ctx::default(), 0usize, Vec::new())];
        while let Some((node, parent, ctx, depth, mut extra_words)) = stack.pop() {
            if depth > 256 {
                return Err(self.refuse("in a recipe with unmodelled shell syntax"));
            }
            if node.is_named() && !MODELLED_NODE_KINDS.contains(&node.kind()) {
                return Err(self.refuse("in a recipe with unmodelled shell syntax"));
            }
            match node.kind() {
                "function_definition" => {
                    // The definition names the function, it
                    // does not run it: `source() { ... }`
                    // sources nothing. The name is a
                    // modelled command word; the body and
                    // the definition's redirects are
                    // scanned, because a redirect word is
                    // expanded when the function runs
                    // (`package() { true; } >${a[pkgrel=2]}`).
                    // A word after a definition redirect is
                    // not bash syntax and refuses.
                    if let Some(name) = node.child_by_field_name("name")
                        && !is_command_word(self.text(name))
                    {
                        return Err(self.refuse("assigned through an unmodelled command word"));
                    }
                    for child in self.named_children(node) {
                        if matches!(child.kind(), "file_redirect" | "heredoc_redirect")
                            && !self.redirect_extra_words(child).is_empty()
                        {
                            return Err(self.refuse("in a recipe with unmodelled shell syntax"));
                        }
                        if child.kind() != "word" {
                            stack.push((child, node.kind(), ctx, depth + 1, Vec::new()));
                        }
                    }
                    continue;
                }
                "redirected_statement" => {
                    // Words after a redirect destination
                    // are the body command's words
                    // (`printf >/dev/null -v pkgrel x`),
                    // however the parser surfaces them.
                    // They belong to a command, declaration,
                    // or unset body, through a negation or
                    // a pipeline's last command; a trailing
                    // word after a compound, conditional,
                    // loop, case, subshell, or test body is
                    // not bash syntax and refuses instead
                    // of stamping a shape bash rejects.
                    extra_words = self
                        .children(node)
                        .iter()
                        .flat_map(|child| self.redirect_extra_words(*child))
                        .collect();
                    if !extra_words.is_empty() {
                        let body = node.child_by_field_name("body");
                        let target = body.map(|body| self.redirect_target(body));
                        if !matches!(
                            target.map(|target| target.kind()),
                            Some("command" | "declaration_command" | "unset_command")
                        ) {
                            return Err(self.refuse("in a recipe with unmodelled shell syntax"));
                        }
                    }
                }
                // ANSI-C, translated, and indirect forms in
                // value and argument position are modelled
                // reads, in the header as in a function
                // body; name, command, and option positions
                // refuse them in their own checks. Inside
                // an arithmetic context an escape-quoted
                // string is arithmetic text the scan must
                // not decode, and a plain string literal is
                // arithmetic-evaluated: both are judged.
                "ansi_c_string" | "translated_string" if ctx.arithmetic => {
                    return Err(
                        self.refuse("assigned through escape quoting in an arithmetic context")
                    );
                }
                "string" | "raw_string" if ctx.arithmetic => {
                    self.judge_arithmetic_text(
                        self.text(node),
                        "assigned by arithmetic in a string literal",
                    )?;
                }
                "expansion" => self.check_expansion(node, ctx)?,
                "arithmetic_expansion" => {
                    // The interior is judged arithmetic
                    // text as a whole, not only where an
                    // assignment node surfaces: a command
                    // substitution output there is
                    // arithmetic-evaluated the same way.
                    self.judge_arithmetic_text(
                        self.text(node),
                        "assigned by arithmetic in an arithmetic expansion",
                    )?;
                }
                "compound_statement" => {
                    let opener = self
                        .children(node)
                        .first()
                        .map(|first| self.text(*first))
                        .unwrap_or_default();
                    if opener == "((" {
                        self.judge_arithmetic_text(
                            self.text(node),
                            "assigned by arithmetic in an arithmetic command",
                        )?;
                    }
                }
                "regex" => {
                    // A `[[ ... =~ ... ]]` regex is opaque
                    // text to the parser: a nested expansion
                    // inside it is evaluated to build the
                    // regex and is judged on its evaluated
                    // parts, while the regex literal assigns
                    // nothing.
                    let text = self.text(node);
                    if unlexable_command_substitution(text) {
                        return Err(self.refuse(
                            "assigned through an unmodelled command substitution in an expansion pattern",
                        ));
                    }
                    if nested_expansion_assigns(text, 0, text.len(), 0, TextRole::Pattern) {
                        return Err(self.refuse("assigned by arithmetic in a test command"));
                    }
                }
                "subscript" => {
                    // The parser's index node truncates a
                    // nested subscript assignment at the
                    // nested close bracket
                    // (`a[pkgrel[$(echo 0)]=2]=99` surfaces
                    // the index `pkgrel[$(echo 0)` and reads
                    // `=2]=99` as the assignment value), so
                    // the operator after the nested
                    // subscript is never in the judged text.
                    // Judge the full subscript text bash
                    // arithmetic-evaluates instead, split
                    // from the source at the matching close
                    // bracket, spans skipped whole: that is
                    // the same text the quoted declaration,
                    // array element, and expansion forms are
                    // judged on, so every subscript position
                    // shares the one judgement. A subscript
                    // the split cannot match exactly refuses
                    // instead of judging the truncated index.
                    let open = node.start_byte()
                        + self
                            .text(node)
                            .find('[')
                            .ok_or_else(|| self.refuse("assigned by arithmetic in a subscript"))?;
                    match split_subscript(&self.source[open + 1..]) {
                        Some((index, _)) => {
                            self.judge_arithmetic_text(
                                index,
                                "assigned by arithmetic in a subscript",
                            )?;
                        }
                        None => {
                            return Err(self.refuse("assigned by arithmetic in a subscript"));
                        }
                    }
                }
                "array" => self.check_array(node)?,
                "unary_expression" if ctx.arithmetic => {
                    // A prefix increment or decrement
                    // (`((++pkgrel))`, `((x=++"pkgrel"))`)
                    // parses as a unary expression, not a
                    // prefix expression.
                    self.check_arithmetic(node)?;
                }
                "unary_expression" => {
                    // A test `-v` operand subscript is
                    // arithmetic-evaluated in `[[ ... ]]`
                    // and in the quoted `[ -v "a[0]" ]`
                    // form the parser reads as a test
                    // command; the unquoted bracket form
                    // does not parse and refuses as
                    // unmodelled syntax.
                    let children = self.named_children(node);
                    if children.first().is_some_and(|operator| {
                        operator.kind() == "test_operator" && self.text(*operator) == "-v"
                    }) && let Some(operand) = children.get(1)
                    {
                        self.check_test_v_operand(*operand)?;
                    }
                }
                "binary_expression" => {
                    // A `[[ ... ]]` arithmetic comparison
                    // evaluates its operands:
                    // `[[ pkgrel=2 -eq 2 ]]` assigns. An
                    // arithmetic-context assignment is
                    // judged by the same arm through
                    // `check_arithmetic`.
                    let operator = node.child_by_field_name("operator");
                    if operator.is_some_and(|operator| operator.kind() == "test_operator") {
                        let operator = operator.map(|operator| self.text(operator));
                        if matches!(
                            operator,
                            Some("-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge")
                        ) {
                            for side in ["left", "right"] {
                                if let Some(operand) = node.child_by_field_name(side) {
                                    match self.word_form(operand) {
                                        WordForm::Literal(text) => {
                                            self.judge_arithmetic_text(
                                                &text,
                                                "assigned by arithmetic in a test command",
                                            )?;
                                        }
                                        WordForm::AnsiC => {
                                            return Err(self.refuse(
                                                "assigned through ANSI-C quoting in a test command",
                                            ));
                                        }
                                        WordForm::Translated => {
                                            return Err(self.refuse(
                                                "assigned through translated quoting in a test command",
                                            ));
                                        }
                                        // An expansion operand
                                        // is judged on its
                                        // source text: a direct
                                        // assignment spelling
                                        // inside it
                                        // (`pkgrel[${y/[/z}]=2`)
                                        // or an indirect
                                        // expansion carrying a
                                        // value into the
                                        // arithmetic refuses,
                                        // while a carried value
                                        // (`$v`) is the named
                                        // residual.
                                        WordForm::Indirect | WordForm::BraceOverflow => {
                                            let operand_text = self.text(operand);
                                            if nested_expansion_assign_kind(
                                                operand_text,
                                                0,
                                                operand_text.len(),
                                                0,
                                                TextRole::Arithmetic,
                                            ) == AssignKind::Indirect
                                            {
                                                return Err(self.refuse(
                                                    "assigned through an indirect operand in a test command",
                                                ));
                                            }
                                            self.judge_arithmetic_text(
                                                operand_text,
                                                "assigned by arithmetic in a test command",
                                            )?;
                                        }
                                    }
                                }
                            }
                        }
                    } else if ctx.arithmetic {
                        self.check_arithmetic(node)?;
                    }
                }
                "postfix_expression" | "prefix_expression" if ctx.arithmetic => {
                    self.check_arithmetic(node)?;
                }
                "variable_assignment" => self.check_assignment(node, parent, ctx)?,
                "declaration_command" => {
                    let keyword = self
                        .children(node)
                        .first()
                        .map(|child| self.text(*child).to_owned())
                        .unwrap_or_default();
                    let mut args: Vec<_> = self
                        .named_children(node)
                        .into_iter()
                        .chain(extra_words.iter().copied())
                        .filter(|arg| !self.is_fd_alloc_arg(*arg))
                        .collect();
                    args.sort_by_key(|arg| arg.start_byte());
                    self.check_declaration(&keyword, &args)?;
                }
                "unset_command" => {
                    let mut args: Vec<_> = self
                        .named_children(node)
                        .into_iter()
                        .chain(extra_words.iter().copied())
                        .filter(|arg| !self.is_fd_alloc_arg(*arg))
                        .collect();
                    args.sort_by_key(|arg| arg.start_byte());
                    self.check_unset(&args)?;
                }
                "test_command" => {
                    // The `[ ... ]` form is the `test`
                    // builtin: a literal fragment value
                    // there word-splits and pathname-
                    // expands the same way
                    // (`[ ${z:- -v a[pkgrel=2]} ]`), while
                    // `[[ ... ]]` does neither and its
                    // operands are judged by the unary and
                    // binary arms.
                    let opener = self
                        .children(node)
                        .first()
                        .map(|child| self.text(*child))
                        .unwrap_or_default();
                    if opener == "["
                        && (shell_words(self.text(node))
                            .iter()
                            .any(|word| bracket_word_fragment_assigns(word))
                            || self.merged_args(&extra_words).iter().any(|run| {
                                let raw: String = run.iter().map(|word| self.text(*word)).collect();
                                bracket_word_fragment_assigns(&raw)
                            }))
                    {
                        return Err(self.refuse("assigned through an unmodelled test option"));
                    }
                }
                "command" => self.check_command(node, &extra_words)?,
                "for_statement" => {
                    if let Some(variable) = node.child_by_field_name("variable") {
                        if !is_identifier(self.text(variable)) {
                            return Err(self.refuse(
                                "assigned through an unmodelled word form in a loop variable",
                            ));
                        }
                        if judged_special_name(self.text(variable)) {
                            return Err(self.refuse(&format!(
                                "assigned through a loop variable naming {}",
                                self.text(variable)
                            )));
                        }
                        if self.text(variable) == "pkgrel" {
                            let keyword = self
                                .children(node)
                                .first()
                                .map(|child| self.text(*child))
                                .unwrap_or_default();
                            return Err(self.refuse(if keyword == "select" {
                                "assigned as a select loop variable"
                            } else {
                                "assigned as a for loop variable"
                            }));
                        }
                    }
                }
                _ => {}
            }
            let children = self.children(node);
            let mut framed = Vec::with_capacity(children.len());
            for child in children {
                let mut child_ctx = ctx;
                match node.kind() {
                    "if_statement" | "while_statement" | "case_statement" | "do_group"
                    | "case_item" | "elif_clause" | "else_clause" => {
                        child_ctx.conditional = true;
                    }
                    "for_statement" if child.kind() == "do_group" => {
                        child_ctx.conditional = true;
                    }
                    "c_style_for_statement" => {
                        if child.kind() == "do_group" {
                            child_ctx.conditional = true;
                        } else {
                            child_ctx.arithmetic = true;
                        }
                    }
                    "subshell" | "command_substitution" | "process_substitution" => {
                        child_ctx.subshell = true;
                    }
                    "compound_statement" => {
                        let opener = self
                            .children(node)
                            .first()
                            .map(|first| self.text(*first))
                            .unwrap_or_default();
                        if opener == "((" {
                            child_ctx.arithmetic = true;
                        } else if opener == "{" {
                            child_ctx.grouped = true;
                        }
                    }
                    "arithmetic_expansion" => child_ctx.arithmetic = true,
                    "pipeline" | "list" => child_ctx.joined = true,
                    "negated_command" => child_ctx.negated = true,
                    _ => {}
                }
                // Redirect words travel to the body
                // command they belong to: the redirected
                // statement's body, then through a
                // negation or a pipeline's last command.
                let target = self.redirect_target(node);
                let child_extra = if !extra_words.is_empty()
                    && matches!(
                        node.kind(),
                        "redirected_statement" | "negated_command" | "pipeline" | "list"
                    )
                    && child.start_byte() <= target.start_byte()
                    && target.end_byte() <= child.end_byte()
                {
                    extra_words.clone()
                } else {
                    Vec::new()
                };
                framed.push((child, node.kind(), child_ctx, depth + 1, child_extra));
            }
            stack.extend(framed.into_iter().rev());
        }
        Ok(())
    }

    /// A parameter expansion assigning `pkgrel`
    /// (`${pkgrel:=2}`, `${pkgrel[0]:=2}`) or assigning
    /// through an indirect name (`${!r:=2}`) refuses,
    /// and an assign-default expansion naming a judged
    /// special is judged on its literal word. The
    /// subscript and the substring offset and length are
    /// arithmetic-evaluating text positions and are judged
    /// the same way; offset spellings the parser cannot
    /// parse (`${x:pkgrel=2:1}`) refuse as unmodelled
    /// syntax before this check. A default, assign, or
    /// alternate word is not arithmetic and stays
    /// modelled, as do indirect and ordinary reads in the
    /// header and in a function body. The pattern, trim,
    /// case-modification, and error-word parts are not
    /// surfaced as nodes by the parser, so a nested
    /// expansion there is judged on its evaluated parts
    /// the same way: only the pattern literal assigns
    /// nothing. A comment, heredoc, or case construct
    /// inside a command substitution in one of those
    /// parts is outside the span lexer's bound and
    /// refuses instead of guessing where the span ends.
    /// An indirect expansion inside an arithmetic context
    /// refuses: its value is arithmetic text the scan
    /// cannot see.
    fn check_expansion(&self, node: tree_sitter::Node<'_>, ctx: Ctx) -> Result<(), BackendError> {
        let text = self.text(node);
        let Some(inner) = text
            .strip_prefix("${")
            .and_then(|rest| rest.strip_suffix('}'))
        else {
            return Ok(());
        };
        let (indirect, rest) = match inner.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        if indirect && ctx.arithmetic {
            return Err(
                self.refuse("assigned through an indirect expansion in an arithmetic context")
            );
        }
        // The length form `${#name}` / `${#name[subscript]}`:
        // the `#` is part of the form only when a name and
        // nothing but an optional subscript follow.
        let rest = match rest.strip_prefix('#') {
            Some(after)
                if after.chars().next().is_some_and(|c| {
                    c.is_ascii_alphanumeric() || c == '_' || c == '@' || c == '*'
                }) =>
            {
                after
            }
            _ => rest,
        };
        let name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let (name, mut after) = if name_len == 0 && !rest.is_empty() {
            // A special parameter name (`@`, `*`, `#`, ...).
            rest.split_at(rest.chars().next().map_or(0, char::len_utf8))
        } else {
            rest.split_at(name_len)
        };
        if let Some(subscript) = after.strip_prefix('[') {
            match split_subscript(subscript) {
                Some((index, tail)) => {
                    self.judge_arithmetic_text(index, "assigned by arithmetic in a subscript")?;
                    after = tail;
                }
                None if unlexable_command_substitution(text) => {
                    return Err(self.refuse("assigned by arithmetic in a subscript"));
                }
                None => {}
            }
        }
        // A substring offset and length (`${x:1:2}`) is
        // arithmetic text; `:-`, `:=`, `:?`, and `:+` open
        // a word that is not arithmetic.
        if let Some(offset) = after.strip_prefix(':')
            && !offset.starts_with(['-', '=', '?', '+'])
            && !offset.is_empty()
        {
            self.judge_arithmetic_text(offset, "assigned by arithmetic in an expansion offset")?;
        }
        let assigns =
            after.starts_with(":=") || (after.starts_with('=') && !after.starts_with("=="));
        if assigns && indirect {
            return Err(self.refuse("assigned by an indirect parameter expansion"));
        }
        if assigns && name == "pkgrel" {
            return Err(self.refuse("assigned by a parameter expansion"));
        }
        if assigns
            && judged_special_name(name)
            && let Some(parts) = parse_parameter_expansion(text, 0, text.len())
            && let Some((part_start, part_end)) = parts.part
        {
            self.judge_special_assignment(name, &text[part_start..part_end])?;
        }
        if let Some(parts) = parse_parameter_expansion(text, 0, text.len())
            && matches!(
                parts.operator,
                ExpansionOperator::Pattern
                    | ExpansionOperator::Trim
                    | ExpansionOperator::CaseMod
                    | ExpansionOperator::Error
            )
            && let Some((part_start, part_end)) = parts.part
        {
            if unlexable_command_substitution(&text[part_start..part_end]) {
                return Err(self.refuse(
                    "assigned through an unmodelled command substitution in an expansion pattern",
                ));
            }
            if nested_expansion_assigns(text, part_start, part_end, 0, TextRole::Pattern) {
                return Err(self.refuse("assigned by arithmetic in an expansion pattern"));
            }
        }
        Ok(())
    }

    /// An arithmetic assignment to `pkgrel` in an
    /// arithmetic context (`((pkgrel=2))`, `$((pkgrel++))`,
    /// `$[pkgrel=2]`, a C-style for loop) refuses. The
    /// assigned operand is judged quote-normalised, as in
    /// `pkgrel_assign_op`: `(("pkgrel"=2))` and
    /// `((x=++"pkgrel"))` assign the same way. A chained
    /// assignment (`((x=pkgrel=2))`) parses left-nested,
    /// so an assignment operator judges its whole text
    /// quote-normalised; a bare read on the right
    /// (`((x=pkgrel))`) carries no operator after the
    /// name and stays modelled.
    fn check_arithmetic(&self, node: tree_sitter::Node<'_>) -> Result<(), BackendError> {
        let names_pkgrel = |text: &str| {
            // The same normalisation judged arithmetic
            // text gets: quotes stripped, escaped
            // brackets and ANSI-C escapes decoded, and
            // a continuation removed joining the name
            // (`++"pkg\\\nrel"` in a C-style for header,
            // where no whole-text judgement runs).
            let normalised = normalise_arithmetic_text(text);
            let normalised: String = normalised
                .chars()
                .filter(|ch| !matches!(ch, '"' | '\''))
                .collect();
            let normalised = normalised.trim();
            normalised == "pkgrel" || normalised.starts_with("pkgrel[")
        };
        let assigns = match node.kind() {
            "binary_expression" => {
                let operator = node
                    .child_by_field_name("operator")
                    .map(|child| self.text(child))
                    .unwrap_or_default();
                let left = node
                    .child_by_field_name("left")
                    .map(|child| self.text(child))
                    .unwrap_or_default();
                matches!(
                    operator,
                    "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=" | "&=" | "|=" | "^="
                ) && (names_pkgrel(left) || pkgrel_assign_op(self.text(node)))
            }
            _ => {
                let operator = node
                    .child_by_field_name("operator")
                    .map(|child| self.text(child))
                    .unwrap_or_default();
                matches!(operator, "++" | "--")
                    && self.named_children(node).first().is_some_and(|operand| {
                        names_pkgrel(self.text(*operand)) || pkgrel_assign_op(self.text(*operand))
                    })
            }
        };
        if assigns {
            return Err(self.refuse("assigned by an arithmetic command"));
        }
        Ok(())
    }

    /// One `name=value` assignment. The name is an
    /// identifier-validated literal. Only the single
    /// literal top-level `pkgrel=` line is modelled; an
    /// assignment prefix to a modelled command
    /// (`pkgrel=2 true`) assigns nothing in the shell and
    /// is modelled, a prefix to a special builtin refuses
    /// in `check_command`, and every other `pkgrel`
    /// assignment refuses naming its context. Assignments
    /// to other names are modelled, a literal value
    /// assigned to a judged special judged on its text;
    /// their values are still walked.
    fn check_assignment(
        &mut self,
        node: tree_sitter::Node<'_>,
        parent: &str,
        ctx: Ctx,
    ) -> Result<(), BackendError> {
        let Some(name_node) = node.child_by_field_name("name") else {
            return Err(self.refuse("assigned through an unmodelled word form in an assignment"));
        };
        let base_name = if name_node.kind() == "subscript" {
            name_node
                .child_by_field_name("name")
                .map(|name| self.text(name))
                .unwrap_or_default()
        } else {
            self.text(name_node)
        };
        if !is_identifier(base_name) {
            return Err(self.refuse("assigned through an unmodelled word form in an assignment"));
        }
        if judged_special_name(base_name)
            && let Some(value) = node.child_by_field_name("value")
        {
            // A literal assignment to `PS4` or an
            // integer special is judged on its value
            // text in every position, an assignment
            // prefix included: a prefix to a recipe
            // function sets the prompt the function
            // traces with, and the scan does not split
            // prefix positions.
            self.judge_special_assignment(base_name, self.text(value))?;
        }
        let is_pkgrel = self.text(name_node) == "pkgrel"
            || (name_node.kind() == "subscript"
                && name_node
                    .child_by_field_name("name")
                    .is_some_and(|name| self.text(name) == "pkgrel"));
        if !is_pkgrel {
            return Ok(());
        }
        if parent == "command" {
            // An environment prefix for one command; the
            // shell variable does not change for a modelled
            // command. A prefix to a special builtin, whose
            // assignment can persist, refuses in
            // `check_command`.
            return Ok(());
        }
        if parent == "declaration_command" {
            return Err(self.refuse("assigned through a declaration"));
        }
        if name_node.kind() == "subscript"
            || node
                .child_by_field_name("value")
                .is_some_and(|value| value.kind() == "array")
        {
            return Err(self.refuse("assigned as an array"));
        }
        if self
            .children(node)
            .iter()
            .any(|child| self.text(*child) == "+=")
        {
            return Err(self.refuse("assigned by appending to the literal"));
        }
        if parent == "c_style_for_statement" {
            return Err(self.refuse("assigned by an arithmetic command"));
        }
        if node.start_byte() >= self.header_end {
            return Err(self.refuse("assigned after a function definition"));
        }
        if ctx.subshell {
            return Err(self.refuse("assigned inside a subshell or parenthesised construct"));
        }
        if ctx.grouped {
            return Err(self.refuse("assigned inside a grouped construct"));
        }
        if ctx.conditional {
            return Err(self.refuse("assigned inside a conditional block"));
        }
        if ctx.joined {
            return Err(self.refuse("joined to the previous command by a continuation"));
        }
        if ctx.negated {
            return Err(self.refuse("assigned in a negated command"));
        }
        if parent != "program" {
            // An assignment joined to the previous
            // statement by a continuation
            // (`pkgname=hello \\<newline>pkgrel=1`) is
            // part of that statement, not the literal line.
            let before = self.source[..node.start_byte()].trim_end();
            if before.ends_with('\\') {
                return Err(self.refuse("joined to the previous command by a continuation"));
            }
            return Err(self.refuse("not a single literal top-level assignment"));
        }
        if node.start_position().column != 0 {
            return Err(self.refuse("assigned indented, not at column zero"));
        }
        if self.literal.is_some() {
            return Err(self.refuse("assigned more than once"));
        }
        // The line carries the assignment alone, with at
        // most a trailing semicolon and comment: a trailing
        // command is a different shape.
        let line_end = self.source[node.end_byte()..]
            .find('\n')
            .map(|offset| node.end_byte() + offset)
            .unwrap_or(self.source.len());
        let trailing = self.source[node.end_byte()..line_end].trim();
        let trailing = trailing
            .strip_prefix(';')
            .map(str::trim)
            .unwrap_or(trailing);
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(self.refuse("not a single literal top-level assignment"));
        }
        let Some(value) = node.child_by_field_name("value") else {
            return Err(self.refuse("not a literal pkgrel"));
        };
        let literal = match value.kind() {
            "number" | "word" => {
                let text = self.text(value);
                if text.contains('\\') || text.contains('$') {
                    return Err(self.refuse("not a literal pkgrel"));
                }
                text.to_owned()
            }
            "raw_string" | "string" if value.named_child_count() == 0 => {
                match self.word_form(value) {
                    WordForm::Literal(text) => text,
                    _ => return Err(self.refuse("not a literal pkgrel")),
                }
            }
            _ => return Err(self.refuse("not a literal pkgrel")),
        };
        let original = PackageRelease::from_str(&literal)
            .ok()
            .filter(|parsed| parsed.to_string() == literal)
            .ok_or_else(|| self.refuse("not a literal pkgrel"))?;
        if &original != self.declared {
            return Err(BackendError::Unsupported(format!(
                "PKGBUILD pkgrel {original} does not match the .SRCINFO \
                 pkgrel {}; refusing to stamp a recipe whose \
                 declaration disagrees with it",
                self.declared
            )));
        }
        self.literal = Some((node.start_byte(), node.end_byte()));
        Ok(())
    }

    /// The brace-expanded argument words of a command:
    /// adjacent argument nodes form one shell word the
    /// parser split (`declare pkgre{l,}=2` is a name node
    /// beside a concatenation, `set [\+]e -o posix` a
    /// `[` word beside a `\+]e` concatenation), so each
    /// run of adjacent arguments merges and the merged
    /// word is judged whole, brace expansion included: a
    /// literal word carrying a brace expansion is the
    /// sequence bash expands it to, an expansion past
    /// the word bound is an indirect word the option
    /// and name checks refuse fail-closed, and every
    /// other word is itself. Every builtin judge reads
    /// its sequence through here, so a split spelling
    /// judges the same as the word bash expands it to
    /// in option, consumed, target, and name positions
    /// alike.
    fn arg_words<'t>(&self, args: &[tree_sitter::Node<'t>]) -> Vec<ArgWord<'t>> {
        self.merged_args(args)
            .iter()
            .flat_map(|run| {
                let raw: String = run.iter().map(|node| self.text(*node)).collect();
                let form = self.merged_form(run);
                let kind = run.first().map_or("word", |node| node.kind());
                let node = if run.len() == 1 { Some(run[0]) } else { None };
                self.brace_expanded(raw, form, kind, node)
            })
            .collect()
    }

    fn brace_expanded<'t>(
        &self,
        raw: String,
        form: WordForm,
        kind: &'t str,
        node: Option<tree_sitter::Node<'t>>,
    ) -> Vec<ArgWord<'t>> {
        // An ANSI-C, translated, or literal default,
        // alternate, or assign-default part merged into a
        // brace word is literal deterministic text, not a
        // carried value: bash brace-expands the rest of
        // the merged word (`read -p $''{prompt,pkgrel}`
        // and `read -p ${z:-}{prompt,pkgrel}` are a prompt
        // and a target), so the merged word is judged on
        // its expansion the same way a literal word is,
        // overflow included. A carried or computed part
        // stays the residual.
        if !matches!(
            form,
            WordForm::Literal(_) | WordForm::AnsiC | WordForm::Translated
        ) && !literal_fragment_word(&raw)
        {
            return vec![ArgWord {
                raw,
                form,
                kind,
                node,
            }];
        }
        match brace_expand_word(&raw) {
            Ok(Some(words)) => words
                .into_iter()
                .filter(|word| !word.is_empty())
                .map(classify_expanded_word)
                .collect(),
            Ok(None) => vec![ArgWord {
                raw,
                form,
                kind,
                node,
            }],
            Err(()) => vec![ArgWord {
                raw,
                form: WordForm::BraceOverflow,
                kind: "word",
                node: None,
            }],
        }
    }

    /// Judge a consumed option-argument word
    /// (`read -p <word>`, `mapfile -d <word>`, a
    /// `getopts` optstring) for expansion shifting a
    /// judged name into the target position after it:
    /// the argument is one word in the source, but a
    /// pattern matching two filenames expands to the
    /// argument and a target (`read -p [a-z]* x` with
    /// `a` and `pkgrel` present reads into `pkgrel`),
    /// a literal fragment value carrying unquoted IFS
    /// whitespace or a glob metacharacter splits or
    /// expands the same way (`read -p ${z:-*} x`,
    /// `mapfile -d ${z:-x -C} typeset`), and a brace
    /// expansion past the bound expands to the
    /// argument and targets the scan cannot judge
    /// whole. Where the target's element
    /// subscript is arithmetic-evaluated (`read`), a
    /// pattern that can match an assigning element
    /// form shifts that form into the target the
    /// same way. A pattern that cannot match a
    /// judged name or assigning element form, or
    /// matches exactly one filename, is the argument
    /// it names and stays modelled.
    fn check_consumed_glob(
        &self,
        word: &ArgWord<'_>,
        reason: &'static str,
        element_assigns: bool,
    ) -> Result<(), BackendError> {
        if matches!(word.form, WordForm::BraceOverflow) {
            return Err(self.refuse(reason));
        }
        if literal_fragment_value_assigns(&word.raw, FragmentValuePosition::Consumed) {
            return Err(self.refuse(reason));
        }
        // An escape-quoted or literal default, alternate,
        // or assign-default part merged into a pattern
        // (`read -p $''[a-z]*`, `read -p ${z:-p}[a-z]* x`)
        // decodes to literal text before pathname
        // expansion, so the pattern is judged the same
        // way a literal pattern is; a carried or computed
        // part stays the residual.
        if (matches!(
            word.form,
            WordForm::Literal(_) | WordForm::AnsiC | WordForm::Translated
        ) || literal_fragment_word(&word.raw))
            && glob_multi_match_capable(&word.raw)
            && (glob_name_word_assigns(&word.raw, "")
                || (element_assigns && glob_can_match_shape(&word.raw, &element_assign_shape())))
        {
            return Err(self.refuse(reason));
        }
        Ok(())
    }

    fn merged_args<'t>(&self, args: &[tree_sitter::Node<'t>]) -> Vec<Vec<tree_sitter::Node<'t>>> {
        let mut merged: Vec<Vec<tree_sitter::Node<'t>>> = Vec::new();
        for arg in args {
            match merged.last_mut() {
                Some(run)
                    if run
                        .last()
                        .is_some_and(|last| last.end_byte() == arg.start_byte()) =>
                {
                    run.push(*arg);
                }
                _ => merged.push(vec![*arg]),
            }
        }
        merged
    }

    /// The modelled form of one merged argument word. A
    /// translated word in argument position parses as a
    /// `$` token beside a string, so the run text decides
    /// that form; other runs take the first non-literal
    /// part's form, or the concatenated literal.
    fn merged_form(&self, run: &[tree_sitter::Node<'_>]) -> WordForm {
        let text: String = run.iter().map(|node| self.text(*node)).collect();
        if text.starts_with("$\"") {
            return WordForm::Translated;
        }
        if text.starts_with("$'") {
            return WordForm::AnsiC;
        }
        let mut literal = String::new();
        for node in run {
            match self.word_form(*node) {
                WordForm::Literal(part) => literal.push_str(&part),
                form => return form,
            }
        }
        WordForm::Literal(literal)
    }

    /// Whether one escape-quoted word could spell the
    /// `printf -v` option, judged part by part on its
    /// raw text: a literal part contributes its text,
    /// an ANSI-C part its decoded units (an escape that
    /// could decode to `-` or `v` is an unknown unit),
    /// a translated or plain quoted part its literal
    /// text, and an expansion part an unknown unit that
    /// could supply the spelling. Judging the raw
    /// source instead would let a quote boundary hide
    /// the spelling (`$'-'v`, `-$'v'`, `$''-v`,
    /// `$"-"v`, `$'-''v'`). Only the first two units
    /// decide the option spelling; a format whose first
    /// units cannot spell `-v` (`$'%s\n'`) stays
    /// modelled.
    fn word_could_spell_v(&self, word: &ArgWord<'_>) -> bool {
        let units = self.word_units(word, 2);
        matches!(units.first(), Some(None) | Some(Some('-')))
            && (matches!(units.get(1), Some(None) | Some(Some('v')))
                || (units.len() == 1 && units[0].is_none()))
    }

    /// Whether one deterministic word can spell one of
    /// `targets` in a `test` sequence position, in every
    /// spelling bash word-expands before `test` parses
    /// its expression: the literal, quoted, or escaped
    /// text, a glob pattern that can match the target
    /// (`[-]a`, `-[a]`, `?a`, `[!x]a`, an ANSI-C,
    /// translated, or literal fragment part merged into
    /// the pattern included), a literal default fragment
    /// decoded to the target, and an ANSI-C or translated
    /// word judged on its decoded units the same way the
    /// `printf -v` spelling is, an unknown unit supplying
    /// the character it stands for (`$'\\x2d'a`). A
    /// carried or computed word spells nothing here and
    /// stays under the residual.
    fn word_can_spell(&self, word: &ArgWord<'_>, targets: &[&str]) -> bool {
        if word.literal().is_some_and(|text| targets.contains(&text)) {
            return true;
        }
        // A literal default fragment merged into the
        // word decodes to the target it spells
        // (`test x = x ${z:-}-a $''-v a[pkgrel=2]`).
        if literal_fragment_word(&word.raw)
            && let Some(text) = literal_word(&word.raw, 0)
            && targets.contains(&text.as_str())
        {
            return true;
        }
        if (matches!(
            word.form,
            WordForm::Literal(_) | WordForm::AnsiC | WordForm::Translated
        ) || literal_fragment_word(&word.raw))
            && targets
                .iter()
                .any(|target| glob_word_can_match(&word.raw, target))
        {
            return true;
        }
        if !matches!(word.form, WordForm::AnsiC | WordForm::Translated) {
            return false;
        }
        let limit = targets.iter().map(|target| target.len()).max().unwrap_or(0) + 1;
        let units = self.word_units(word, limit);
        targets.iter().any(|target| {
            units.len() == target.len()
                && units
                    .iter()
                    .zip(target.chars())
                    .all(|(unit, ch)| unit.is_none_or(|unit| unit == ch))
        })
    }

    /// The first `limit` decoded units of one word,
    /// part by part on its raw text.
    fn word_units(&self, word: &ArgWord<'_>, limit: usize) -> Vec<Option<char>> {
        let raw = &word.raw;
        let bytes = raw.as_bytes();
        let mut units: Vec<Option<char>> = Vec::new();
        let mut index = 0;
        while index < bytes.len() && units.len() < limit {
            match bytes[index] {
                b'\\' => {
                    if let Some(next) = raw[index + 1..].chars().next() {
                        if next != '\n' {
                            units.push(Some(next));
                        }
                        index += 1 + next.len_utf8();
                    } else {
                        index += 1;
                    }
                }
                b'\'' => {
                    index += 1;
                    while index < bytes.len() && bytes[index] != b'\'' && units.len() < limit {
                        let ch = raw[index..].chars().next().unwrap_or('?');
                        units.push(Some(ch));
                        index += ch.len_utf8();
                    }
                    while index < bytes.len() && bytes[index] != b'\'' {
                        index += 1;
                    }
                    index += 1;
                }
                b'"' => {
                    index += 1;
                    while index < bytes.len() && bytes[index] != b'"' && units.len() < limit {
                        if bytes[index] == b'$' || bytes[index] == b'`' {
                            units.push(None);
                            index = span_end(raw, index).unwrap_or(bytes.len());
                        } else if bytes[index] == b'\\'
                            && matches!(bytes.get(index + 1), Some(b'$' | b'`' | b'"' | b'\\'))
                        {
                            units.push(Some(bytes[index + 1] as char));
                            index += 2;
                        } else {
                            let ch = raw[index..].chars().next().unwrap_or('?');
                            units.push(Some(ch));
                            index += ch.len_utf8();
                        }
                    }
                    while index < bytes.len() && bytes[index] != b'"' {
                        index += 1;
                    }
                    index += 1;
                }
                b'$' if bytes.get(index + 1) == Some(&b'\'') => {
                    let end = span_end(raw, index).unwrap_or(bytes.len());
                    let content = raw[index + 2..end.saturating_sub(1)].to_owned();
                    units.extend(ansi_c_units(&content));
                    index = end;
                }
                b'$' if bytes.get(index + 1) == Some(&b'"') => {
                    index += 1;
                }
                b'$' | b'`' => {
                    units.push(None);
                    index = span_end(raw, index).unwrap_or(bytes.len());
                }
                _ => {
                    let ch = raw[index..].chars().next().unwrap_or('?');
                    units.push(Some(ch));
                    index += ch.len_utf8();
                }
            }
        }
        units.truncate(limit);
        units
    }

    /// A declaration command (`declare`, `typeset`,
    /// `local`, `export`, `readonly`) in the modelled
    /// shape, judged on the brace-expanded argument
    /// sequence (`declare {-i,x}` enables the integer
    /// attribute on `x`, `declare {x,y}` declares two
    /// names): modelled attribute flags only, and every
    /// name an identifier-validated literal, an element
    /// of one, or an assignment to one. Naming
    /// `pkgrel`, a nameref to `pkgrel` or to a judged
    /// special or through an indirect or unmodelled
    /// name, a targetless nameref (whose target was set
    /// earlier), an integer or trace attribute (whose
    /// values arithmetic-evaluate or run a trap), a
    /// name word whose unquoted glob pattern can match
    /// `pkgrel`, a judged special, or an assignment
    /// word naming one, a literal value assigned to a
    /// judged special that assigns `pkgrel`, or an
    /// unmodelled flag refuses. Declarations of other
    /// names are modelled, and an assignment-like
    /// declaration word is not pathname-expanded
    /// (`declare pkgre[l]=2` names the element).
    fn check_declaration(
        &self,
        keyword: &str,
        args: &[tree_sitter::Node<'_>],
    ) -> Result<(), BackendError> {
        let assigned = match keyword {
            "declare" => "assigned through declare",
            "typeset" => "assigned through typeset",
            "local" => "assigned through local",
            "export" => "assigned through export",
            _ => "assigned through readonly",
        };
        let mut nameref = false;
        let mut options = true;
        for word in self.arg_words(args) {
            if word.kind == "variable_assignment"
                && let Some(node) = word.node
            {
                let name = node
                    .child_by_field_name("name")
                    .map(|name| self.text(name))
                    .unwrap_or_default();
                let base = name.split('[').next().unwrap_or_default();
                if !is_identifier(base) {
                    return Err(
                        self.refuse("assigned through an unmodelled word form in a declaration")
                    );
                }
                if base == "pkgrel" {
                    return Err(self.refuse(assigned));
                }
                if nameref && let Some(value) = node.child_by_field_name("value") {
                    let target = self.literal_name(
                        value,
                        "assigned through an ANSI-C nameref",
                        "assigned through a translated nameref",
                        "assigned through an indirect declare nameref",
                    )?;
                    self.check_target_text(
                        &target,
                        "assigned through a declare nameref",
                        "assigned through an unmodelled word form in a nameref",
                        TargetKind::Nameref,
                        None,
                        false,
                    )?;
                }
                options = false;
                continue;
            }
            if word.raw.contains("\\\n") || word.raw.contains("\\\r\n") {
                return Err(self.refuse("joined by a continuation splitting a word"));
            }
            let name = match &word.form {
                WordForm::Literal(text) => text.clone(),
                WordForm::AnsiC => {
                    return Err(self.refuse("assigned through ANSI-C quoting in a declaration"));
                }
                WordForm::Translated => {
                    return Err(self.refuse("assigned through translated quoting in a declaration"));
                }
                WordForm::Indirect | WordForm::BraceOverflow => {
                    return Err(self.refuse("assigned through an indirect declaration"));
                }
            };
            if options && name == "--" {
                options = false;
                continue;
            }
            if options
                && name.len() > 1
                && (name.starts_with('-') || name.starts_with('+'))
                && !name[1..].contains('=')
            {
                let enabling = name.starts_with('-');
                for flag in name[1..].chars() {
                    let modelled = match keyword {
                        "export" => enabling && matches!(flag, 'f' | 'n' | 'p'),
                        "readonly" => enabling && matches!(flag, 'a' | 'A' | 'f' | 'p'),
                        _ => matches!(
                            flag,
                            'a' | 'A' | 'f' | 'F' | 'g' | 'l' | 'n' | 'p' | 'r' | 'u' | 'x'
                        ),
                    };
                    if !modelled {
                        let removing_known = !enabling
                            && matches!(keyword, "declare" | "typeset" | "local")
                            && matches!(flag, 'i' | 't');
                        if !removing_known {
                            return Err(
                                self.refuse("assigned through an unmodelled declaration attribute")
                            );
                        }
                    }
                    if flag == 'n' && enabling && matches!(keyword, "declare" | "typeset" | "local")
                    {
                        nameref = true;
                    }
                }
                continue;
            }
            options = false;
            let base = name
                .split(['[', '='])
                .next()
                .unwrap_or_default()
                .trim_end_matches('+');
            if !is_identifier(base) {
                return Err(
                    self.refuse("assigned through an unmodelled word form in a declaration")
                );
            }
            if base == "pkgrel" {
                return Err(self.refuse(assigned));
            }
            // A declaration name word is pathname-expanded
            // before the builtin sees it (`readonly
            // pkgre[l]` makes `pkgrel` readonly, a pattern
            // matching an assignment word assigns through
            // it); an assignment-like word in the source
            // is not pathname-expanded and names its
            // element.
            if assignment_word_name(&word.raw).is_none()
                && (glob_name_word_assigns(&word.raw, "")
                    || glob_can_match_shape(&word.raw, &assignment_shape()))
            {
                return Err(
                    self.refuse("assigned through an unmodelled word form in a declaration")
                );
            }
            self.judge_assignment_word_subscript(&name)?;
            if !nameref && judged_special_name(base) {
                let rest = &name[base.len()..];
                let rest = match rest.strip_prefix('[') {
                    Some(subscript) => split_subscript(subscript).map_or(rest, |(_, tail)| tail),
                    None => rest,
                };
                if let Some(value) = rest.strip_prefix("+=").or_else(|| rest.strip_prefix('=')) {
                    self.judge_special_literal(base, value)?;
                }
            }
            if nameref {
                if let Some((_, target)) = name.split_once('=') {
                    self.check_target_text(
                        target,
                        "assigned through a declare nameref",
                        "assigned through an unmodelled word form in a nameref",
                        TargetKind::Nameref,
                        None,
                        false,
                    )?;
                } else {
                    return Err(self.refuse("assigned through a declare nameref"));
                }
            }
        }
        Ok(())
    }

    /// `unset` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`unset {-v,pkgrel}` unsets `pkgrel`): modelled
    /// flags only and every name an
    /// identifier-validated literal or element.
    /// Unsetting `pkgrel`, or unsetting through an
    /// indirect, escape-quoted, or unmodelled name,
    /// refuses: a later default assignment would set
    /// the value the stamp cannot see.
    fn check_unset(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        let mut options = true;
        for word in self.arg_words(args) {
            if word.raw.contains("\\\n") || word.raw.contains("\\\r\n") {
                return Err(self.refuse("joined by a continuation splitting a word"));
            }
            let name = match &word.form {
                WordForm::Literal(text) => text.clone(),
                WordForm::AnsiC => return Err(self.refuse("unset through ANSI-C quoting")),
                WordForm::Translated => {
                    return Err(self.refuse("unset through translated quoting"));
                }
                WordForm::Indirect | WordForm::BraceOverflow => {
                    return Err(self.refuse("unset through an indirect name"));
                }
            };
            if options && name == "--" {
                options = false;
                continue;
            }
            if options && name.len() > 1 && name.starts_with('-') && !name.contains('=') {
                if !name[1..]
                    .chars()
                    .all(|flag| matches!(flag, 'v' | 'f' | 'n'))
                {
                    return Err(self.refuse("unset through an unmodelled unset option"));
                }
                continue;
            }
            options = false;
            self.check_target_text(
                &name,
                "unset before assignment",
                "unset through an unmodelled word form",
                TargetKind::Unset,
                Some((&word.raw, "")),
                true,
            )?;
        }
        Ok(())
    }

    /// One command in the allowlist shape. Prefixes
    /// (`command`, `builtin`, `time`, redirects, assignment
    /// prefixes) are unwrapped to the command that
    /// actually runs. The command word is a modelled
    /// literal: an external command, a path, a recipe
    /// function, or a builtin in the modelled set, judged
    /// by its own check where its options can assign or
    /// execute. A builtin outside the modelled set
    /// (`eval`, a sourced file, `trap`, `alias`, `exec`,
    /// `coproc`, `enable`, `history`, `fc`, `bind`,
    /// `compgen`, `complete`, and the rest), an indirect,
    /// escape-quoted, assignment-shaped, or unmodelled
    /// command word, an assignment prefix naming `pkgrel`
    /// to a special builtin, and `return` or `exit` in
    /// the header refuse naming the shape. Ordinary
    /// external commands and argument words are modelled:
    /// a child process cannot assign a shell variable.
    /// Words a redirect interleaves into the command
    /// (`extra_words`) are its words in source order,
    /// judged the same way its arguments are.
    fn check_command(
        &self,
        node: tree_sitter::Node<'_>,
        extra_words: &[tree_sitter::Node<'_>],
    ) -> Result<(), BackendError> {
        let Some(name_node) = node.child_by_field_name("name") else {
            return Ok(());
        };
        // An assignment prefix naming `pkgrel` is modelled
        // only for a command whose environment it merely
        // sets. To a special builtin it can persist (in
        // POSIX mode it does), so that shape refuses
        // whatever mode the recipe enables.
        let prefix_assigns_pkgrel = self.children(node).iter().any(|child| {
            child.kind() == "variable_assignment"
                && child.child_by_field_name("name").is_some_and(|name| {
                    self.text(name) == "pkgrel"
                        || (name.kind() == "subscript"
                            && name
                                .child_by_field_name("name")
                                .is_some_and(|base| self.text(base) == "pkgrel"))
                })
        });
        let mut name = self.command_name(&[name_node])?;
        // The command's words in source order: its
        // arguments and the words a redirect interleaves
        // past its destination, each marked when it
        // follows a redirect. A `time` option is an
        // option only before any redirect
        // (`time -p >/dev/null a[pkgrel=2]=99` assigns;
        // `time >/dev/null -p a[pkgrel=2]=99` runs a
        // command named `-p`), while a builtin's
        // options are its arguments wherever the
        // redirect sits.
        let first_redirect = self
            .children(node)
            .iter()
            .filter(|child| {
                matches!(
                    child.kind(),
                    "file_redirect" | "heredoc_redirect" | "herestring_redirect"
                )
            })
            .map(|child| child.start_byte())
            .min();
        let mut words: Vec<_> = self
            .arguments(node)
            .into_iter()
            .map(|arg| {
                (
                    arg,
                    first_redirect.is_some_and(|redirect| arg.start_byte() > redirect),
                )
            })
            .chain(extra_words.iter().map(|arg| (*arg, true)))
            .filter(|(arg, _)| !self.is_fd_alloc_arg(*arg))
            .collect();
        words.sort_by_key(|(arg, _)| arg.start_byte());
        let (args, after_redirect): (Vec<_>, Vec<_>) = words.into_iter().unzip();
        // Adjacent argument nodes are one word the parser
        // split (`command [\-]p set -o posix`,
        // `command [\s]et -o posix`), so the prefix loop
        // judges merged runs, each carrying its first
        // node's redirect mark and argument offset, the
        // same way the builtin judges read their
        // sequence through `arg_words`.
        let mut runs: Vec<(Vec<tree_sitter::Node<'_>>, bool, usize)> = Vec::new();
        for (index, arg) in args.iter().enumerate() {
            match runs.last_mut() {
                Some((run, _, _))
                    if run
                        .last()
                        .is_some_and(|last| last.end_byte() == arg.start_byte()) =>
                {
                    run.push(*arg);
                }
                _ => runs.push((vec![*arg], after_redirect[index], index)),
            }
        }
        let mut offset = 0;
        let mut allow_time = true;
        loop {
            match name.as_str() {
                "command" | "builtin" => {
                    // A prefix word is judged as the word
                    // bash expands it to: a pattern that
                    // can match the terminator or a
                    // modelled `command` cluster keeps
                    // prefix parsing alive for the words
                    // after it (`command [\-]p set -o
                    // posix` refuses, `command [\-]p set
                    // -o pipefail` and a definite lookup
                    // `command [\-]v set -o posix` stay
                    // modelled), an ambiguous lookup or
                    // terminator pattern judges the
                    // following words under the reading
                    // that runs them, and a pattern that
                    // can match a command word is the
                    // command word, judged as one.
                    let mut lookup = false;
                    while offset < runs.len() {
                        let Some(word) = self.run_word(&runs[offset].0) else {
                            return Err(self.refuse("assigned through an unmodelled command word"));
                        };
                        let Some(text) = word.literal().map(str::to_owned) else {
                            break;
                        };
                        if text == "--" {
                            offset += 1;
                            break;
                        }
                        let can_terminator = glob_word_can_match(&word.raw, "--");
                        let can_cluster = glob_can_match_shape(
                            &word.raw,
                            &GlobShape::Seq(vec![
                                GlobShape::Literal("-"),
                                GlobShape::Plus(Box::new(GlobShape::OneOf("pvV"))),
                            ]),
                        );
                        let can_lookup = glob_can_match_shape(
                            &word.raw,
                            &GlobShape::Seq(vec![
                                GlobShape::Literal("-"),
                                GlobShape::Star(Box::new(GlobShape::OneOf("pvV"))),
                                GlobShape::OneOf("vV"),
                                GlobShape::Star(Box::new(GlobShape::OneOf("pvV"))),
                            ]),
                        );
                        let can_p_only = glob_can_match_shape(
                            &word.raw,
                            &GlobShape::Seq(vec![
                                GlobShape::Literal("-"),
                                GlobShape::Plus(Box::new(GlobShape::Literal("p"))),
                            ]),
                        );
                        let can_dash = glob_can_match_shape(
                            &word.raw,
                            &GlobShape::Seq(vec![
                                GlobShape::Literal("-"),
                                GlobShape::Plus(Box::new(GlobShape::Any)),
                            ]),
                        );
                        let can_command = glob_can_match_shape(&word.raw, &command_word_shape());
                        // An exact literal cluster carries
                        // no pattern shape and is judged on
                        // its text, quoted and escaped
                        // spellings included.
                        if !can_terminator && !can_cluster && !can_dash && !can_command {
                            if text.starts_with('-') && text != "-" {
                                if name == "command"
                                    && text[1..].chars().all(|c| matches!(c, 'p' | 'v' | 'V'))
                                {
                                    lookup = text.contains('v') || text.contains('V');
                                    offset += 1;
                                    if lookup {
                                        break;
                                    }
                                    continue;
                                }
                                return Err(
                                    self.refuse("assigned through an unmodelled command prefix")
                                );
                            }
                            break;
                        }
                        if can_terminator && !can_command && !(name == "command" && can_cluster) {
                            offset += 1;
                            break;
                        }
                        if name == "command" && can_cluster && !can_command {
                            lookup = can_lookup && !can_p_only && !can_terminator;
                            offset += 1;
                            if lookup {
                                break;
                            }
                            continue;
                        }
                        if can_terminator && !can_command {
                            offset += 1;
                            continue;
                        }
                        if can_dash && !can_command {
                            return Err(
                                self.refuse("assigned through an unmodelled command prefix")
                            );
                        }
                        break;
                    }
                    if lookup || offset >= runs.len() {
                        return Ok(());
                    }
                    name = self.command_name(&runs[offset].0)?;
                    offset += 1;
                    allow_time = false;
                }
                "time" if allow_time => {
                    while offset < runs.len() && !runs[offset].1 {
                        let Some(word) = self.run_word(&runs[offset].0) else {
                            break;
                        };
                        let Some(text) = word.literal().map(str::to_owned) else {
                            break;
                        };
                        // A pattern that can match the
                        // `-p` or terminator word is
                        // judged as that prefix word, the
                        // same way a `command` prefix
                        // pattern is (`time [\-]p set -o
                        // posix` refuses); a pattern that
                        // can match a command word is the
                        // command word.
                        let can_prefix = glob_word_can_match(&word.raw, "-p")
                            || glob_word_can_match(&word.raw, "--");
                        let can_command = glob_can_match_shape(&word.raw, &command_word_shape());
                        if text == "-p"
                            || text == "--"
                            || text == "!"
                            || (can_prefix && !can_command)
                        {
                            offset += 1;
                        } else {
                            break;
                        }
                    }
                    if offset >= runs.len() {
                        return Ok(());
                    }
                    // `time pkgrel=2` is an assignment
                    // statement under the time keyword, not
                    // a command, and the parser surfaces no
                    // subscript node for its argument word,
                    // so each assignment word is judged on
                    // its source text the same way a
                    // declaration assignment word is:
                    // `time a[pkgrel[0]=2]=99` assigns.
                    // `time FOO=1 true` is an environment
                    // prefix for the command and assigns
                    // nothing in the shell, subscript
                    // included. Bash recognises an
                    // assignment word by its unquoted name,
                    // subscript brackets, and operator in
                    // the source text: a quoted value or
                    // subscript part still assigns
                    // (`time a[pkgrel=2]='99'`,
                    // `time a["pkgrel=2"]=99`,
                    // `time pkgrel='2'`), wherever a
                    // redirect interleaves it, while a
                    // wholly quoted or escaped name or
                    // operator (`time 'a[pkgrel=2]=99'`,
                    // `time a'[pkgrel=2]=99'`) is a command
                    // name bash tries to execute and
                    // assigns nothing in the shell.
                    let mut assignments: Vec<String> = Vec::new();
                    while offset < runs.len() {
                        let raw: String =
                            runs[offset].0.iter().map(|node| self.text(*node)).collect();
                        if assignment_word_name(&raw).is_none() {
                            break;
                        }
                        assignments.push(raw);
                        offset += 1;
                    }
                    if !assignments.is_empty() {
                        if assignments
                            .iter()
                            .any(|text| assignment_word_name(text) == Some("pkgrel"))
                        {
                            return Err(self.refuse("assigned after the time keyword"));
                        }
                        for text in &assignments {
                            self.judge_assignment_word_special(text)?;
                        }
                        if offset >= runs.len() {
                            for text in &assignments {
                                self.judge_assignment_word_subscript(text)?;
                            }
                            return Ok(());
                        }
                    } else if self
                        .run_word(&runs[offset].0)
                        .and_then(|word| word.literal().map(str::to_owned))
                        .is_some_and(|text| is_assignment_word(&text))
                    {
                        return Ok(());
                    }
                    name = self.command_name(&runs[offset].0)?;
                    offset += 1;
                }
                _ => break,
            }
        }
        let rest = &args[runs.get(offset).map_or(args.len(), |run| run.2)..];
        if prefix_assigns_pkgrel
            && matches!(
                name.as_str(),
                "break"
                    | ":"
                    | "."
                    | "continue"
                    | "eval"
                    | "exec"
                    | "exit"
                    | "export"
                    | "readonly"
                    | "return"
                    | "set"
                    | "shift"
                    | "times"
                    | "trap"
                    | "unset"
            )
        {
            return Err(self.refuse("assigned through an assignment prefix to a special builtin"));
        }
        match name.as_str() {
            "eval" => Err(self.refuse("assigned through eval")),
            "source" | "." => Err(self.refuse("possibly assigned by a sourced file")),
            "trap" => Err(self.refuse("assigned through a trap")),
            "alias" => Err(self.refuse("assigned through an alias")),
            "unalias" => Err(self.refuse("assigned through unalias")),
            "exec" => Err(self.refuse("assigned through exec")),
            "coproc" => Err(self.refuse("assigned through a coproc")),
            "enable" => Err(self.refuse("assigned through enable")),
            "history" => Err(self.refuse("assigned through history")),
            "fc" => Err(self.refuse("assigned through fc")),
            "bind" => Err(self.refuse("assigned through bind")),
            "compgen" => Err(self.refuse("assigned through compgen")),
            "complete" => Err(self.refuse("assigned through complete")),
            "compopt" => Err(self.refuse("assigned through compopt")),
            "caller" => Err(self.refuse("assigned through caller")),
            "suspend" => Err(self.refuse("assigned through suspend")),
            "logout" => Err(self.refuse("assigned through logout")),
            "return" if node.start_byte() < self.header_end => {
                Err(self.refuse("assigned after a return in the header"))
            }
            "exit" if node.start_byte() < self.header_end => {
                Err(self.refuse("assigned after an exit in the header"))
            }
            "declare" | "typeset" | "local" | "export" | "readonly" => {
                self.check_declaration(&name, rest)
            }
            "unset" => self.check_unset(rest),
            "printf" => self.check_printf(rest),
            "read" => self.check_read(rest),
            "mapfile" | "readarray" => self.check_mapfile(&name, rest),
            "getopts" => {
                // The optstring is a consumed word: brace
                // expansion there shifts a target into
                // the name position (`getopts {a,pkgrel}
                // x`), and a glob pattern there that can
                // shift a judged name into it refuses the
                // same way a consumed option argument
                // does. Adjacent argument nodes are one
                // merged word (`getopts $""{a,pkgrel} x`
                // parses as a translated part beside a
                // brace part), judged whole.
                let words = self.arg_words(rest);
                if let Some(optstring) = words.first() {
                    self.check_consumed_glob(
                        optstring,
                        "assigned through an unmodelled getopts optstring",
                        false,
                    )?;
                }
                match words.get(1) {
                    Some(target) => self.check_target_word(
                        target,
                        "assigned through getopts",
                        "assigned through an indirect getopts target",
                        "assigned through an unmodelled word form in a getopts target",
                        false,
                    ),
                    None => Ok(()),
                }
            }
            "let" => {
                for arg in rest {
                    let text = self.literal_name(
                        *arg,
                        "assigned through ANSI-C quoting in let",
                        "assigned through translated quoting in let",
                        "assigned through an indirect let",
                    )?;
                    // An unquoted brace, glob, or subscript
                    // spelling expands before `let` sees
                    // the expression; a quoted expression
                    // is judged on its text.
                    if matches!(arg.kind(), "word" | "concatenation")
                        && text.contains(['{', '}', '*', '?', '[', ']', '~'])
                    {
                        return Err(self.refuse("assigned through an unmodelled word form in let"));
                    }
                    if pkgrel_assign_op(&text) {
                        return Err(self.refuse("assigned through let"));
                    }
                }
                Ok(())
            }
            "wait" => self.check_wait(rest),
            "jobs" => self.check_jobs(rest),
            "set" => self.check_set(rest),
            "shopt" => self.check_shopt(rest),
            // Modelled builtins whose every form assigns
            // at most its own state (the directory stack,
            // positional parameters, limits, the hash
            // table) and executes no shell code, plus
            // `return` and `exit` after the header.
            "[" | "test" => self.check_test(rest),
            ":" | "bg" | "break" | "cd" | "continue" | "dirs" | "disown" | "echo" | "exit"
            | "false" | "fg" | "hash" | "help" | "kill" | "popd" | "pushd" | "pwd" | "return"
            | "shift" | "times" | "true" | "type" | "ulimit" | "umask" => Ok(()),
            // A literal external command, path, or recipe
            // function: a child process or a walked
            // function body, neither of which assigns
            // `pkgrel` outside the judged constructs.
            _ => Ok(()),
        }
    }

    /// The `test` builtin and its `[` command form in
    /// the modelled shape, judged on the brace-expanded
    /// argument sequence (`test {-v,a[pkgrel=2]}`
    /// assigns through the operand subscript). Integer
    /// comparison operands are not arithmetic-evaluated
    /// by `test` (unlike `[[ ... ]]`), but a `-v`
    /// operand subscript is, in every spelling that
    /// parses as a command (`test -v a[pkgrel=2]`,
    /// `test -v "a[pkgrel=2]"`), and a glob operand
    /// pattern that can match an assigning element
    /// form refuses the same way. An operator word
    /// whose pattern can match `-v` judges its operand
    /// the same way, and a pattern that can also match
    /// the assigning operand itself supplies both
    /// words from one expansion (`test [-a]*` with
    /// `-v` and `a[pkgrel=2]` present), and a literal
    /// fragment value carrying unquoted IFS whitespace
    /// or a glob metacharacter supplies the operator,
    /// conjunction, and operand the same way
    /// (`test ${z:- -v a[pkgrel=2]}`). The sequence is
    /// judged on deterministic spellings throughout: a
    /// conjunction, negation, or open paren predecessor
    /// in any spelling (`test x = x [-]a [-]v
    /// a[pkgrel=2]`, `test x = x [-]a $'-v'
    /// a[pkgrel=2]`) puts the next word in operator
    /// position, a multi-match pattern that can supply
    /// the conjunction and `-v` itself judges the
    /// following operand (`test x = x [-][av]
    /// a[pkgrel=2]`), and a conjunction, close paren, or
    /// comparison following an escape-quoted operator's
    /// operand is recognised in any spelling (`test
    /// $'-v' a[pkgrel=2] [-]a x = x`, `test $'-v'
    /// a[pkgrel=2] [=] x`). An indirect or escape-quoted
    /// word in operator position that could spell `-v`
    /// before an operand refuses; ordinary string
    /// comparisons and reads stay modelled.
    fn check_test(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        let words = self.arg_words(args);
        let comparison = |word: Option<&ArgWord<'_>>| {
            word.is_some_and(|word| {
                self.word_can_spell(
                    word,
                    &["=", "==", "!=", "-eq", "-ne", "-lt", "-le", "-gt", "-ge"],
                )
            })
        };
        let judge_operand = |operand: &ArgWord<'_>| -> Result<(), BackendError> {
            match &operand.form {
                WordForm::Literal(text) => {
                    if glob_can_match_shape(&operand.raw, &element_assign_shape()) {
                        return Err(self.refuse("assigned through an unmodelled test option"));
                    }
                    if let Some((_, rest)) = text.split_once('[') {
                        let element = split_subscript(rest).map_or(rest, |(index, _)| index);
                        self.judge_arithmetic_text(
                            element,
                            "assigned by arithmetic in a test command",
                        )?;
                    }
                    Ok(())
                }
                WordForm::AnsiC => {
                    Err(self.refuse("assigned through ANSI-C quoting in a test -v operand"))
                }
                WordForm::Translated => {
                    Err(self.refuse("assigned through translated quoting in a test -v operand"))
                }
                WordForm::Indirect | WordForm::BraceOverflow => {
                    Err(self.refuse("assigned through an indirect test -v operand"))
                }
            }
        };
        for (index, word) in words.iter().enumerate() {
            // A brace expansion past the bound anywhere
            // in the expression expands to a sequence
            // that can carry `-a -v a[pkgrel=2]` past
            // the word the scan judged, so it refuses
            // in operator and operand position alike.
            if matches!(word.form, WordForm::BraceOverflow) {
                return Err(self.refuse("assigned through an unmodelled test option"));
            }
            if literal_fragment_value_assigns(&word.raw, FragmentValuePosition::Test) {
                return Err(self.refuse("assigned through an unmodelled test option"));
            }
            let operator_position =
                index == 0 || self.word_can_spell(&words[index - 1], &["!", "-a", "-o", "("]);
            // A multi-match pattern supplies sequence
            // words itself: past a complete operand it
            // supplies the conjunction (`test x = y [!x]*`
            // with `-a`, `-v`, and `a[pkgrel=2]` present),
            // in operator position the operator and
            // operand, and a pattern that can match both
            // the conjunction and `-v` (`test x = x
            // [-][av] a[pkgrel=2]` with `-a` and `-v`
            // present) judges the following operand. An
            // escape-quoted or literal default part merged
            // into the pattern (`test $''[-a]*`, `test
            // ${z:-}[-a]*`) decodes before pathname
            // expansion, so the pattern supplies the
            // sequence the same way a literal pattern does.
            if (matches!(
                word.form,
                WordForm::Literal(_) | WordForm::AnsiC | WordForm::Translated
            ) || literal_fragment_word(&word.raw))
                && glob_multi_match_capable(&word.raw)
                && glob_word_can_match(&word.raw, "-v")
            {
                let conjunction = ["!", "-a", "-o", "("]
                    .iter()
                    .any(|target| glob_word_can_match(&word.raw, target));
                if glob_can_match_shape(&word.raw, &element_assign_shape())
                    && (operator_position || conjunction)
                {
                    return Err(self.refuse("assigned through an unmodelled test option"));
                }
                if conjunction
                    && let Some(operand) = words.get(index + 1)
                    && !comparison(Some(operand))
                    && !self.word_can_spell(operand, &["-a", "-o", ")", "]"])
                {
                    match &operand.form {
                        WordForm::Literal(_) => judge_operand(operand)?,
                        _ => {
                            return Err(self.refuse("assigned through an unmodelled test option"));
                        }
                    }
                }
            }
            match word.literal() {
                Some("-v") => {
                    if let Some(operand) = words.get(index + 1)
                        && !comparison(Some(operand))
                    {
                        judge_operand(operand)?;
                    }
                }
                Some(_) => {
                    if operator_position && glob_word_can_match(&word.raw, "-v") {
                        match words.get(index + 1) {
                            None => {
                                if glob_can_match_shape(&word.raw, &element_assign_shape()) {
                                    return Err(
                                        self.refuse("assigned through an unmodelled test option")
                                    );
                                }
                            }
                            Some(operand)
                                if self.word_can_spell(operand, &["-a", "-o", ")", "]"]) =>
                            {
                                if glob_can_match_shape(&word.raw, &element_assign_shape()) {
                                    return Err(
                                        self.refuse("assigned through an unmodelled test option")
                                    );
                                }
                            }
                            Some(operand) if !comparison(Some(operand)) => match &operand.form {
                                WordForm::Literal(_) => judge_operand(operand)?,
                                _ => {
                                    return Err(
                                        self.refuse("assigned through an unmodelled test option")
                                    );
                                }
                            },
                            Some(_) => {}
                        }
                    }
                }
                None => {
                    let followed_by_operand = words.get(index + 1).is_some_and(|next| {
                        !comparison(Some(next)) && !self.word_can_spell(next, &["-a", "-o", ")"])
                    });
                    // Bash evaluates the `-v` operand
                    // subscript when the expression ends
                    // there, a conjunction or close paren
                    // follows, or a comparison follows it
                    // (`test $''-v a[pkgrel=2] = x`
                    // assigns, in every operator spelling);
                    // a following word that could spell
                    // the comparison is judged the same
                    // way. A trailing literal word that is
                    // no comparison assigns nothing there
                    // and stays modelled, as do ordinary
                    // string comparisons.
                    let following = words.get(index + 2);
                    let operand_ends =
                        following.is_none_or(|next| self.word_can_spell(next, &["-a", "-o", ")"]));
                    let comparison_follows = following
                        .is_some_and(|next| comparison(Some(next)) || next.literal().is_none());
                    if operator_position
                        && followed_by_operand
                        && (operand_ends || comparison_follows)
                    {
                        return Err(self.refuse("assigned through an unmodelled test option"));
                    }
                }
            }
        }
        Ok(())
    }

    /// `wait` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`wait {-p,pkgrel}` unsets `pkgrel`): `-f` and
    /// `-n` are modelled in any repeated cluster, a
    /// `-p` target is an identifier-validated name
    /// other than `pkgrel`, and a jobspec argument is
    /// data. An expansion in option position, a glob
    /// pattern there that can match the `-p` cluster
    /// grammar (`-[nf]*p` separate with a target after
    /// it or supplied by the same expansion, attached
    /// naming a judged name), or an unmodelled option
    /// refuses. A pattern that can match a modelled
    /// cluster keeps option parsing alive for the
    /// following words (`wait [-]n [-]p pkgrel`, `wait
    /// [-]n -p pkgrel`), the same way a literal modelled
    /// cluster does. A pattern that cannot match either
    /// form is a jobspec and stays modelled.
    fn check_wait(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        let words = self.arg_words(args);
        let mut index = 0;
        let mut options = true;
        while index < words.len() {
            let word = &words[index];
            let Some(text) = word.literal().map(str::to_owned) else {
                let followed_by_name = words
                    .get(index + 1)
                    .and_then(ArgWord::literal)
                    .is_some_and(is_identifier);
                if word.kind != "string" || followed_by_name {
                    return Err(self.refuse("assigned through an unmodelled wait option"));
                }
                index += 1;
                continue;
            };
            if options && text == "--" {
                options = false;
                index += 1;
                continue;
            }
            if options && text.len() > 1 && text.starts_with('-') {
                let cluster = &text[1..];
                let mut consumed_next = false;
                for (position, option) in cluster.char_indices() {
                    match option {
                        'f' | 'n' => {}
                        'p' => {
                            let attached = &cluster[position + option.len_utf8()..];
                            if attached.is_empty() {
                                if let Some(target) = words.get(index + 1) {
                                    self.check_target_word(
                                        target,
                                        "assigned through wait",
                                        "assigned through an indirect wait target",
                                        "assigned through an unmodelled word form in a wait target",
                                        false,
                                    )?;
                                }
                                consumed_next = true;
                            } else {
                                self.check_target_text(
                                    attached,
                                    "assigned through wait",
                                    "assigned through an unmodelled word form in a wait target",
                                    TargetKind::Assign,
                                    Some((&word.raw, &text[..text.len() - attached.len()])),
                                    false,
                                )?;
                            }
                            break;
                        }
                        _ => {
                            return Err(self.refuse("assigned through an unmodelled wait option"));
                        }
                    }
                }
                index += if consumed_next { 2 } else { 1 };
                continue;
            }
            if options {
                let separate_shape = GlobShape::Seq(vec![
                    GlobShape::Literal("-"),
                    GlobShape::Star(Box::new(GlobShape::OneOf("nf"))),
                    GlobShape::Literal("p"),
                ]);
                let attached_shape = GlobShape::Seq(vec![
                    GlobShape::Literal("-"),
                    GlobShape::Star(Box::new(GlobShape::OneOf("nf"))),
                    GlobShape::Literal("p"),
                    judged_name_shape(),
                ]);
                if glob_can_match_shape(&word.raw, &attached_shape)
                    || (glob_can_match_shape(&word.raw, &separate_shape)
                        && (index + 1 < words.len() || glob_name_word_assigns(&word.raw, "")))
                {
                    return Err(self.refuse("assigned through an unmodelled wait option"));
                }
                let modelled_shape = GlobShape::Seq(vec![
                    GlobShape::Literal("-"),
                    GlobShape::Plus(Box::new(GlobShape::OneOf("nf"))),
                ]);
                if glob_can_match_shape(&word.raw, &modelled_shape) {
                    index += 1;
                    continue;
                }
            }
            options = false;
            index += 1;
        }
        Ok(())
    }

    /// `jobs` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`jobs {-x,printf,-v,pkgrel,2}` runs the
    /// command): listing options and jobspec arguments
    /// are modelled; `x` anywhere in a known-option
    /// cluster, which runs a command per job, an expansion in
    /// option position, a glob pattern there that can
    /// match the `-x` cluster grammar with a command
    /// after it or a command word supplied by the
    /// same expansion (any identifier-start or dot
    /// word, whatever command it spells), and an
    /// unmodelled option refuse. A pattern that can
    /// match a modelled cluster keeps option parsing
    /// alive for the following words (`jobs [-]l [-]x
    /// printf -v pkgrel 2`, `jobs [-]l -x printf -v
    /// pkgrel 2`), the same way a literal modelled
    /// cluster does. A pattern that can match only the
    /// cluster itself (`jobs [-]x`) supplies no command
    /// and stays modelled.
    fn check_jobs(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        let words = self.arg_words(args);
        let mut index = 0;
        let mut options = true;
        while index < words.len() {
            let word = &words[index];
            let Some(text) = word.literal().map(str::to_owned) else {
                if word.kind != "string" || index + 1 < words.len() {
                    return Err(self.refuse("assigned through an unmodelled jobs option"));
                }
                index += 1;
                continue;
            };
            if options && text == "--" {
                options = false;
                index += 1;
                continue;
            }
            if options && text.len() > 1 && text.starts_with('-') {
                for option in text[1..].chars() {
                    match option {
                        'l' | 'n' | 'p' | 'r' | 's' => {}
                        'x' => return Err(self.refuse("assigned through jobs -x")),
                        _ => {
                            return Err(self.refuse("assigned through an unmodelled jobs option"));
                        }
                    }
                }
                index += 1;
                continue;
            }
            if options
                && glob_can_match_shape(
                    &word.raw,
                    &GlobShape::Seq(vec![
                        GlobShape::Literal("-"),
                        GlobShape::Star(Box::new(GlobShape::OneOf("lnprsx"))),
                        GlobShape::Literal("x"),
                        GlobShape::Star(Box::new(GlobShape::OneOf("lnprsx"))),
                    ]),
                )
                && (index + 1 < words.len()
                    || glob_can_match_shape(&word.raw, &command_word_shape()))
            {
                return Err(self.refuse("assigned through jobs -x"));
            }
            if options
                && glob_can_match_shape(
                    &word.raw,
                    &GlobShape::Seq(vec![
                        GlobShape::Literal("-"),
                        GlobShape::Plus(Box::new(GlobShape::OneOf("lnprs"))),
                    ]),
                )
            {
                index += 1;
                continue;
            }
            options = false;
            index += 1;
        }
        Ok(())
    }

    /// `set` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`set {-o,posix}` enables the mode): enabling a
    /// modelled mode (`-e`, `-u`, `-x`, `-o pipefail`,
    /// and the other modes that neither assign nor
    /// change how assignments and command words are
    /// read) and disabling any known mode are
    /// modelled, as are positional arguments after
    /// `--`, `-`, or a first positional word; a lone
    /// `+` keeps option parsing alive. Enabling
    /// POSIX, keyword, monitor, noexec, privileged,
    /// trace, or any other unmodelled mode, an
    /// expansion in option position, and a glob
    /// pattern there that can match an unmodelled
    /// cluster or an `-o` cluster whose mode name
    /// follows it or is supplied by the same expansion
    /// refuse. A pattern that can match a modelled
    /// plus or minus cluster keeps option parsing
    /// alive for the following words the same way a
    /// literal modelled cluster does (`set [+]e -o
    /// posix`, `set [-]u -k`), with an `o` anywhere in
    /// the cluster consuming the following mode name
    /// only where bash consumes it (`set [+]o posix
    /// -o posix` and `set [+]o -o posix` both enable
    /// POSIX, `set [+]o -- -o posix` does not).
    fn check_set(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        const MODELLED: &[char] = &['a', 'b', 'B', 'C', 'e', 'f', 'h', 'P', 'u', 'v', 'x'];
        const KNOWN: &[char] = &[
            'a', 'b', 'B', 'C', 'e', 'E', 'f', 'h', 'H', 'k', 'm', 'n', 'p', 'P', 't', 'T', 'u',
            'v', 'x',
        ];
        const MODELLED_OPTIONS: &[&str] = &[
            "allexport",
            "braceexpand",
            "hashall",
            "noclobber",
            "noglob",
            "notify",
            "nounset",
            "physical",
            "pipefail",
            "verbose",
            "xtrace",
            "errexit",
        ];
        const KNOWN_OPTIONS: &[&str] = &[
            "allexport",
            "braceexpand",
            "emacs",
            "errexit",
            "errtrace",
            "functrace",
            "hashall",
            "histexpand",
            "history",
            "ignoreeof",
            "interactive-comments",
            "keyword",
            "monitor",
            "noclobber",
            "noexec",
            "noglob",
            "nolog",
            "notify",
            "nounset",
            "onecmd",
            "physical",
            "pipefail",
            "posix",
            "privileged",
            "verbose",
            "vi",
            "xtrace",
        ];
        let words = self.arg_words(args);
        // A modelled `o` cluster pattern whose following
        // word can be both the mode name it consumes and
        // an option word (`set [+]o * posix`) judges the
        // sequence under both readings, so the consumed
        // reading is queued while the option reading
        // continues here.
        let mut pending = vec![0usize];
        let mut visited = vec![false; words.len()];
        while let Some(mut index) = pending.pop() {
            while index < words.len() {
                if visited[index] {
                    break;
                }
                visited[index] = true;
                let word = &words[index];
                let Some(text) = word.literal().map(str::to_owned) else {
                    return Err(self.refuse("assigned through an unmodelled shell mode"));
                };
                if text == "--" || text == "-" {
                    break;
                }
                if text == "+" {
                    index += 1;
                    continue;
                }
                if text.len() > 1 && (text.starts_with('-') || text.starts_with('+')) {
                    let enabling = text.starts_with('-');
                    let cluster = &text[1..];
                    let mut consumed_next = false;
                    for (position, option) in cluster.char_indices() {
                        if option == 'o' {
                            if position + option.len_utf8() != cluster.len() {
                                return Err(
                                    self.refuse("assigned through an unmodelled shell mode")
                                );
                            }
                            if let Some(next) = words.get(index + 1) {
                                let Some(option_name) = next.literal() else {
                                    return Err(
                                        self.refuse("assigned through an unmodelled shell mode")
                                    );
                                };
                                if !KNOWN_OPTIONS.contains(&option_name)
                                    || (enabling && !MODELLED_OPTIONS.contains(&option_name))
                                {
                                    return Err(
                                        self.refuse("assigned through an unmodelled shell mode")
                                    );
                                }
                                consumed_next = true;
                            }
                            break;
                        }
                        if !KNOWN.contains(&option) || (enabling && !MODELLED.contains(&option)) {
                            return Err(self.refuse("assigned through an unmodelled shell mode"));
                        }
                    }
                    index += if consumed_next { 2 } else { 1 };
                    continue;
                }
                // A first positional word ends option parsing,
                // unless the word is a pattern that can
                // expand into an option cluster first: a
                // cluster carrying an unmodelled enabling
                // flag anywhere among known flags, an `-o`
                // cluster whose unmodelled mode name follows
                // it or matches the same pattern (`set *o
                // posix`, `set *`), or a modelled plus or
                // minus cluster, which keeps option parsing
                // alive for the following words.
                const KNOWN_LETTERS: &str = "abBCEefhHkmnPptTuvxo";
                const MODELLED_LETTERS: &str = "abBCefhPuvxo";
                let unmodelled_cluster = GlobShape::Seq(vec![
                    GlobShape::Literal("-"),
                    GlobShape::Star(Box::new(GlobShape::OneOf(KNOWN_LETTERS))),
                    GlobShape::OneOf("EHkmnptT"),
                    GlobShape::Star(Box::new(GlobShape::OneOf(KNOWN_LETTERS))),
                ]);
                let o_cluster = GlobShape::Seq(vec![
                    GlobShape::Literal("-"),
                    GlobShape::Star(Box::new(GlobShape::OneOf(KNOWN_LETTERS))),
                    GlobShape::Literal("o"),
                    GlobShape::Star(Box::new(GlobShape::Alt(vec![
                        GlobShape::Any,
                        GlobShape::Literal("/"),
                    ]))),
                ]);
                let modelled_cluster = GlobShape::Alt(vec![
                    GlobShape::Literal("+"),
                    GlobShape::Seq(vec![
                        GlobShape::Literal("+"),
                        GlobShape::Plus(Box::new(GlobShape::OneOf(KNOWN_LETTERS))),
                    ]),
                    GlobShape::Seq(vec![
                        GlobShape::Literal("-"),
                        GlobShape::Plus(Box::new(GlobShape::OneOf(MODELLED_LETTERS))),
                    ]),
                ]);
                let modelled_o_cluster = GlobShape::Alt(vec![
                    GlobShape::Seq(vec![
                        GlobShape::Literal("+"),
                        GlobShape::Star(Box::new(GlobShape::OneOf(KNOWN_LETTERS))),
                        GlobShape::Literal("o"),
                        GlobShape::Star(Box::new(GlobShape::OneOf(KNOWN_LETTERS))),
                    ]),
                    GlobShape::Seq(vec![
                        GlobShape::Literal("-"),
                        GlobShape::Star(Box::new(GlobShape::OneOf(MODELLED_LETTERS))),
                        GlobShape::Literal("o"),
                        GlobShape::Star(Box::new(GlobShape::OneOf(MODELLED_LETTERS))),
                    ]),
                ]);
                let unmodelled_names: Vec<&&str> = KNOWN_OPTIONS
                    .iter()
                    .filter(|name| !MODELLED_OPTIONS.contains(name))
                    .collect();
                if glob_can_match_shape(&word.raw, &unmodelled_cluster)
                    || (glob_can_match_shape(&word.raw, &o_cluster)
                        && (unmodelled_names
                            .iter()
                            .any(|name| glob_word_can_match(&word.raw, name))
                            || words.get(index + 1).is_some_and(|next| {
                                next.literal().is_some_and(|name| {
                                    unmodelled_names.iter().any(|known| **known == name)
                                }) || unmodelled_names
                                    .iter()
                                    .any(|name| glob_word_can_match(&next.raw, name))
                            })))
                {
                    return Err(self.refuse("assigned through an unmodelled shell mode"));
                }
                if !glob_can_match_shape(&word.raw, &modelled_cluster) {
                    break;
                }
                if !glob_can_match_shape(&word.raw, &modelled_o_cluster) {
                    index += 1;
                    continue;
                }
                // An `o` in the modelled cluster consumes
                // the following word as its mode name only
                // where bash consumes it: a known name, or
                // a pattern that can match one. A following
                // option, terminator, or lone sign word is
                // parsed as itself, and an unknown name
                // ends the sequence the way a first
                // positional word does.
                let Some(next) = words.get(index + 1) else {
                    break;
                };
                let Some(next_text) = next.literal() else {
                    return Err(self.refuse("assigned through an unmodelled shell mode"));
                };
                if KNOWN_OPTIONS.contains(&next_text) {
                    index += 2;
                    continue;
                }
                if next_text.starts_with('-') || next_text.starts_with('+') {
                    index += 1;
                    continue;
                }
                let can_name = KNOWN_OPTIONS
                    .iter()
                    .any(|name| glob_word_can_match(&next.raw, name));
                let can_option = ["--", "-", "+"]
                    .iter()
                    .any(|target| glob_word_can_match(&next.raw, target))
                    || glob_can_match_shape(&next.raw, &unmodelled_cluster)
                    || glob_can_match_shape(&next.raw, &o_cluster)
                    || glob_can_match_shape(&next.raw, &modelled_cluster);
                if can_name {
                    pending.push(index + 2);
                }
                if can_option {
                    index += 1;
                    continue;
                }
                break;
            }
        }
        Ok(())
    }

    /// `shopt` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`shopt {-s,lastpipe}` enables the mode):
    /// enabling a modelled glob or match mode,
    /// disabling any mode, and printing or querying
    /// modes are modelled. Enabling alias expansion,
    /// lastpipe, sourcepath, or any other unmodelled
    /// mode, an expansion in option or name position,
    /// and a glob pattern in option position that can
    /// match an enabling cluster whose unmodelled mode
    /// name follows it or is supplied by the same
    /// expansion refuse. A pattern that can match an
    /// option cluster carries that cluster's state into
    /// the following words the same way a literal
    /// cluster does (`shopt [-]q [-]s lastpipe`, `shopt
    /// [-]s extglob lastpipe`, `shopt [-][qs] extglob
    /// lastpipe`, `shopt [-]o -s posix`), so option
    /// parsing stays alive and an enabling or `-o`
    /// pattern judges the names after it. `-o` names
    /// are judged as `set` modes.
    fn check_shopt(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        const MODELLED: &[&str] = &[
            "dotglob",
            "extglob",
            "failglob",
            "globstar",
            "nocaseglob",
            "nocasematch",
            "nullglob",
        ];
        const UNMODELLED: &[&str] = &[
            "autocd",
            "cdable_vars",
            "cdspell",
            "checkhash",
            "checkjobs",
            "checkwinsize",
            "cmdhist",
            "complete_fullquote",
            "direxpand",
            "dirspell",
            "execfail",
            "expand_aliases",
            "extdebug",
            "extquote",
            "force_fignore",
            "globasciiranges",
            "gnu_errfmt",
            "histappend",
            "histreedit",
            "histverify",
            "hostcomplete",
            "huponexit",
            "inherit_errexit",
            "interactive_comments",
            "lastpipe",
            "lithist",
            "localvar_inherit",
            "localvar_unset",
            "login_shell",
            "mailwarn",
            "no_empty_cmd_completion",
            "progcomp",
            "progcomp_alias",
            "promptvars",
            "restricted_shell",
            "shift_verbose",
            "sourcepath",
            "xpg_echo",
            "emacs",
            "errtrace",
            "functrace",
            "histexpand",
            "history",
            "ignoreeof",
            "interactive-comments",
            "keyword",
            "monitor",
            "noexec",
            "nolog",
            "onecmd",
            "posix",
            "privileged",
            "vi",
        ];
        let words = self.arg_words(args);
        let mut enabling: Option<bool> = None;
        let mut set_options = false;
        // A pattern that can match an enabling cluster
        // and an `-o` cluster as alternatives (`shopt *q
        // nullglob` matching `-q`, `-sq`, or `-oq`) does
        // not settle which namespace the names after it
        // are judged in, so a name modelled in either
        // namespace stays modelled; a definite `-o`
        // cluster settles it.
        let mut set_options_ambiguous = false;
        let mut options = true;
        for (index, word) in words.iter().enumerate() {
            let Some(text) = word.literal().map(str::to_owned) else {
                return Err(self.refuse("assigned through an unmodelled shell mode"));
            };
            if options && text == "--" {
                options = false;
                continue;
            }
            if options && text.len() > 1 && text.starts_with('-') {
                for option in text[1..].chars() {
                    match option {
                        's' => enabling = Some(true),
                        'u' => enabling = Some(false),
                        'p' | 'q' => {}
                        'o' => {
                            set_options = true;
                            set_options_ambiguous = false;
                        }
                        _ => {
                            return Err(self.refuse("assigned through an unmodelled shell mode"));
                        }
                    }
                }
                continue;
            }
            if options {
                let cluster_with = |letter: &'static str| {
                    GlobShape::Seq(vec![
                        GlobShape::Literal("-"),
                        GlobShape::Star(Box::new(GlobShape::OneOf("supqo"))),
                        GlobShape::Literal(letter),
                        GlobShape::Star(Box::new(GlobShape::OneOf("supqo"))),
                    ])
                };
                let can_enable = glob_can_match_shape(&word.raw, &cluster_with("s"));
                let can_set = glob_can_match_shape(&word.raw, &cluster_with("o"));
                let can_option = glob_can_match_shape(
                    &word.raw,
                    &GlobShape::Seq(vec![
                        GlobShape::Literal("-"),
                        GlobShape::Plus(Box::new(GlobShape::OneOf("supqo"))),
                    ]),
                );
                if can_enable
                    && enabling.is_none()
                    && (UNMODELLED
                        .iter()
                        .any(|name| glob_word_can_match(&word.raw, name))
                        || words.get(index + 1).is_some_and(|next| {
                            next.literal()
                                .is_some_and(|name| UNMODELLED.contains(&name))
                                || UNMODELLED
                                    .iter()
                                    .any(|name| glob_word_can_match(&next.raw, name))
                        }))
                {
                    return Err(self.refuse("assigned through an unmodelled shell mode"));
                }
                if can_option {
                    if can_enable && enabling.is_none() {
                        enabling = Some(true);
                    }
                    if can_set {
                        if can_enable && !set_options {
                            set_options_ambiguous = true;
                        } else {
                            set_options = true;
                            set_options_ambiguous = false;
                        }
                    }
                    continue;
                }
            }
            options = false;
            if enabling == Some(true) {
                let set_modelled = matches!(
                    text.as_str(),
                    "allexport"
                        | "braceexpand"
                        | "errexit"
                        | "hashall"
                        | "noclobber"
                        | "noglob"
                        | "notify"
                        | "nounset"
                        | "physical"
                        | "pipefail"
                        | "verbose"
                        | "xtrace"
                );
                let modelled = if set_options {
                    set_modelled
                } else if set_options_ambiguous {
                    set_modelled || MODELLED.contains(&text.as_str())
                } else {
                    MODELLED.contains(&text.as_str())
                };
                if !modelled {
                    return Err(self.refuse("assigned through an unmodelled shell mode"));
                }
            }
        }
        Ok(())
    }

    /// The one brace-expanded word of a merged run, when
    /// the run expands to exactly one word; a brace
    /// sequence in a prefix position is unmodelled there
    /// and refuses fail-closed.
    fn run_word<'t>(&self, run: &[tree_sitter::Node<'t>]) -> Option<ArgWord<'t>> {
        let mut words = self.arg_words(run);
        if words.len() == 1 { words.pop() } else { None }
    }

    /// The literal command name of a command word, judged
    /// on its merged run so a split spelling is the word
    /// bash expands it to, or the refusal for an
    /// indirect, escape-quoted, assignment-shaped, or
    /// unmodelled one (`$c`, `$'eval'`, `pkgrel\=2`, a
    /// brace or glob spelling, `command [\s]et -o
    /// posix`).
    fn command_name(&self, run: &[tree_sitter::Node<'_>]) -> Result<String, BackendError> {
        let raw: String = run.iter().map(|node| self.text(*node)).collect();
        if raw.contains("\\\n") || raw.contains("\\\r\n") {
            return Err(self.refuse("joined by a continuation splitting a word"));
        }
        let name = match self.merged_form(run) {
            WordForm::Literal(name) => name,
            WordForm::AnsiC => {
                return Err(self.refuse("assigned through an ANSI-C command word"));
            }
            WordForm::Translated => {
                return Err(self.refuse("assigned through a translated command word"));
            }
            WordForm::Indirect | WordForm::BraceOverflow => {
                return Err(self.refuse("assigned through an indirect command word"));
            }
        };
        if is_assignment_word(&name) {
            // An assignment-shaped word joined to the
            // previous command by a continuation
            // (`pkgname=hello \\<newline>pkgrel=1`) is an
            // argument of that command, not the literal.
            let before = self.source[..run[0].start_byte()].trim_end();
            if before.ends_with('\\') {
                return Err(self.refuse("joined to the previous command by a continuation"));
            }
            return Err(self.refuse("not a single literal top-level assignment"));
        }
        if !is_command_word(&name) {
            return Err(self.refuse("assigned through an unmodelled command word"));
        }
        Ok(name)
    }

    /// Whether an argument node is a file descriptor
    /// allocation (`{fd}` immediately before a redirection
    /// operator), which the parser reads as a brace
    /// argument. It is not a target, name, or option of
    /// the command it rides on; `fd_allocation` judges the
    /// allocated name.
    fn is_fd_alloc_arg(&self, node: tree_sitter::Node<'_>) -> bool {
        let text = self.text(node);
        text.strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .is_some_and(is_identifier)
            && matches!(
                self.source.as_bytes().get(node.end_byte()),
                Some(b'<') | Some(b'>')
            )
    }

    /// `printf` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`printf {-v,pkgrel} 2` assigns): `-v` with an
    /// identifier-validated target other than `pkgrel`,
    /// a literal format or an escape-quoted word that
    /// cannot spell `-v`, and argument words are
    /// modelled. `printf --` stops option parsing, so
    /// a following `-v` is the format. An unmodelled
    /// option, an expansion in option position that
    /// could split or spell `-v` before a target and a
    /// value, and a glob pattern there that can match
    /// the `-v` form with its target and format after
    /// it or supplied by the same expansion refuse. A
    /// pattern that cannot match either form is the
    /// format and stays modelled.
    fn check_printf(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        let words = self.arg_words(args);
        let mut index = 0;
        while index < words.len() {
            let word = &words[index];
            let text = match &word.form {
                WordForm::Literal(text) => text.clone(),
                WordForm::AnsiC | WordForm::Translated => {
                    if words.len() - index >= 2 && self.word_could_spell_v(word) {
                        return Err(self.refuse("assigned through an unmodelled printf option"));
                    }
                    // An escape-quoted part merged into a
                    // pattern (`printf $''[-]v pkgrel 2`)
                    // decodes before pathname expansion,
                    // so the pattern is judged against
                    // the `-v` forms the same way a
                    // literal pattern is.
                    let remaining = words.len() - index;
                    let separate = glob_word_can_match(&word.raw, "-v")
                        && (remaining >= 3
                            || ((glob_name_word_assigns(&word.raw, "")
                                || glob_can_match_shape(&word.raw, &element_assign_shape()))
                                && glob_can_match_shape(&word.raw, &data_word_shape())));
                    let attached = glob_name_word_assigns(&word.raw, "-v")
                        && (remaining >= 2 || glob_can_match_shape(&word.raw, &data_word_shape()));
                    let attached_element = glob_can_match_shape(
                        &word.raw,
                        &GlobShape::Seq(vec![GlobShape::Literal("-v"), element_assign_shape()]),
                    ) && (remaining >= 2
                        || glob_can_match_shape(&word.raw, &data_word_shape()));
                    if separate || attached || attached_element {
                        return Err(self.refuse("assigned through an unmodelled printf option"));
                    }
                    return Ok(());
                }
                WordForm::Indirect if word.kind == "string" && words.len() - index <= 2 => {
                    return Ok(());
                }
                // A brace expansion past the bound in
                // option position expands to a sequence
                // that can start `-v pkgrel`; after
                // `--` or a format word it is data and
                // never reaches this judgement.
                WordForm::Indirect | WordForm::BraceOverflow => {
                    return Err(self.refuse("assigned through an unmodelled printf option"));
                }
            };
            if text == "--" {
                return Ok(());
            }
            if !text.starts_with('-') || text == "-" {
                let remaining = words.len() - index;
                let separate = glob_word_can_match(&word.raw, "-v")
                    && (remaining >= 3
                        || ((glob_name_word_assigns(&word.raw, "")
                            || glob_can_match_shape(&word.raw, &element_assign_shape()))
                            && glob_can_match_shape(&word.raw, &data_word_shape())));
                let attached = glob_name_word_assigns(&word.raw, "-v")
                    && (remaining >= 2 || glob_can_match_shape(&word.raw, &data_word_shape()));
                let attached_element = glob_can_match_shape(
                    &word.raw,
                    &GlobShape::Seq(vec![GlobShape::Literal("-v"), element_assign_shape()]),
                ) && (remaining >= 2
                    || glob_can_match_shape(&word.raw, &data_word_shape()));
                if separate || attached || attached_element {
                    return Err(self.refuse("assigned through an unmodelled printf option"));
                }
                return Ok(());
            }
            if text == "-v" {
                if let Some(target) = words.get(index + 1) {
                    self.check_target_word(
                        target,
                        "assigned through printf -v",
                        "assigned through an indirect printf -v",
                        "assigned through an unmodelled word form in a printf target",
                        true,
                    )?;
                }
                index += 2;
            } else if let Some(target) = text.strip_prefix("-v") {
                self.check_target_text(
                    target.strip_prefix('=').unwrap_or(target),
                    "assigned through printf -v",
                    "assigned through an unmodelled word form in a printf target",
                    TargetKind::Assign,
                    Some((&word.raw, &text[..text.len() - target.len()])),
                    true,
                )?;
                index += 1;
            } else {
                return Err(self.refuse("assigned through an unmodelled printf option"));
            }
        }
        Ok(())
    }

    /// `read` in the modelled shape, judged on the
    /// brace-expanded argument sequence
    /// (`read -p {prompt,pkgrel}` reads into
    /// `pkgrel`): modelled options, option arguments
    /// as data (`-p` prompt and the rest), and
    /// identifier-validated targets other than
    /// `pkgrel`, including the `-a` array name. A glob
    /// pattern in a consumed option-argument position
    /// that can shift a judged name into the target
    /// position refuses, and an unmodelled option
    /// refuses. A pattern in option position is judged
    /// as the cluster it can match, split spellings
    /// included (`read [\-]r x` and `read [\-]a x`
    /// stay modelled, `read [\-]a pkgrel` refuses), so
    /// option parsing and the consumed or target role
    /// of the following word carry through the sequence
    /// the same way a literal cluster's do.
    fn check_read(&self, args: &[tree_sitter::Node<'_>]) -> Result<(), BackendError> {
        let words = self.arg_words(args);
        let mut index = 0;
        while index < words.len() {
            let Some(text) = words[index].literal().map(str::to_owned) else {
                break;
            };
            if text == "--" {
                index += 1;
                break;
            }
            if let Some(advance) = self.check_read_pattern(&words, index)? {
                index += advance;
                continue;
            }
            if !text.starts_with('-') || text == "-" {
                break;
            }
            let cluster = &text[1..];
            let mut consumed_next = false;
            for (position, option) in cluster.char_indices() {
                if matches!(option, 'a' | 'd' | 'i' | 'n' | 'N' | 'p' | 't' | 'u') {
                    let attached = &cluster[position + option.len_utf8()..];
                    if option == 'a' {
                        if attached.is_empty() {
                            if let Some(target) = words.get(index + 1) {
                                self.check_target_word(
                                    target,
                                    "assigned through read",
                                    "assigned through an indirect read target",
                                    "assigned through an unmodelled word form in a read target",
                                    false,
                                )?;
                            }
                            consumed_next = true;
                        } else {
                            self.check_target_text(
                                attached,
                                "assigned through read",
                                "assigned through an unmodelled word form in a read target",
                                TargetKind::Assign,
                                Some((&words[index].raw, &text[..text.len() - attached.len()])),
                                false,
                            )?;
                        }
                    } else if attached.is_empty() {
                        if let Some(consumed) = words.get(index + 1) {
                            self.check_consumed_glob(
                                consumed,
                                "assigned through an unmodelled read option",
                                true,
                            )?;
                        }
                        consumed_next = true;
                    }
                    break;
                }
                if !matches!(option, 'e' | 'r' | 's') {
                    return Err(self.refuse("assigned through an unmodelled read option"));
                }
            }
            index += if consumed_next { 2 } else { 1 };
        }
        for target in &words[index.min(words.len())..] {
            self.check_target_word(
                target,
                "assigned through read",
                "assigned through an indirect read target",
                "assigned through an unmodelled word form in a read target",
                true,
            )?;
        }
        Ok(())
    }

    /// `mapfile`/`readarray` in the modelled shape,
    /// judged on the brace-expanded argument sequence
    /// (`mapfile -d {x,pkgrel}` reads into `pkgrel`):
    /// modelled options and an identifier-validated
    /// target other than `pkgrel`. A `-C` callback
    /// runs a recipe function per line, a glob pattern
    /// in a consumed option-argument position that can
    /// shift a judged name into the target position or
    /// a `-C` callback into the option position with
    /// any identifier callback word after it or
    /// supplied by the same expansion (the callback
    /// is evaluated with the index and line as
    /// arguments, so any identifier there can assign
    /// through them), and an unmodelled option refuse.
    /// A pattern in option position is judged as the
    /// cluster it can match, split spellings included
    /// (`mapfile [\-]t x` stays modelled, `mapfile
    /// [\-]C cb` refuses), so option parsing and the
    /// consumed or target role of the following word
    /// carry through the sequence the same way a
    /// literal cluster's do.
    fn check_mapfile(
        &self,
        name: &str,
        args: &[tree_sitter::Node<'_>],
    ) -> Result<(), BackendError> {
        let (assigned, indirect, unmodelled) = if name == "mapfile" {
            (
                "assigned through mapfile",
                "assigned through an indirect mapfile target",
                "assigned through an unmodelled word form in a mapfile target",
            )
        } else {
            (
                "assigned through readarray",
                "assigned through an indirect readarray target",
                "assigned through an unmodelled word form in a readarray target",
            )
        };
        let words = self.arg_words(args);
        let mut index = 0;
        while index < words.len() {
            let Some(text) = words[index].literal().map(str::to_owned) else {
                break;
            };
            if text == "--" {
                index += 1;
                break;
            }
            if let Some(advance) =
                self.check_mapfile_pattern(&words, index, assigned, indirect, unmodelled)?
            {
                index += advance;
                continue;
            }
            if !text.starts_with('-') || text == "-" {
                break;
            }
            let cluster = &text[1..];
            let mut consumed_next = false;
            for (position, option) in cluster.char_indices() {
                if option == 'C' {
                    return Err(self.refuse("assigned through a mapfile callback"));
                }
                if matches!(option, 'c' | 'd' | 'n' | 'O' | 's' | 'u') {
                    if cluster[position + option.len_utf8()..].is_empty() {
                        if words.get(index + 1).is_some() {
                            self.check_mapfile_consumed(&words, index + 1)?;
                        }
                        consumed_next = true;
                    }
                    break;
                }
                if option != 't' {
                    return Err(self.refuse("assigned through an unmodelled mapfile option"));
                }
            }
            index += if consumed_next { 2 } else { 1 };
        }
        for target in &words[index.min(words.len())..] {
            self.check_target_word(target, assigned, indirect, unmodelled, false)?;
        }
        Ok(())
    }
    /// A `read` pattern word in option position, judged
    /// as the cluster it can match: a modelled cluster
    /// keeps option parsing alive, a consuming cluster
    /// judges the following word in its consumed or
    /// `-a` target role (and as a target under an
    /// attached or modelled reading of the same
    /// pattern), an attached `-a` judged name refuses,
    /// and a pattern that can match a data word as well
    /// as an option cluster refuses fail-closed. An
    /// exact literal cluster and a plain target word
    /// carry no pattern shape and return `None` for
    /// the literal judgement. The return is the number
    /// of words the pattern consumes.
    fn check_read_pattern(
        &self,
        words: &[ArgWord<'_>],
        index: usize,
    ) -> Result<Option<usize>, BackendError> {
        let raw = &words[index].raw;
        let cluster = |tail: GlobShape| {
            GlobShape::Seq(vec![
                GlobShape::Literal("-"),
                GlobShape::Star(Box::new(GlobShape::OneOf("ers"))),
                tail,
            ])
        };
        let can_modelled = glob_can_match_shape(
            raw,
            &GlobShape::Seq(vec![
                GlobShape::Literal("-"),
                GlobShape::Plus(Box::new(GlobShape::OneOf("ers"))),
            ]),
        );
        let can_a = glob_can_match_shape(raw, &cluster(GlobShape::Literal("a")));
        let can_other = glob_can_match_shape(raw, &cluster(GlobShape::OneOf("dinNptu")));
        let can_attached = glob_can_match_shape(
            raw,
            &cluster(GlobShape::Seq(vec![
                GlobShape::OneOf("dinNptua"),
                GlobShape::Plus(Box::new(GlobShape::Any)),
            ])),
        );
        let can_attached_judged = glob_can_match_shape(
            raw,
            &cluster(GlobShape::Seq(vec![
                GlobShape::Literal("a"),
                GlobShape::Alt(vec![judged_name_shape(), element_assign_shape()]),
            ])),
        );
        let can_terminator = glob_word_can_match(raw, "--");
        let can_dash = glob_can_match_shape(
            raw,
            &GlobShape::Seq(vec![
                GlobShape::Literal("-"),
                GlobShape::Plus(Box::new(GlobShape::Any)),
            ]),
        );
        let can_data = glob_can_match_shape(
            raw,
            &GlobShape::Seq(vec![
                GlobShape::DataStart,
                GlobShape::Star(Box::new(GlobShape::Any)),
            ]),
        );
        if !can_dash && !can_terminator {
            return Ok(None);
        }
        if can_data {
            return Err(self.refuse("assigned through an unmodelled read option"));
        }
        if can_attached_judged {
            return Err(self.refuse("assigned through read"));
        }
        if can_a || can_other {
            if let Some(next) = words.get(index + 1) {
                if can_a || can_attached || can_modelled || can_terminator {
                    self.check_target_word(
                        next,
                        "assigned through read",
                        "assigned through an indirect read target",
                        "assigned through an unmodelled word form in a read target",
                        false,
                    )?;
                }
                if can_other {
                    self.check_consumed_glob(
                        next,
                        "assigned through an unmodelled read option",
                        true,
                    )?;
                }
            }
            return Ok(Some(2));
        }
        if can_attached || can_modelled || can_terminator {
            return Ok(Some(1));
        }
        Err(self.refuse("assigned through an unmodelled read option"))
    }

    /// A `mapfile` pattern word in option position,
    /// judged as the cluster it can match the same way
    /// a `read` pattern is: a modelled cluster keeps
    /// option parsing alive, a consuming cluster judges
    /// the following word as its consumed argument (and
    /// as a target under an attached or modelled
    /// reading), a callback cluster refuses, and a
    /// pattern that can match a data word as well as an
    /// option cluster refuses fail-closed.
    fn check_mapfile_pattern(
        &self,
        words: &[ArgWord<'_>],
        index: usize,
        assigned: &'static str,
        indirect: &'static str,
        unmodelled: &'static str,
    ) -> Result<Option<usize>, BackendError> {
        let raw = &words[index].raw;
        let cluster = |tail: GlobShape| {
            GlobShape::Seq(vec![
                GlobShape::Literal("-"),
                GlobShape::Star(Box::new(GlobShape::Literal("t"))),
                tail,
            ])
        };
        let can_modelled = glob_can_match_shape(
            raw,
            &GlobShape::Seq(vec![
                GlobShape::Literal("-"),
                GlobShape::Plus(Box::new(GlobShape::Literal("t"))),
            ]),
        );
        let can_consume = glob_can_match_shape(raw, &cluster(GlobShape::OneOf("cdnOsu")));
        let can_attached = glob_can_match_shape(
            raw,
            &cluster(GlobShape::Seq(vec![
                GlobShape::OneOf("cdnOsu"),
                GlobShape::Plus(Box::new(GlobShape::Any)),
            ])),
        );
        let can_callback = glob_can_match_shape(
            raw,
            &cluster(GlobShape::Seq(vec![
                GlobShape::Literal("C"),
                GlobShape::Star(Box::new(GlobShape::Any)),
            ])),
        );
        let can_terminator = glob_word_can_match(raw, "--");
        let can_dash = glob_can_match_shape(
            raw,
            &GlobShape::Seq(vec![
                GlobShape::Literal("-"),
                GlobShape::Plus(Box::new(GlobShape::Any)),
            ]),
        );
        let can_data = glob_can_match_shape(
            raw,
            &GlobShape::Seq(vec![
                GlobShape::DataStart,
                GlobShape::Star(Box::new(GlobShape::Any)),
            ]),
        );
        if !can_dash && !can_terminator {
            return Ok(None);
        }
        if can_data {
            return Err(self.refuse("assigned through an unmodelled mapfile option"));
        }
        if can_callback {
            return Err(self.refuse("assigned through a mapfile callback"));
        }
        if can_consume {
            if let Some(next) = words.get(index + 1) {
                self.check_mapfile_consumed(words, index + 1)?;
                if can_attached || can_modelled || can_terminator {
                    self.check_target_word(next, assigned, indirect, unmodelled, false)?;
                }
            }
            return Ok(Some(2));
        }
        if can_attached || can_modelled || can_terminator {
            return Ok(Some(1));
        }
        Err(self.refuse("assigned through an unmodelled mapfile option"))
    }

    /// Judge a `mapfile` consumed option argument: a
    /// pattern there that can shift a judged name into
    /// the target position refuses, and a pattern that
    /// can also match `-C` shifts a callback into the
    /// option position, with the following word or a
    /// further match as the callback bash evaluates per
    /// line with the index and line as arguments: any
    /// identifier callback can assign through those
    /// arguments, so the callback is judged by its
    /// identifier shape, not by a list of builtin names.
    fn check_mapfile_consumed(
        &self,
        words: &[ArgWord<'_>],
        index: usize,
    ) -> Result<(), BackendError> {
        let consumed = &words[index];
        self.check_consumed_glob(
            consumed,
            "assigned through an unmodelled mapfile option",
            false,
        )?;
        let callback_follows = words
            .get(index + 1)
            .is_some_and(|next| match next.literal() {
                Some(text) => {
                    is_identifier(text)
                        || text == "."
                        || glob_can_match_shape(&next.raw, &callback_word_shape())
                }
                None => true,
            });
        if glob_multi_match_capable(&consumed.raw)
            && glob_word_can_match(&consumed.raw, "-C")
            && (callback_follows || glob_can_match_shape(&consumed.raw, &callback_word_shape()))
        {
            return Err(self.refuse("assigned through a mapfile callback"));
        }
        Ok(())
    }
}

/// The modelled form of one brace-expanded word,
/// judged on its raw text the way the parser's word
/// form judges a source word: escape-quoted and
/// translated parts are their own class, an expansion
/// part is indirect, and a literal part is decoded
/// with its quoting removed. An ANSI-C part whose
/// escapes all decode to known characters, and an
/// empty translated part, and a literal default,
/// alternate, or assign-default fragment merged into
/// the expanded word decode to the literal text bash
/// word-expands (`$''pkgrel` from `$''{prompt,pkgrel}`
/// and `${z:-}pkgrel` from `${z:-}{prompt,pkgrel}` are
/// the target `pkgrel`, `$''-a` the conjunction), so the
/// expanded sequence is judged whole; an escape that
/// could decode to an arbitrary character, a
/// non-empty translated part, and an expansion part
/// keep their own class.
fn classify_expanded_word<'t>(raw: String) -> ArgWord<'t> {
    let bytes = raw.as_bytes();
    let mut form = None;
    let mut decoded = String::new();
    let mut decodable = true;
    let mut escape_quoted = false;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => match raw[index + 1..].chars().next() {
                Some('\n') => index += 2,
                Some(ch) => {
                    decoded.push(ch);
                    index += 1 + ch.len_utf8();
                }
                None => {
                    decoded.push('\\');
                    index += 1;
                }
            },
            b'\'' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'\'' {
                    let ch = raw[index..].chars().next().unwrap_or('?');
                    decoded.push(ch);
                    index += ch.len_utf8();
                }
                index += 1;
            }
            b'"' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    if bytes[index] == b'$'
                        && bytes.get(index + 1) == Some(&b'{')
                        && let Some(end) = span_end(&raw, index)
                        && let Some(value) = literal_expansion_value(&raw, index, end, 0)
                    {
                        // A literal default fragment inside
                        // the quotes decodes to its value
                        // (`"${z:-}"pkgrel` is the target
                        // `pkgrel`).
                        decoded.push_str(&value);
                        index = end;
                    } else if bytes[index] == b'\\'
                        && matches!(bytes.get(index + 1), Some(b'$' | b'`' | b'"' | b'\\'))
                    {
                        decoded.push(bytes[index + 1] as char);
                        index += 2;
                    } else if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&b'\n') {
                        index += 2;
                    } else {
                        if matches!(bytes[index], b'$' | b'`') {
                            form = Some(WordForm::Indirect);
                            decodable = false;
                        }
                        let ch = raw[index..].chars().next().unwrap_or('?');
                        decoded.push(ch);
                        index += ch.len_utf8();
                    }
                }
                index += 1;
            }
            b'$' if bytes.get(index + 1) == Some(&b'\'') => {
                form = Some(WordForm::AnsiC);
                escape_quoted = true;
                let end = span_end(&raw, index).unwrap_or(bytes.len());
                let content = &raw[index + 2..end.saturating_sub(1)];
                for unit in ansi_c_units(content) {
                    match unit {
                        Some(ch) => decoded.push(ch),
                        None => decodable = false,
                    }
                }
                index = end;
            }
            b'$' if bytes.get(index + 1) == Some(&b'"') => {
                form = Some(WordForm::Translated);
                escape_quoted = true;
                let end = span_end(&raw, index).unwrap_or(bytes.len());
                if end > index + 3 {
                    decodable = false;
                }
                index = end;
            }
            b'$' | b'`' => {
                // A literal default, alternate, or
                // assign-default fragment decodes to the
                // literal value it can carry
                // (`${z:-}pkgrel` from
                // `${z:-}{prompt,pkgrel}` is the target
                // `pkgrel`); a carried or computed part
                // is indirect.
                let end = span_end(&raw, index).unwrap_or(bytes.len());
                if bytes[index] == b'$'
                    && bytes.get(index + 1) == Some(&b'{')
                    && let Some(value) = literal_expansion_value(&raw, index, end, 0)
                {
                    decoded.push_str(&value);
                } else {
                    form = Some(WordForm::Indirect);
                    decodable = false;
                }
                index = end;
            }
            b'<' | b'>' if bytes.get(index + 1) == Some(&b'(') => {
                form = Some(WordForm::Indirect);
                decodable = false;
                index = span_end(&raw, index).unwrap_or(bytes.len());
            }
            _ => {
                let ch = raw[index..].chars().next().unwrap_or('?');
                decoded.push(ch);
                index += ch.len_utf8();
            }
        }
    }
    let form = if escape_quoted && decodable {
        WordForm::Literal(decoded)
    } else {
        form.unwrap_or_else(|| match literal_word(&raw, 0) {
            Some(text) => WordForm::Literal(text),
            None => WordForm::Indirect,
        })
    };
    let kind = if matches!(form, WordForm::Indirect) && raw.starts_with('"') {
        "string"
    } else {
        "word"
    };
    ArgWord {
        raw,
        form,
        kind,
        node: None,
    }
}

/// The decoded units of ANSI-C quoted content: each
/// character as itself, an escape that could decode to
/// an arbitrary character (a hex, unicode, or octal
/// escape) as an unknown unit, and a named escape as a
/// control character, which cannot spell `-` or `v`.
fn ansi_c_units(content: &str) -> Vec<Option<char>> {
    let mut units = Vec::new();
    let mut chars = content.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(kind @ ('x' | 'u' | 'U')) => {
                    // Consume the escape's hex digits so
                    // the next unit is the next character.
                    let digits = match kind {
                        'x' => 2,
                        'u' => 4,
                        _ => 8,
                    };
                    for _ in 0..digits {
                        let mut peek = chars.clone();
                        if peek.next().is_some_and(|c| c.is_ascii_hexdigit()) {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    units.push(None);
                }
                Some(c) if c.is_ascii_digit() => {
                    for _ in 0..2 {
                        let mut peek = chars.clone();
                        if peek.next().is_some_and(|c| c.is_ascii_digit()) {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    units.push(None);
                }
                // `\cX` consumes X with the escape: the
                // unit is the control character it names,
                // never X itself spelling an option.
                Some('c') => {
                    chars.next();
                    units.push(Some('\0'));
                }
                Some(_) => units.push(Some('\0')),
                None => break,
            },
            c => units.push(Some(c)),
        }
    }
    units
}

/// Inside double quotes bash keeps a backslash before
/// ordinary characters literal; only $, `, ", \ and
/// newline are escaped.
fn unescape_double_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next @ ('$' | '`' | '"' | '\\')) => out.push(next),
                Some('\n') => {}
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Remove backslash escapes from a literal word: `\eval`
/// and `e\val` name the same command as `eval`.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next()
                && next != '\n'
            {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Whether a literal word is assignment-shaped
/// (`name=value`, `name+=value`, `name[subscript]=value`)
/// rather than a command name or argument.
fn is_assignment_word(text: &str) -> bool {
    let name_len = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    if name_len == 0
        || text[..name_len]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    {
        return false;
    }
    let mut rest = &text[name_len..];
    if let Some(subscript) = rest.strip_prefix('[') {
        match split_subscript(subscript) {
            Some((_, tail)) => rest = tail,
            None => return false,
        }
    }
    rest.starts_with('=') || rest.starts_with("+=")
}

/// The name of a source word bash recognises as an
/// assignment (`name=value`, `name+=value`,
/// `name[subscript]=value`), judged on the source text
/// rather than its decoded literal: the name, the
/// subscript brackets, and the operator are unquoted
/// and unescaped in the source, while the subscript
/// content and the value may carry quoted or expansion
/// parts (`a["pkgrel=2"]='99'`). A quoted or escaped
/// name, bracket, or operator (`'a[x]=1'`, `a'[x]=1'`,
/// `a\[x\]=1`) is a command name, not an assignment.
fn assignment_word_name(text: &str) -> Option<&str> {
    let name_len = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    let name = &text[..name_len];
    if !is_identifier(name) {
        return None;
    }
    let mut rest = &text[name_len..];
    if let Some(subscript) = rest.strip_prefix('[') {
        let (_, tail) = split_subscript(subscript)?;
        rest = tail;
    }
    (rest.starts_with('=') || rest.starts_with("+=")).then_some(name)
}

/// The first function definition in the tree, in source
/// order: the modelled header ends there. Iterative, so
/// nesting depth cannot overflow the call stack before
/// the scan's depth bound refuses.
fn first_function_start(root: tree_sitter::Node<'_>) -> Option<usize> {
    let mut first = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_definition" {
            first = Some(first.map_or(node.start_byte(), |known: usize| {
                known.min(node.start_byte())
            }));
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    first
}

/// Byte ranges whose text carries no shell words: quoted
/// strings, heredoc bodies, and comments. A continuation
/// or a brace spelling inside one splits and assigns
/// nothing. Iterative for the same depth bound.
fn excluded_ranges(root: tree_sitter::Node<'_>) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "string"
                | "raw_string"
                | "heredoc_body"
                | "comment"
                | "ansi_c_string"
                | "translated_string"
        ) {
            ranges.push((node.start_byte(), node.end_byte()));
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    ranges
}

fn in_ranges(ranges: &[(usize, usize)], index: usize) -> bool {
    ranges
        .iter()
        .any(|(start, end)| index >= *start && index < *end)
}

/// Refuse a continuation splitting a word anywhere in
/// the recipe (`pkg\<newline>rel=2` in the header, in a
/// declaration, or in `package()`): the modelled shape
/// does not name a word split that way. A continuation
/// between words (`printf -v \<newline>pkgrel`, a long
/// command continued after a space) is modelled, and one
/// inside a quoted string, heredoc body, or comment
/// splits nothing.
fn continuation_split(source: &str, ranges: &[(usize, usize)]) -> Option<&'static str> {
    let bytes = source.as_bytes();
    for index in 0..bytes.len() {
        if bytes[index] != b'\\' {
            continue;
        }
        let newline = bytes.get(index + 1) == Some(&b'\n')
            || (bytes.get(index + 1) == Some(&b'\r') && bytes.get(index + 2) == Some(&b'\n'));
        if !newline || in_ranges(ranges, index) {
            continue;
        }
        let glued = index > 0
            && !matches!(
                bytes[index - 1],
                b' ' | b'\t'
                    | b'\n'
                    | b'\r'
                    | b';'
                    | b'&'
                    | b'|'
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'<'
                    | b'>'
            );
        if glued {
            return Some("joined by a continuation splitting a word");
        }
    }
    None
}

/// Refuse a file descriptor allocation naming `pkgrel`
/// or a judged special (`true {pkgrel}>file` assigns
/// the allocated descriptor number). The parser reads
/// the allocation as a brace argument beside the
/// redirect, so the shape is judged on the source: a
/// whole `{name}` word immediately before a
/// redirection operator. An allocation to another
/// identifier and a brace argument word (`echo {a,b}`)
/// are modelled.
fn fd_allocation(source: &str, ranges: &[(usize, usize)]) -> Option<String> {
    let bytes = source.as_bytes();
    for index in 0..bytes.len() {
        if bytes[index] != b'{' || in_ranges(ranges, index) {
            continue;
        }
        let word_start = index == 0
            || matches!(
                bytes[index - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')'
            );
        if !word_start {
            continue;
        }
        let Some(close) = source[index..].find('}') else {
            continue;
        };
        let name = &source[index + 1..index + close];
        let redirect = matches!(bytes.get(index + close + 1), Some(b'<') | Some(b'>'));
        if redirect && is_identifier(name) && name == "pkgrel" {
            return Some("assigned through a file descriptor allocation".to_owned());
        }
        if redirect && is_identifier(name) && judged_special_name(name) {
            return Some(format!(
                "assigned through a file descriptor allocation naming {name}"
            ));
        }
    }
    None
}

/// Rewrite the single literal top-level `pkgrel=` line to
/// the stamped pkgrel. makepkg has no supported pkgrel
/// override: a trailing `pkgrel=<stamp>` argument and a
/// `pkgrel` environment value both lose to the recipe
/// assignment, so the modelled mechanism is this one line
/// replacement in a staged copy.
///
/// The modelled shape is an allowlist, stated plainly:
/// the recipe parses without error under the dedicated
/// bash parser, from modelled node kinds, within a
/// bounded nesting depth; exactly one literal `pkgrel=`
/// assignment sits at column zero before any function
/// definition, outside any conditional block, subshell,
/// group, pipeline, or list, carrying the `.SRCINFO`
/// pkgrel, alone on its line but for a trailing semicolon
/// or comment; every name position (assignment,
/// declaration, dynamic target, loop variable, unset,
/// file descriptor allocation) carries an
/// identifier-validated literal other than `pkgrel`,
/// except the one literal assignment; every direct
/// arithmetic-evaluating text position (an arithmetic
/// command or expansion, `let`, a `[[ ... ]]` comparison
/// operand, a test `-v` operand subscript in every
/// spelling, an expansion subscript, offset, or length,
/// an array or assignment subscript, a declaration
/// assignment subscript, and a string
/// literal inside an arithmetic context) is judged on
/// its literal text and refuses a direct assignment to
/// `pkgrel`, including through a nested expansion's
/// evaluated parts inside a pattern, trim,
/// case-modification, or error word, or an indirect
/// expansion carrying a value into the arithmetic; a
/// comment, heredoc, or case construct inside a command
/// substitution in judged arithmetic text or in one of
/// those pattern parts refuses as outside the span
/// lexer's bound, whatever delimiter spelling the
/// heredoc carries; a herestring and a shift inside an
/// arithmetic expansion or command in such a
/// substitution stay modelled, a shift spelled at shell
/// level there refuses heredoc-shaped, a subscript is
/// judged on its full source text split at the matching
/// close bracket rather than the parser's truncated
/// index node, so the assignment operator after a nested
/// subscript is judged in every subscript position, a
/// `#` directly against a herestring operator in judged
/// text is scanned as the herestring word's text while
/// a spaced `#` there is a comment and refuses, an
/// escaped bracket in judged arithmetic text is
/// normalised to the bracket bash arithmetic-evaluates
/// before judgement in every judged position, pattern
/// literal text excepted, a continuation in judged
/// arithmetic text is removed entirely joining the
/// surrounding text as bash joins it, an ANSI-C quoted
/// part there is decoded to the characters bash
/// word-expands, a literal default, alternate, or
/// assign-default word there is judged as the literal
/// value it can carry concatenated with the
/// surrounding text, an escaped name or operator
/// fragment and a brace-expansion spelling there
/// refuse, an array element subscript is judged
/// from the array literal's source text so a backquote
/// or whitespace inside it does not fragment the
/// element and an element after a continuation is
/// judged as the element bash evaluates, words a
/// redirect interleaves into a command are judged as
/// that command's words in source order, an assignment
/// word after the `time` keyword, redirect-interleaved
/// or with a quoted value or subscript part, is judged
/// on its subscript the same way a declaration
/// assignment word is unless a command follows it and
/// it is only that command's environment prefix, a
/// wholly quoted or escaped assignment-shaped word
/// there is a command name and stays modelled, and a
/// valid indirect read in a pattern part, the
/// indirect-prefix and special-name forms included,
/// stays modelled while an indirect form bash rejects
/// outright there refuses.
/// A glob spelling inside a subscript is not expanded there and assigns
/// nothing, but an unquoted glob pattern in a name position is
/// pathname-expanded before the builtin sees it: a dynamic target,
/// unset name, or declaration name word whose pattern can match
/// `pkgrel` or a judged special name (`printf -v pkgre[l] 2` with a
/// `pkgrel` file present, attached-option and char-class spellings
/// included — equivalence, collating, and POSIX classes among
/// them, an unrecognized POSIX class name matching nothing so
/// its negation matches, and a multi-character or empty
/// equivalence or collating class, a non-ASCII equivalence
/// class, and a range with a non-ASCII or collating bound
/// refusing fail-closed — judged as the union of exact matching
/// (`nocaseglob` off in the C locale, where a negated class
/// naming the other case matches and an equivalence class
/// matches only its own character) and case-insensitive
/// matching (`nocaseglob` on, an equivalence class matching
/// its case equivalents in a non-C locale), POSIX classes
/// exact in both) refuses, while a quoted or escaped bracket
/// names the element, a pattern that cannot match in either
/// mode (`pkgre[x]`, `pkgre[!l]`, `pkgre[[.].]]`, `other[0]`)
/// stays modelled, a declaration name word the parser
/// cannot parse (`declare pkgre[[.].]]`) refusing under the
/// parse bound, and an assignment-like declaration or nameref
/// value word is not pathname-expanded. An option word in `printf`, `wait`, `jobs`, or `test` whose pattern
/// can match the assigning option form (`printf [-]vpkgrel 2`, `wait
/// [-]ppkgrel`, `jobs [-]x`, `test [-]v`) refuses the same way, because
/// bash pathname-expands it before the builtin parses its options. Bash
/// brace-expands a judged builtin's argument list before pathname
/// expansion and option parsing, so the argument sequence is judged
/// after brace expansion (`printf {-v,pkgrel} 2`, `read -p
/// {prompt,pkgrel}`, `mapfile -d {x,pkgrel}`, `wait {-p,pkgrel}`, `jobs
/// {-x,printf,-v,pkgrel,2}`, and `test {-v,a[pkgrel=2]}` refuse; a
/// brace argument that cannot reach an assigning form, `printf {%s,x}
/// hi` or `read -p {prompt,x}`, stays modelled). An ANSI-C,
/// translated, or literal default, alternate, or
/// assign-default part merged into a brace or glob word is
/// literal deterministic text, not a carried value, so the
/// merged word is judged on its brace and pathname expansion
/// the same way (`read -p $''{prompt,pkgrel}`,
/// `read -p ${z:-}{prompt,pkgrel}`,
/// `printf $''{-v,pkgrel} 2`, `test $''{-v,a[pkgrel=2]}`,
/// `test ${z:-}{-v,a[pkgrel=2]}`, `read -p $''[a-z]* x`,
/// `read -p ${z:-p}[a-z]* x`, and `printf $''[-]v pkgrel 2`
/// refuse; `echo $''{pkgrel=2,x}`,
/// `echo ${z:-}{pkgrel=2,x}`, and a
/// `printf -- $''{-v,pkgrel} 2` format assign nothing and
/// stay modelled).
/// Bash brace-expands before parameter expansion, but
/// then word-splits the concatenated result of every
/// part of a word on IFS and pathname-expands it, so a
/// literal default, alternate, or assign-default word
/// in a consumed option-argument, `getopts` optstring,
/// or `test` position is judged on one joined skeleton
/// over all its literal fragments plus the literal,
/// quoted, ANSI-C, and translated parts between and
/// around them: unquoted IFS whitespace or a glob
/// metacharacter in a fragment value, a glob
/// metacharacter in literal text joined to a fragment
/// value, or an assigning shape a non-default IFS
/// could isolate across a part boundary (`pkgrel`, a
/// judged special, or `-C` in a consumed position;
/// `-v`, `-a`, or `-o` in a `test` position) refuses
/// fail-closed (`read -p ${z:-*} x`,
/// `read -p ${z:-prompt,}${w:-pkgrel}`,
/// `read -p ${z:-prompt,}pkgrel`,
/// `mapfile -c 1 -d ${z:-x,}${w:--C} typeset`,
/// `getopts ${z:-a,}${w:-pkgrel} x -a`,
/// `test x = ${z:-x,}${w:--a} -v a[pkgrel=2]`); a
/// quoted fragment, quoted, escaped, or ANSI-C text, a
/// literal separator outside a fragment value, and a
/// plain multi-fragment word (`read -p
/// ${z:-pro}${w:-mpt} x`) stay modelled, as do `echo`
/// and `printf --` fragment values and carried or
/// computed values under the residual.
/// A brace expansion past the scan's word or depth bound refuses
/// fail-closed in every judged position, consumed option-argument,
/// `getopts` optstring, and `test` operator and operand included,
/// because the expanded sequence is literal text the scan cannot
/// judge whole; only a position whose expanded words assign
/// nothing, `echo` arguments or a `printf --` format, models it.
/// A glob pattern expands to one word per matching filename, so a pattern in an
/// option, operator, consumed option-argument, `getopts` optstring, or
/// shell-mode position that can match the assigning form and shift a
/// judged name into the following position or supply the following
/// words itself (`read -p [a-z]* x`, `mapfile -d [a-z]* x`, `test
/// [-a]*`, `printf *`, `jobs *`, `set *o posix`, `shopt *s lastpipe`)
/// refuses, with the `wait` cluster judged against its `-[nf]*p`
/// grammar and the `jobs` cluster against its known-option
/// grammar with `x` anywhere in the cluster.
/// Supply and shift are judged by word shape, not by a list of
/// assigning names: a `jobs` pattern that can match the `-x`
/// cluster and a command word, a `mapfile` consumed pattern that
/// can match `-C` with any identifier callback word after it or
/// supplied by the same expansion, and a `read` consumed or
/// `printf` separate-option pattern that can match an assigning
/// element form refuse the same way.
/// A pattern that cannot match the assigning form or matches
/// exactly one filename stays modelled, and a pattern
/// matching exactly one filename in a sequence position is
/// judged as the one word it expands to there: a `test`
/// conjunction pattern (`test x = x [-]a [-]v
/// a[pkgrel=2]`, the operator in any spelling) puts the
/// next word in operator position, a pattern that can
/// supply the conjunction and `-v` judges the following
/// operand (`test x = x [-][av] a[pkgrel=2]`), and a
/// modelled-cluster pattern in `wait`, `jobs`, `set`, `shopt`,
/// `read`, or `mapfile`, or a modelled prefix pattern in `command`,
/// `builtin`, or `time`, in any spelling including one the parser
/// splits into adjacent argument nodes (`wait [\-]n -p pkgrel`, `jobs
/// [\-]xl printf -v pkgrel 2`, `set [\+]e -o posix`, `shopt [\-]s
/// extglob lastpipe`, `read [\-]a pkgrel`, `command [\-]p set -o
/// posix`) keeps option parsing and its state alive for the following
/// words, so the sequence refuses where the expanded words assign and
/// stays modelled where they assign nothing (`test x = x [-]a [-]v
/// pkgrel`, `wait [\-]n %1`, `set [\+]e`, `command [\-]p set -o
/// pipefail`). `PS4` is
/// prompt-expanded for every modelled xtrace line, so a literal value assigned to it is judged as prompt-
/// expansion text and an expansion there assigning `pkgrel` refuses;
/// `PS0`, `PS1`, `PS2`, `PS3`, `PROMPT_COMMAND`, `TIMEFORMAT`,
/// `BASH_ENV`, `ENV`, and a `read -p` prompt assign nothing in a non-
/// interactive recipe and stay modelled. `RANDOM`, `SRANDOM`,
/// `HISTCMD`, and `OPTIND` carry an implicit integer attribute, so a
/// literal value assigned to one is judged as arithmetic text and an
/// assignment spelling there refuses, ordinary seeding (`RANDOM=1`,
/// `OPTIND=1`) staying modelled; the other special names (`SECONDS`,
/// `LINENO`, `COLUMNS`, `LINES`, `HISTSIZE`, `HISTFILESIZE`,
/// `MAILCHECK`, `TMOUT`, `OPTERR`, `SHLVL`, the `COMP_*`, array, and
/// readonly specials) assign nothing through that path. A dynamic
/// target, nameref target, loop variable, or fd allocation naming `PS4`
/// or an integer special refuses outright, because its value source is
/// not a literal assignment word the scan judges. The scan does not
/// track whether xtrace is later enabled, a promptvars or noglob mode,
/// an `unset`, a `declare +i`, or a local shadow of a judged special,
/// so a direct literal assignment spelling there refuses in those
/// shapes too; a carried or computed value assigned to a judged special
/// stays under the named residual.
/// Every command word
/// is a modelled literal external command, path, recipe
/// function, or builtin in the modelled set, with
/// modelled options and shell modes only; and no
/// continuation splits a word anywhere. Prefixes
/// (`command -p`, `time -p`, `builtin --`, redirects,
/// assignment prefixes, and their pattern spellings
/// `command [\-]p`, `time [\-]p`, `builtin [\-]-`) are
/// unwrapped to the command that actually runs before
/// judging it. A builtin
/// outside the modelled set, an unmodelled mode or
/// option, an indirect, escape-quoted, glob, or
/// other expansion word form in a name, command, or
/// option position, a direct dynamic assignment to
/// `pkgrel`, or `return`/`exit` in the header refuses
/// naming the construct instead of guessing which value
/// makepkg would honour. Inside the shape, comments,
/// quoted strings including multiline, heredoc bodies,
/// argument and value words (ANSI-C, translated, and
/// indirect forms included, in the header as in a
/// function body), brace and glob arguments, ordinary
/// arithmetic and test reads, and a conditional block
/// opened and closed on one line carry no assignments
/// and stay modelled. Arithmetic value evaluation is
/// the named residual outside that judgement: a value
/// carried in a variable and arithmetic-evaluated
/// (`x='pkgrel=2'; ((x))`, and the same value reached
/// through `$((x))`, `let x`, `[[ x -eq 2 ]]`, an
/// expansion offset, a subscript in an assignment,
/// declaration, `printf -v`, `unset`, or test `-v`
/// operand, or `OPTIND` before `getopts`) or computed
/// as command output encoding an assignment
/// (`a[$(printf 'pkgrel\x5b0\x5d=2')]=99`, where only
/// `printf` interprets the format escapes) can reassign
/// `pkgrel` when makepkg sources the recipe, and the
/// scan does not evaluate carried or computed values,
/// because refusing every arithmetic variable read or
/// command substitution would refuse ordinary recipes.
/// Only the assignment token changes;
/// quoting is dropped and a trailing semicolon or
/// comment stays as written. The exact stamped artifact
/// spec is the backstop for that residual: it fails
/// collection rather than shipping a wrong pkgrel.
fn stamp_pkgrel(
    source: &str,
    stamp: &PackageRelease,
    declared: &PackageRelease,
) -> Result<String, BackendError> {
    let refuse = |reason: &str| {
        BackendError::Unsupported(format!("PKGBUILD pkgrel is {reason}; refusing to stamp it"))
    };
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|_| refuse("in a recipe with unmodelled shell syntax"))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| refuse("in a recipe with unmodelled shell syntax"))?;
    let root = tree.root_node();
    if root.has_error() {
        return Err(refuse("in a recipe with unmodelled shell syntax"));
    }
    let header_end = first_function_start(root).unwrap_or(source.len());
    let ranges = excluded_ranges(root);
    if let Some(reason) = continuation_split(source, &ranges) {
        return Err(refuse(reason));
    }
    if let Some(reason) = fd_allocation(source, &ranges) {
        return Err(refuse(&reason));
    }
    let mut scan = Scan {
        source,
        header_end,
        literal: None,
        declared,
    };
    scan.walk(root)?;
    let Some((start, end)) = scan.literal else {
        return Err(refuse("missing a literal top-level assignment"));
    };
    let mut stamped = String::with_capacity(source.len());
    stamped.push_str(&source[..start]);
    stamped.push_str("pkgrel=");
    stamped.push_str(&stamp.to_string());
    stamped.push_str(&source[end..]);
    Ok(stamped)
}

/// One declared arch package, from `.SRCINFO` when the
/// recipe carries one and from the literal PKGBUILD
/// assignments when it does not. OBS rejects dotfile source
/// names, so an OBS arch package never carries `.SRCINFO`;
/// the literal form is the declaration the claimed entry
/// proves. Only fields the declaration and plan judge are
/// carried.
struct DeclaredPackage {
    name: String,
    architecture: String,
    epoch: Option<String>,
    pkgver: String,
    pkgrel: PackageRelease,
    dependencies: Vec<String>,
    make_dependencies: Vec<String>,
    check_dependencies: Vec<String>,
    sources: Vec<DeclaredSource>,
}

enum DeclaredSource {
    File {
        filename: Option<String>,
        location: String,
    },
    Url {
        filename: Option<String>,
        url: String,
    },
}

/// Metadata variables the literal declaration judges. An
/// assignment to one of these outside the modelled places
/// (top level, or a `package`/`package_<name>` body for the
/// per-package set), or with a non-literal value, refuses
/// naming the variable: the declaration would otherwise
/// guess at what makepkg evaluates.
const DECLARED_VARS: &[&str] = &[
    "pkgbase",
    "pkgname",
    "pkgver",
    "pkgrel",
    "epoch",
    "arch",
    "depends",
    "makedepends",
    "checkdepends",
    "source",
];
const PACKAGE_OVERRIDE_VARS: &[&str] = &["depends", "arch"];

fn declared_var(name: &str) -> Option<&str> {
    // Arch-suffixed forms (`source_x86_64`) judge as their
    // base variable; the suffix selects the architecture.
    let base = name.split('_').next().unwrap_or(name);
    if DECLARED_VARS.contains(&name) {
        Some(name)
    } else if name.len() > base.len()
        && ["depends", "makedepends", "checkdepends", "source"].contains(&base)
    {
        Some(base)
    } else {
        None
    }
}

fn mentions_declared(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|token| declared_var(token).is_some())
}

fn literal_decl_word(source: &str, node: tree_sitter::Node<'_>) -> Option<String> {
    let text = |n: tree_sitter::Node<'_>| &source[n.byte_range()];
    match node.kind() {
        "word" | "number" => {
            let raw = text(node);
            if raw.contains('$') || raw.contains('`') || raw.contains('{') || raw.contains('}') {
                // Brace expansion would declare the literal
                // braces as a name bash never produces.
                None
            } else {
                Some(unescape(raw))
            }
        }
        "raw_string" => {
            let raw = text(node);
            raw.strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
                .map(str::to_owned)
        }
        "string" => {
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .any(|child| child.kind() != "string_content")
            {
                return None;
            }
            let raw = text(node);
            raw.strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .map(unescape_double_quoted)
        }
        "concatenation" => {
            let mut cursor = node.walk();
            let mut out = String::new();
            for child in node.named_children(&mut cursor) {
                out.push_str(&literal_decl_word(source, child)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// Literal values of one assignment: a scalar is one value,
/// an array its literal elements. Anything else refuses.
fn literal_values(
    source: &str,
    node: tree_sitter::Node<'_>,
    name: &str,
) -> Result<Vec<String>, BackendError> {
    let refuse = || {
        BackendError::Unsupported(format!(
            "PKGBUILD {name} is not a literal assignment; \
             declaration needs the static form (a literal \
             PKGBUILD or a .SRCINFO beside it)"
        ))
    };
    let Some(value) = node.child_by_field_name("value") else {
        return Err(refuse());
    };
    if value.kind() == "array" {
        let mut cursor = value.walk();
        let mut values = Vec::new();
        for child in value.named_children(&mut cursor) {
            if child.kind() == "comment" {
                continue;
            }
            if child.kind() == "subscript" {
                return Err(refuse());
            }
            values.push(literal_decl_word(source, child).ok_or_else(refuse)?);
        }
        Ok(values)
    } else {
        Ok(vec![literal_decl_word(source, value).ok_or_else(refuse)?])
    }
}

struct LiteralDeclaration {
    base: HashMap<String, Vec<String>>,
    overrides: HashMap<String, HashMap<String, Vec<String>>>,
    /// (package, var) overrides that only appended, so
    /// they extend the base value instead of replacing it.
    append_overrides: std::collections::HashSet<(String, String)>,
}

fn literal_declaration(source: &str) -> Result<LiteralDeclaration, BackendError> {
    let refuse = |reason: String| BackendError::Unsupported(reason);
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|_| refuse("PKGBUILD has unmodelled shell syntax".into()))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| refuse("PKGBUILD has unmodelled shell syntax".into()))?;
    let root = tree.root_node();
    if root.has_error() {
        return Err(refuse("PKGBUILD has unmodelled shell syntax".into()));
    }
    // The declaration scan recurses over the syntax tree; a
    // recipe nested past the bound refuses instead of
    // overflowing the stack. The walk itself is iterative.
    {
        let mut stack = vec![(root, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            if depth > 256 {
                return Err(refuse(
                    "PKGBUILD is nested past the modelled depth; \
                     declaration needs the static form"
                        .into(),
                ));
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                stack.push((child, depth + 1));
            }
        }
    }
    let mut decl = LiteralDeclaration {
        base: HashMap::new(),
        overrides: HashMap::new(),
        append_overrides: std::collections::HashSet::new(),
    };
    // The modelled shape: top-level literal assignments and
    // function definitions only. Any other top-level
    // statement (command, conditional, loop, dynamic
    // execution) can mutate the metadata makepkg evaluates,
    // so it refuses instead of declaring pre-mutation
    // values. Package bodies may run commands, but a
    // dynamic mutation of a judged variable there refuses
    // the same way.
    fn record(
        target: &mut HashMap<String, Vec<String>>,
        name: &str,
        append: bool,
        values: Vec<String>,
    ) -> Result<(), BackendError> {
        match target.entry(name.to_owned()) {
            std::collections::hash_map::Entry::Occupied(mut e) => {
                if append {
                    e.get_mut().extend(values);
                    Ok(())
                } else {
                    Err(BackendError::Unsupported(format!(
                        "PKGBUILD {name} is assigned more than once; \
                         declaration needs the static form"
                    )))
                }
            }
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(values);
                Ok(())
            }
        }
    }
    fn assignment(source: &str, node: tree_sitter::Node<'_>) -> Option<(String, bool)> {
        let name = node
            .child_by_field_name("name")
            .map(|n| source[n.byte_range()].to_owned())?;
        let append = source[node.byte_range()]
            .split('=')
            .next()
            .is_some_and(|lhs| lhs.trim_end().ends_with('+'));
        Some((name, append))
    }
    // Expansion side effects naming a declared variable
    // mutate it in the parent shell wherever the
    // expansion sits: arithmetic expansion, a parameter
    // assign-default, or an arithmetic subscript, inside
    // an assignment with an unrelated target
    // (`_x=$(( pkgrel++ ))`, `a[pkgrel++]=1`,
    // `_x=${pkgrel:=2}`) or bare in a command, loop list,
    // test, or redirect (`: ${depends:=zlib}`,
    // `echo ${a[pkgrel++]}`). Each expansion is judged on
    // its own span: a declared mention elsewhere in the
    // statement, a test bracket, or quoted literal text
    // assigns nothing.
    fn arithmetic_mutates_declared(segment: &str) -> bool {
        mentions_declared(segment)
            && (segment.contains("++")
                || segment.contains("--")
                || segment.char_indices().any(|(at, c)| {
                    c == '='
                        && !segment[at..].starts_with("==")
                        && !matches!(segment[..at].chars().last(), Some('<' | '>' | '!' | '='))
                }))
    }
    fn expansion_mutates_declared(text: &str) -> bool {
        // One `${...}` expansion: assign-default on a
        // declared variable, subscripted or not
        // (${pkgrel:=2}, ${pkgrel[0]:=2}); an indirect
        // assign-default (${!_r:=zlib}) whose target the
        // declaration cannot see; an arithmetic
        // offset/length segment (${foo:(pkgrel++)}); or
        // an arithmetic subscript naming a declared
        // variable with a mutation operator
        // (${a[pkgrel++]}). The == comparison and the
        // :-/:?/:+ forms assign nothing.
        // An arithmetic expansion nested in a segment
        // (${foo:-$((pkgrel++))}) is text inside this
        // span, not a child node; judge its own balanced
        // span for a declared mention.
        let mut scan = text;
        while let Some(index) = scan.find("$") {
            scan = &scan[index + 1..];
            let Some(segment) = scan.strip_prefix("((").or_else(|| scan.strip_prefix('[')) else {
                continue;
            };
            let mut depth = 1usize;
            let mut end = segment.len();
            for (at, c) in segment.char_indices() {
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end = at;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if mentions_declared(&segment[..end]) {
                return true;
            }
            scan = &segment[end..];
        }
        let mut rest = text;
        while let Some(index) = rest.find("${") {
            rest = &rest[index + 2..];
            let indirect = rest.starts_with('!');
            if indirect {
                rest = &rest[1..];
            }
            let name_len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let (name, mut tail) = rest.split_at(name_len);
            if let Some(subscript) = tail.strip_prefix('[')
                && let Some((_, after)) = split_subscript(subscript)
            {
                if arithmetic_mutates_declared(subscript) {
                    return true;
                }
                tail = after;
            }
            let assign_default =
                tail.starts_with(":=") || (tail.starts_with('=') && !tail.starts_with("=="));
            if assign_default && (indirect || declared_var(name).is_some()) {
                return true;
            }
            if let Some(segment) = tail.strip_prefix(':')
                && !segment.starts_with(['-', '=', '?', '+'])
                && arithmetic_mutates_declared(segment)
            {
                return true;
            }
        }
        false
    }
    fn subtree_expansion_mutates(source: &str, node: tree_sitter::Node<'_>) -> bool {
        match node.kind() {
            // Quoted literal text and comments expand
            // nothing, however they read.
            "raw_string" | "comment" => false,
            "arithmetic_expansion" => mentions_declared(&source[node.byte_range()]),
            // An expansion judges its own span and any
            // expansion nested in its segments
            // (${foo:-$((pkgrel++))}).
            "expansion" => {
                expansion_mutates_declared(&source[node.byte_range()]) || {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor)
                        .any(|child| subtree_expansion_mutates(source, child))
                }
            }
            // [[ ]] arithmetic operands evaluate bare
            // declared tokens ([[ pkgrel++ -eq 1 ]]); a
            // $-prefixed read or == comparison assigns
            // nothing.
            "test_command" => {
                bare_arithmetic_mutates(&source[node.byte_range()]) || {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor)
                        .any(|child| subtree_expansion_mutates(source, child))
                }
            }
            // An assignment target or array subscript is
            // an arithmetic context: a[pkgrel++]=1.
            "subscript" => arithmetic_mutates_declared(&source[node.byte_range()]),
            _ => {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .any(|child| subtree_expansion_mutates(source, child))
            }
        }
    }
    // A bare arithmetic form naming a declared variable
    // with a mutation operator adjacent to the token
    // (`pkgrel++`, `pkgrel=2`, `pkgrel+=1`): under an
    // integer attribute (`local -i _i; _i=pkgrel++`, any
    // quoting or array element) the RHS evaluates in the
    // parent shell, and in a [[ ]] arithmetic operand
    // the token evaluates bare. The attribute is not
    // tracked, so the shape refuses wherever it assigns
    // in a body; a $-prefixed read, a plain read, and
    // `pkgrel+1` assign nothing.
    fn bare_arithmetic_mutates(value: &str) -> bool {
        let bytes = value.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if !(bytes[index].is_ascii_alphabetic() || bytes[index] == b'_') {
                index += 1;
                continue;
            }
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            let token = &value[start..index];
            if declared_var(token).is_none()
                || value[..start].ends_with('$')
                || value[..start].ends_with("${")
            {
                continue;
            }
            let after = &value[index..];
            let before = &value[..start];
            if after.starts_with("++")
                || after.starts_with("--")
                || after.starts_with("+=")
                || after.starts_with("-=")
                || after.starts_with("*=")
                || after.starts_with("/=")
                || after.starts_with("%=")
                || (after.starts_with('=') && !after.starts_with("=="))
                || before.ends_with("++")
                || before.ends_with("--")
            {
                return true;
            }
        }
        false
    }
    fn dynamic_mutation(source: &str, node: tree_sitter::Node<'_>) -> bool {
        // eval/source execute text the declaration cannot
        // see; unset/printf -v/mapfile/read/let and
        // arithmetic assign through forms the assignment
        // walk does not judge. The command name comes
        // from the name field, so a prefix assignment
        // (`FOO=1 eval ...`) never masks it, and wrapper
        // options (`command -p`, `command --`,
        // `builtin --`, `time -p`) are skipped to the
        // wrapped name;
        // `command -v/-V` only prints it.
        let text = &source[node.byte_range()];
        if node.kind() == "arithmetic_expansion" {
            return mentions_declared(text);
        }
        let decode = |raw: &str| unescape(raw.trim_matches(|c| c == '\'' || c == '"'));
        let Some(name_node) = node.child_by_field_name("name") else {
            return mentions_declared(text)
                && (text.trim_start().starts_with("((") || text.trim_start().starts_with("let "));
        };
        let mut first = decode(&source[name_node.byte_range()]);
        if first.contains('$') || first.contains('`') {
            // A non-literal command name can name eval
            // through a variable; beside a declared
            // mention it is unmodelled, not judged clean.
            return mentions_declared(text);
        }
        let mut arguments = Vec::new();
        for index in 0..node.named_child_count() {
            if node.field_name_for_named_child(index as u32) == Some("argument")
                && let Some(child) = node.named_child(index as u32)
            {
                arguments.push(decode(&source[child.byte_range()]));
            }
        }
        let mut rest = arguments.as_slice();
        loop {
            match first.as_str() {
                "builtin" => {
                    if rest.first().is_some_and(|arg| arg == "--") {
                        rest = &rest[1..];
                    }
                }
                "time" => {
                    while rest.first().is_some_and(|arg| arg == "-p" || arg == "!") {
                        rest = &rest[1..];
                    }
                    // An assignment prefix after time
                    // (`time FOO=1 eval ...`) is part of
                    // the timed pipeline, not the command
                    // name; one naming a declared variable
                    // assigns in the parent shell when no
                    // command follows, and beside a special
                    // builtin, so it refuses outright.
                    while let Some(arg) = rest.first() {
                        let Some((lhs, _)) = arg.split_once('=') else {
                            break;
                        };
                        let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
                        let lhs = lhs.split('[').next().unwrap_or(lhs);
                        if lhs.is_empty()
                            || !lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                            || lhs.chars().next().is_some_and(|c| c.is_ascii_digit())
                        {
                            break;
                        }
                        if declared_var(lhs).is_some() {
                            return true;
                        }
                        rest = &rest[1..];
                    }
                }
                "command" => {
                    while let Some(arg) = rest.first() {
                        if arg == "--" {
                            rest = &rest[1..];
                            break;
                        }
                        if arg.starts_with('-') && arg.len() > 1 {
                            if arg.contains(['v', 'V']) {
                                return false;
                            }
                            rest = &rest[1..];
                            continue;
                        }
                        break;
                    }
                }
                _ => break,
            }
            let Some((next, tail)) = rest.split_first() else {
                return false;
            };
            first = next.clone();
            rest = tail;
            if first.contains('$') || first.contains('`') {
                return mentions_declared(text);
            }
        }
        let first = first.as_str();
        if matches!(first, "eval" | "source" | "." | "exec") {
            return true;
        }
        matches!(
            first,
            "unset"
                | "getopts"
                | "trap"
                | "wait"
                | "compgen"
                | "printf"
                | "mapfile"
                | "read"
                | "readarray"
                | "let"
                | "declare"
                | "local"
                | "export"
                | "readonly"
                | "typeset"
        ) && mentions_declared(text)
    }
    fn scan_body(
        source: &str,
        node: tree_sitter::Node<'_>,
        package: Option<&str>,
        decl: &mut LiteralDeclaration,
        direct: bool,
    ) -> Result<(), BackendError> {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            // Expansion side effects mutate in the parent
            // shell wherever they sit.
            if subtree_expansion_mutates(source, child) {
                return Err(BackendError::Unsupported(
                    "PKGBUILD mutates declaration metadata \
                     dynamically; declaration needs the static form"
                        .into(),
                ));
            }
            match child.kind() {
                "variable_assignment" => {
                    let Some((name, append)) = assignment(source, child) else {
                        continue;
                    };
                    if name.contains('[')
                        && declared_var(name.split('[').next().unwrap_or_default()).is_some()
                    {
                        return Err(BackendError::Unsupported(format!(
                            "PKGBUILD {name} is an indexed assignment; \
                             declaration needs the static form"
                        )));
                    }
                    if child
                        .child_by_field_name("value")
                        .is_some_and(|value| bare_arithmetic_mutates(&source[value.byte_range()]))
                    {
                        return Err(BackendError::Unsupported(
                            "PKGBUILD mutates declaration metadata \
                             dynamically; declaration needs the static form"
                                .into(),
                        ));
                    }
                    let Some(base) = declared_var(&name) else {
                        continue;
                    };
                    match package {
                        Some(package)
                            if direct && PACKAGE_OVERRIDE_VARS.contains(&base) && name == base =>
                        {
                            let values = literal_values(source, child, &name)?;
                            let fresh = !decl
                                .overrides
                                .get(package)
                                .is_some_and(|o| o.contains_key(&name));
                            if append && fresh {
                                decl.append_overrides
                                    .insert((package.to_owned(), name.clone()));
                            }
                            let target = decl.overrides.entry(package.to_owned()).or_default();
                            record(target, &name, append, values)?;
                        }
                        _ => {
                            return Err(BackendError::Unsupported(format!(
                                "PKGBUILD {name} is assigned outside the \
                                 modelled top level; declaration needs \
                                 the static form"
                            )));
                        }
                    }
                }
                "unset_command" => {
                    let text = &source[child.byte_range()];
                    if mentions_declared(text) {
                        return Err(BackendError::Unsupported(
                            "PKGBUILD mutates declaration metadata \
                             dynamically; declaration needs the static form"
                                .into(),
                        ));
                    }
                }
                "command" | "declaration_command" => {
                    if dynamic_mutation(source, child) {
                        return Err(BackendError::Unsupported(
                            "PKGBUILD mutates declaration metadata \
                             dynamically; declaration needs the static form"
                                .into(),
                        ));
                    }
                    scan_body(source, child, package, decl, false)?;
                }
                "function_definition" => {
                    return Err(BackendError::Unsupported(
                        "PKGBUILD defines a function inside a function; \
                         declaration needs the static form"
                            .into(),
                    ));
                }
                "for_statement" | "select_statement" => {
                    let text = &source[child.byte_range()];
                    let loop_var = text
                        .trim_start()
                        .strip_prefix("for")
                        .or_else(|| text.trim_start().strip_prefix("select"))
                        .map(|rest| {
                            rest.trim_start()
                                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                .next()
                                .unwrap_or_default()
                        })
                        .unwrap_or_default();
                    if declared_var(loop_var).is_some() {
                        return Err(BackendError::Unsupported(
                            "PKGBUILD mutates declaration metadata \
                             dynamically; declaration needs the static form"
                                .into(),
                        ));
                    }
                    scan_body(source, child, package, decl, false)?;
                }
                _ => {
                    // Arithmetic (( var=... )) / $((var++))
                    // assigns outside the assignment walk.
                    let text = &source[child.byte_range()];
                    if (child.kind() == "compound_statement" && text.trim_start().starts_with("((")
                        || child.kind() == "arithmetic_expansion")
                        && mentions_declared(text)
                    {
                        return Err(BackendError::Unsupported(
                            "PKGBUILD mutates declaration metadata \
                             dynamically; declaration needs the static form"
                                .into(),
                        ));
                    }
                    scan_body(source, child, package, decl, false)?;
                }
            }
        }
        Ok(())
    }
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "comment" => {}
            "variable_assignment" => {
                let Some((name, append)) = assignment(source, child) else {
                    continue;
                };
                if name.contains('[')
                    && declared_var(name.split('[').next().unwrap_or_default()).is_some()
                {
                    return Err(BackendError::Unsupported(format!(
                        "PKGBUILD {name} is an indexed assignment; \
                         declaration needs the static form"
                    )));
                }
                if subtree_expansion_mutates(source, child) {
                    return Err(BackendError::Unsupported(
                        "PKGBUILD mutates declaration metadata \
                         dynamically; declaration needs the static form"
                            .into(),
                    ));
                }
                if declared_var(&name).is_none() {
                    continue;
                }
                let values = literal_values(source, child, &name)?;
                record(&mut decl.base, &name, append, values)?;
            }
            "function_definition" => {
                let name = child
                    .child_by_field_name("name")
                    .map(|n| &source[n.byte_range()])
                    .unwrap_or_default();
                let package = if name == "package" {
                    Some(String::new())
                } else {
                    name.strip_prefix("package_").map(str::to_owned)
                };
                let body = child.child_by_field_name("body");
                match (package, body) {
                    (Some(package), Some(body)) if body.kind() == "compound_statement" => {
                        scan_body(source, body, Some(&package), &mut decl, true)?;
                    }
                    (Some(_), _) => {
                        return Err(BackendError::Unsupported(
                            "PKGBUILD package function is not a compound \
                             body; declaration needs the static form"
                                .into(),
                        ));
                    }
                    (None, Some(body)) => {
                        scan_body(source, body, None, &mut decl, false)?;
                    }
                    (None, None) => {}
                }
            }
            other => {
                return Err(BackendError::Unsupported(format!(
                    "PKGBUILD top-level {other} is not modelled; \
                     declaration needs the static form (literal \
                     assignments and function definitions only)"
                )));
            }
        }
    }
    Ok(decl)
}

fn declared_source(value: &str) -> DeclaredSource {
    // `name::location` renames the staged file; a location
    // with a scheme is a URL source, anything else a file
    // beside the recipe. VCS schemes refuse downstream at
    // the URL validation, naming the source.
    let (filename, location) = match value.split_once("::") {
        Some((name, location)) if !name.is_empty() => (Some(name.to_owned()), location),
        _ => (None, value),
    };
    if location.contains("://") {
        DeclaredSource::Url {
            filename,
            url: location.to_owned(),
        }
    } else {
        DeclaredSource::File {
            filename,
            location: location.to_owned(),
        }
    }
}

fn literal_packages(
    decl: &LiteralDeclaration,
    target_arch: &str,
) -> Result<(Vec<DeclaredPackage>, String), BackendError> {
    let refuse = |reason: String| BackendError::Unsupported(reason);
    let scalar = |name: &str| -> Result<Option<String>, BackendError> {
        match decl.base.get(name) {
            None => Ok(None),
            Some(values) if values.len() == 1 => Ok(Some(values[0].clone())),
            Some(_) => Err(refuse(format!(
                "PKGBUILD {name} carries more than one value; \
                 declaration needs the static form"
            ))),
        }
    };
    let required = |name: &str| -> Result<String, BackendError> {
        scalar(name)?.ok_or_else(|| {
            refuse(format!(
                "PKGBUILD carries no literal {name}; declaration \
                 needs the static form"
            ))
        })
    };
    let names = decl.base.get("pkgname").cloned().unwrap_or_default();
    if names.is_empty() {
        return Err(refuse(
            "PKGBUILD carries no literal pkgname; declaration \
             needs the static form"
                .into(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for name in &names {
        if !seen.insert(name) {
            return Err(refuse(format!(
                "PKGBUILD pkgname {name:?} is declared more than once"
            )));
        }
        if !valid_package_name(name) {
            return Err(refuse(format!(
                "PKGBUILD pkgname {name:?} is not a valid package name"
            )));
        }
    }
    let pkgbase = scalar("pkgbase")?.unwrap_or_else(|| names[0].clone());
    if !valid_package_name(&pkgbase) {
        return Err(refuse(format!(
            "PKGBUILD pkgbase {pkgbase:?} is not a valid package name"
        )));
    }
    let pkgver = required("pkgver")?;
    let pkgrel_text = required("pkgrel")?;
    let pkgrel = PackageRelease::from_str(&pkgrel_text)
        .ok()
        .filter(|parsed| parsed.to_string() == pkgrel_text)
        .ok_or_else(|| {
            refuse(format!(
                "PKGBUILD pkgrel {pkgrel_text:?} is not a canonical \
                 package release"
            ))
        })?;
    if pkgver.is_empty()
        || !pkgver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_' | '~'))
    {
        return Err(refuse(format!(
            "PKGBUILD pkgver {pkgver:?} is not a valid package version"
        )));
    }
    let epoch = scalar("epoch")?;
    if let Some(epoch) = &epoch
        && (epoch.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(refuse(format!("PKGBUILD epoch {epoch:?} is not a number")));
    }
    let arches = decl.base.get("arch").cloned().unwrap_or_default();
    if arches.is_empty() {
        return Err(refuse(
            "PKGBUILD carries no literal arch; declaration needs \
             the static form"
                .into(),
        ));
    }
    let merged = |name: &str| -> Vec<String> {
        let mut values = decl.base.get(name).cloned().unwrap_or_default();
        for suffix in [target_arch, "any"] {
            if let Some(extra) = decl.base.get(&format!("{name}_{suffix}")) {
                values.extend(extra.iter().cloned());
            }
        }
        values
    };
    let make_dependencies = merged("makedepends");
    let check_dependencies = merged("checkdepends");
    let sources: Vec<DeclaredSource> = merged("source")
        .iter()
        .map(|value| declared_source(value))
        .collect();
    let mut packages = Vec::new();
    for name in &names {
        let overrides = decl.overrides.get(name).or_else(|| {
            if names.len() == 1 {
                decl.overrides.get("")
            } else {
                None
            }
        });
        let package_arches = match overrides.and_then(|o| o.get("arch")) {
            Some(values)
                if decl.append_overrides.contains(&(
                    if decl.overrides.contains_key(name) {
                        name.clone()
                    } else {
                        String::new()
                    },
                    "arch".to_owned(),
                )) =>
            {
                let mut base = arches.clone();
                base.extend(values.iter().cloned());
                base
            }
            Some(values) => values.clone(),
            None => arches.clone(),
        };
        let architecture = if package_arches.iter().any(|a| a == "any") {
            "any".to_owned()
        } else if package_arches.iter().any(|a| a == target_arch) {
            target_arch.to_owned()
        } else {
            continue;
        };
        // A package depends override replaces the base
        // depends; the arch-specific depends still apply,
        // matching the .SRCINFO declaration of the same
        // recipe.
        let override_key = if decl.overrides.contains_key(name) {
            name.as_str()
        } else {
            ""
        };
        let mut dependencies = match overrides.and_then(|o| o.get("depends")) {
            Some(values)
                if decl
                    .append_overrides
                    .contains(&(override_key.to_owned(), "depends".to_owned())) =>
            {
                let mut base = decl.base.get("depends").cloned().unwrap_or_default();
                base.extend(values.iter().cloned());
                base
            }
            Some(values) => values.clone(),
            None => decl.base.get("depends").cloned().unwrap_or_default(),
        };
        for suffix in [target_arch, "any"] {
            if let Some(extra) = decl.base.get(&format!("depends_{suffix}")) {
                dependencies.extend(extra.iter().cloned());
            }
        }
        for dep in dependencies
            .iter()
            .chain(make_dependencies.iter())
            .chain(check_dependencies.iter())
        {
            if !valid_package_relation(dep) {
                return Err(refuse(format!(
                    "PKGBUILD dependency {dep:?} is not a valid \
                     package name"
                )));
            }
        }
        packages.push(DeclaredPackage {
            name: name.clone(),
            architecture,
            epoch: epoch.clone(),
            pkgver: pkgver.clone(),
            pkgrel,
            dependencies,
            make_dependencies: make_dependencies.clone(),
            check_dependencies: check_dependencies.clone(),
            sources: sources
                .iter()
                .map(|source| match source {
                    DeclaredSource::File { filename, location } => DeclaredSource::File {
                        filename: filename.clone(),
                        location: location.clone(),
                    },
                    DeclaredSource::Url { filename, url } => DeclaredSource::Url {
                        filename: filename.clone(),
                        url: url.clone(),
                    },
                })
                .collect(),
        });
    }
    if packages.is_empty() {
        return Err(refuse(
            "no package in PKGBUILD builds for the target architecture".into(),
        ));
    }
    Ok((packages, pkgbase))
}

fn srcinfo_packages(
    text: &str,
    target_arch: &str,
) -> Result<(Vec<DeclaredPackage>, String), BackendError> {
    // The .SRCINFO form makepkg writes: a `pkgbase` section
    // of `key = value` lines, then one `pkgname` section per
    // package. Only the fields the declaration and plan
    // judge are read; an unknown key, a duplicate scalar, or
    // a value outside the modelled grammar refuses naming
    // it instead of declaring from a guessed reading.
    const BASE_KEYS: &[&str] = &[
        "pkgbase",
        "pkgdesc",
        "pkgver",
        "pkgrel",
        "epoch",
        "url",
        "arch",
        "license",
        "groups",
        "depends",
        "optdepends",
        "makedepends",
        "checkdepends",
        "provides",
        "conflicts",
        "replaces",
        "backup",
        "options",
        "install",
        "changelog",
        "source",
        "noextract",
        "validpgpkeys",
        "md5sums",
        "sha1sums",
        "sha224sums",
        "sha256sums",
        "sha384sums",
        "sha512sums",
        "b2sums",
    ];
    const PACKAGE_KEYS: &[&str] = &[
        "pkgname",
        "pkgdesc",
        "arch",
        "url",
        "license",
        "groups",
        "depends",
        "optdepends",
        "provides",
        "conflicts",
        "replaces",
        "backup",
        "options",
        "install",
        "changelog",
    ];
    const ARCH_KEYS: &[&str] = &[
        "depends",
        "optdepends",
        "makedepends",
        "checkdepends",
        "provides",
        "conflicts",
        "replaces",
        "source",
        "noextract",
        "md5sums",
        "sha1sums",
        "sha224sums",
        "sha256sums",
        "sha384sums",
        "sha512sums",
        "b2sums",
    ];
    const SCALARS: &[&str] = &[
        "pkgbase",
        "pkgname",
        "pkgdesc",
        "pkgver",
        "pkgrel",
        "epoch",
        "url",
        "install",
        "changelog",
    ];
    let refuse = |reason: String| BackendError::Unsupported(reason);
    // (package name, fields) per section; the base section
    // carries no name.
    type Section = (Option<String>, Vec<(String, String)>);
    let mut sections: Vec<Section> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(refuse(format!(
                ".SRCINFO line {line:?} is not a key = value line; refusing"
            )));
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            || value.is_empty()
        {
            return Err(refuse(format!(
                ".SRCINFO line {line:?} is not a key = value line; refusing"
            )));
        }
        if key == "pkgname" {
            sections.push((Some(value.to_owned()), Vec::new()));
            continue;
        }
        if sections.is_empty() {
            if key != "pkgbase" {
                return Err(refuse(
                    ".SRCINFO does not start with a pkgbase section; refusing".into(),
                ));
            }
            sections.push((None, Vec::new()));
        }
        let (name, fields) = sections.last_mut().expect("section exists");
        let known = if name.is_none() {
            BASE_KEYS
        } else {
            PACKAGE_KEYS
        };
        let base_key = ARCH_KEYS
            .iter()
            .find(|arch_key| {
                key.strip_prefix(*arch_key)
                    .and_then(|rest| rest.strip_prefix('_'))
                    .is_some_and(|suffix| suffix == "any" || valid_arch_token(suffix))
            })
            .copied();
        if !known.contains(&key) && base_key.is_none() {
            return Err(refuse(format!(
                ".SRCINFO key {key:?} is not modelled; refusing"
            )));
        }
        if SCALARS.contains(&key) && fields.iter().any(|(seen, _)| seen == key) {
            return Err(refuse(format!(
                ".SRCINFO {key} is declared more than once; refusing"
            )));
        }
        fields.push((key.to_owned(), value.to_owned()));
    }
    let Some((None, base)) = sections.first() else {
        return Err(refuse(
            ".SRCINFO does not start with a pkgbase section; refusing".into(),
        ));
    };
    if sections.len() < 2 {
        return Err(refuse(
            ".SRCINFO declares no pkgname section; refusing".into(),
        ));
    }
    let values = |fields: &[(String, String)], key: &str| -> Vec<String> {
        fields
            .iter()
            .filter(|(seen, _)| seen == key)
            .map(|(_, value)| value.clone())
            .collect()
    };
    let scalar = |fields: &[(String, String)], key: &str| -> Option<String> {
        values(fields, key).into_iter().next()
    };
    let required = |key: &str| -> Result<String, BackendError> {
        scalar(base, key).ok_or_else(|| refuse(format!(".SRCINFO carries no {key}; refusing")))
    };
    let pkgbase = required("pkgbase")?;
    if !valid_package_name(&pkgbase) {
        return Err(refuse(format!(
            ".SRCINFO pkgbase {pkgbase:?} is not a valid package name"
        )));
    }
    let pkgver = required("pkgver")?;
    if !pkgver
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_' | '~'))
    {
        return Err(refuse(format!(
            ".SRCINFO pkgver {pkgver:?} is not a valid package version"
        )));
    }
    let pkgrel_text = required("pkgrel")?;
    let pkgrel = PackageRelease::from_str(&pkgrel_text)
        .ok()
        .filter(|parsed| parsed.to_string() == pkgrel_text)
        .ok_or_else(|| {
            refuse(format!(
                ".SRCINFO pkgrel {pkgrel_text:?} is not a canonical package release"
            ))
        })?;
    let epoch = scalar(base, "epoch");
    if let Some(epoch) = &epoch
        && (epoch.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(refuse(format!(".SRCINFO epoch {epoch:?} is not a number")));
    }
    let base_arches = values(base, "arch");
    if base_arches.is_empty() {
        return Err(refuse(".SRCINFO carries no arch; refusing".into()));
    }
    let merged = |fields: &[(String, String)], key: &str| -> Vec<String> {
        let mut merged = values(fields, key);
        for suffix in [target_arch, "any"] {
            merged.extend(values(fields, &format!("{key}_{suffix}")));
        }
        merged
    };
    let make_dependencies = merged(base, "makedepends");
    let check_dependencies = merged(base, "checkdepends");
    let sources: Vec<DeclaredSource> = merged(base, "source")
        .iter()
        .map(|value| declared_source(value))
        .collect();
    let mut seen = HashSet::new();
    let mut packages = Vec::new();
    for (name, fields) in &sections[1..] {
        let name = name.as_deref().expect("package section");
        check_unique(&mut seen, ".SRCINFO pkgname", name)?;
        if !valid_package_name(name) {
            return Err(refuse(format!(
                ".SRCINFO pkgname {name:?} is not a valid package name"
            )));
        }
        let arches = {
            let package_arches = values(fields, "arch");
            if package_arches.is_empty() {
                base_arches.clone()
            } else {
                package_arches
            }
        };
        for arch in &arches {
            if arch != "any" && !valid_arch_token(arch) {
                return Err(refuse(format!(
                    ".SRCINFO arch {arch:?} is not a valid architecture"
                )));
            }
        }
        let architecture = if arches.iter().any(|arch| arch == "any") {
            "any".to_owned()
        } else if arches.iter().any(|arch| arch == target_arch) {
            target_arch.to_owned()
        } else {
            continue;
        };
        // A package depends entry replaces the base depends;
        // the arch-specific depends still apply.
        let mut dependencies = if fields.iter().any(|(key, _)| key == "depends") {
            values(fields, "depends")
        } else {
            values(base, "depends")
        };
        for suffix in [target_arch, "any"] {
            dependencies.extend(values(base, &format!("depends_{suffix}")));
            dependencies.extend(values(fields, &format!("depends_{suffix}")));
        }
        dependencies.dedup();
        for dep in dependencies
            .iter()
            .chain(make_dependencies.iter())
            .chain(check_dependencies.iter())
        {
            if !valid_package_relation(dep) {
                return Err(refuse(format!(
                    ".SRCINFO dependency {dep:?} is not a valid package relation"
                )));
            }
        }
        packages.push(DeclaredPackage {
            name: name.to_owned(),
            architecture,
            epoch: epoch.clone(),
            pkgver: pkgver.clone(),
            pkgrel,
            dependencies,
            make_dependencies: make_dependencies.clone(),
            check_dependencies: check_dependencies.clone(),
            sources: sources
                .iter()
                .map(|source| match source {
                    DeclaredSource::File { filename, location } => DeclaredSource::File {
                        filename: filename.clone(),
                        location: location.clone(),
                    },
                    DeclaredSource::Url { filename, url } => DeclaredSource::Url {
                        filename: filename.clone(),
                        url: url.clone(),
                    },
                })
                .collect(),
        });
    }
    if packages.is_empty() {
        return Err(refuse(
            "no package in .SRCINFO builds for the target architecture".into(),
        ));
    }
    Ok((packages, pkgbase))
}

impl ArchBackend {
    /// The declaration plus the packages it was derived
    /// from, so the plan stamps and names artifacts from the
    /// same validated declaration parse.
    fn declaration(
        &self,
        request: &BuildRequest,
    ) -> Result<(Declaration, Vec<DeclaredPackage>, String), BackendError> {
        effective_release_stamp(request)?;
        parse_arch(request)?;
        validate_recipe_name(request, "PKGBUILD")?;
        recipe_inside_sources(request)?;
        if !recipe_path(request).exists() {
            return Err(BackendError::InvalidRecipe(
                "PKGBUILD does not exist".into(),
            ));
        }
        // `.SRCINFO` is read beside the recipe, so it goes
        // through the same physical containment: a symlinked
        // `.SRCINFO` pointing outside the source tree refuses
        // instead of declaring from outside content.
        let path = inside_sources(
            request,
            &request.recipe().with_file_name(".SRCINFO"),
            ".SRCINFO",
        )?;
        // `.SRCINFO` when present is the declaration; OBS
        // rejects dotfile source names, so the OBS surface
        // declares from the literal PKGBUILD assignments.
        let (packages, pkgbase) = if path.exists() {
            let text = std::fs::read_to_string(&path)
                .map_err(|_| BackendError::InvalidRecipe(".SRCINFO does not parse".into()))?;
            srcinfo_packages(&text, request.arch())?
        } else {
            let decl = literal_declaration(&read_recipe(request)?)?;
            literal_packages(&decl, request.arch())?
        };
        let mut dependencies = Vec::new();
        for package in &packages {
            for relation in package
                .make_dependencies
                .iter()
                .chain(package.check_dependencies.iter())
                .chain(package.dependencies.iter())
                .cloned()
            {
                let name = relation
                    .split(['<', '>', '='])
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let dep = Dependency {
                    name,
                    constraint: Some(relation),
                };
                if !dependencies.contains(&dep) {
                    dependencies.push(dep);
                }
            }
        }
        if !dependencies.iter().any(|dep| dep.name == "base-devel") {
            dependencies.push(Dependency {
                name: "base-devel".into(),
                constraint: None,
            });
        }
        let mut inputs = vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }];
        if path.exists() {
            inputs.push(Input {
                name: "srcinfo".into(),
                source: InputSource::File(request.recipe().with_file_name(".SRCINFO")),
            });
        }
        // Input names are unique within a declaration. Split
        // packages repeat the base sources, so the same name
        // with the same origin is one input; the same name
        // with a different origin is ambiguous.
        let mut input_origins: HashMap<String, InputSource> = inputs
            .iter()
            .map(|input| (input.name.clone(), input.source.clone()))
            .collect();
        let recipe_name = request
            .recipe()
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        // Sources are declared so the engine materializes them
        // host-side; makepkg never fetches inside the root.
        // Only plain http/https/file sources are declared; VCS
        // and other schemes are unsupported, never guessed.
        for package in &packages {
            for source in &package.sources {
                let (name, input_source) = match source {
                    DeclaredSource::File { filename, location } => {
                        // The origin is validated like the
                        // destination name: a renamed source
                        // (`fix.patch::..`) must not escape the
                        // recipe directory or alias its files.
                        validate_bare_filename("declared source location", location)?;
                        if location == ".SRCINFO"
                            || location == STAMPED_RECIPE
                            || recipe_name.as_deref() == Some(location.as_str())
                        {
                            return Err(BackendError::InvalidRecipe(
                                "declared source location collides with \
                                 the recipe files"
                                    .into(),
                            ));
                        }
                        let name = filename.clone().unwrap_or_else(|| location.clone());
                        // Local sources sit beside the PKGBUILD,
                        // in the same form as the recipe inputs.
                        let parent = request.recipe().parent().unwrap_or_else(|| Path::new(""));
                        (name, InputSource::File(parent.join(location)))
                    }
                    DeclaredSource::Url { filename, url } => {
                        if url.starts_with("vcs:") {
                            return Err(BackendError::Unsupported(
                                "VCS source is not declared".into(),
                            ));
                        }
                        validate_declared_source_url("declared source", url, &["http", "https"])?;
                        let name = filename.clone().unwrap_or_else(|| {
                            url::Url::parse(url)
                                .ok()
                                .and_then(|parsed| {
                                    parsed
                                        .path_segments()
                                        .and_then(|mut segments| segments.next_back())
                                        .map(str::to_owned)
                                })
                                .unwrap_or_default()
                        });
                        (name, InputSource::Url(url.clone()))
                    }
                };
                validate_bare_filename("declared source name", &name)?;
                if name == ".SRCINFO"
                    || name == STAMPED_RECIPE
                    || recipe_name.as_deref() == Some(name.as_str())
                {
                    return Err(BackendError::InvalidRecipe(
                        "declared source collides with the recipe files".into(),
                    ));
                }
                let input = Input {
                    name: format!("source:{name}"),
                    source: input_source,
                };
                match input_origins.get(&input.name) {
                    Some(origin) if *origin == input.source => {}
                    Some(_) => {
                        return Err(BackendError::InvalidRecipe(
                            "declared source is declared with different \
                             origins"
                                .into(),
                        ));
                    }
                    None => {
                        input_origins.insert(input.name.clone(), input.source.clone());
                        inputs.push(input);
                    }
                }
            }
        }
        let mut declaration = Declaration {
            inputs,
            dependencies,
            outputs: packages
                .iter()
                .map(|package| Output {
                    name: package.name.clone(),
                    kind: "pkg.tar.zst".into(),
                    name_is_placeholder: false,
                })
                .collect(),
            ..Default::default()
        };
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;
        Ok((declaration, packages, pkgbase))
    }
}

/// The provider target judgement: mkarchroot and
/// makechrootpkg build from the host pacman repositories,
/// which are Arch rolling, so a non-Arch distro id or a
/// distro release naming a fixed snapshot refuses instead
/// of building against whatever the host mirrors serve.
/// The id case selects no different repository set, so
/// every ASCII-case spelling of arch/archlinux judges
/// the same.
fn provider_arch_target(request: &BuildRequest) -> Result<(), BackendError> {
    let id = request.distro().id();
    if !(id.eq_ignore_ascii_case("arch") || id.eq_ignore_ascii_case("archlinux"))
        || request.distro().release().is_some()
    {
        return Err(BackendError::Unsupported(format!(
            "arch distro {:?} release {:?} cannot be honoured in \
             provider-owns-root mode: mkarchroot builds from the host Arch \
             repositories, with no distro or release selection",
            request.distro().id(),
            request.distro().release().unwrap_or_default()
        )));
    }
    Ok(())
}

/// Provider-owns-root refuses a declared epoch:
/// `makechrootpkg` passes `SOURCE_DATE_EPOCH` itself through
/// to makepkg, but the rest of the profile -- the canonical
/// environment and the single-threaded compressor lines in
/// the generated `makepkg.conf` -- has no spelling inside
/// its chroot, whose stock configuration threads zstd over
/// every core. Refuse naming the field, at init and at
/// plan, rather than stamping a partial profile.
fn refuse_provider_epoch(request: &BuildRequest) -> Result<(), BackendError> {
    if request.source_date_epoch().is_some() {
        return Err(BackendError::Unsupported(
            "arch source_date_epoch cannot be honoured in \
             provider-owns-root mode: makechrootpkg passes the \
             epoch through, but the canonical environment and \
             single-threaded compressor profile have no spelling \
             inside its chroot"
                .into(),
        ));
    }
    Ok(())
}

/// `mkarchroot` creates the pristine chroot at
/// `<layout build>/arch-chroot/root` with `base-devel`, then
/// `makechrootpkg -c -r <layout build>/arch-chroot` builds
/// in a clean copy, resolving dependencies with pacman
/// (`--syncdeps` is its default makepkg argument) and
/// installing resolved local packages through `-I`. Both
/// steps run as root: devtools drives systemd-nspawn and
/// refuses a non-root caller. Makepkg arguments after `--`
/// carry the engine-root shape's `--skippgpcheck` and
/// `--nocheck` when checks are off; `PKGDEST` puts the
/// packages in the layout other directory, `PACKAGER` and
/// `MAKEFLAGS` honour the packager setting and jobs. The
/// release stamp refuses: it stages a rewritten recipe copy
/// engine-side, and staging is skipped in this mode. A
/// declared URL source refuses through the shared provider
/// check: makepkg never fetches inside the chroot.
fn provider_makechrootpkg_plan(
    backend: &ArchBackend,
    request: &BuildRequest,
) -> Result<BuildPlan, BackendError> {
    validate_request_fields(request, backend.supported_request_fields())?;
    super::validate_metadata(request)?;
    refuse_provider_epoch(request)?;
    provider_arch_target(request)?;
    if effective_release_stamp(request)?.is_some() {
        return Err(BackendError::Unsupported(
            "arch release stamp cannot be honoured in provider-owns-root \
             mode: the stamp stages a rewritten PKGBUILD copy engine-side \
             and staging is skipped"
                .into(),
        ));
    }
    let packager = validated_packager(request)?;
    let packages = provider_local_packages(request, "arch", Some("-I"))?;
    let (declaration, _packages, _pkgbase) = backend.declaration(request)?;
    provider_declaration_check(&declaration, "arch")?;
    let layout = request.root_layout();
    let build = layout.build().to_owned();
    let other = layout.other().to_owned();
    let chroot = build.join("arch-chroot");
    let pristine = chroot.join("root");
    let recipe_dir = staged_recipe_dir(request);
    let mkarchroot = Step::build(
        "mkarchroot",
        BuildCommand::new_typed(
            "mkarchroot",
            vec![
                provider_root_arg(&pristine)?,
                StepText::literal("base-devel"),
            ],
        )?,
    )
    .with_run_as(RunAs::Root)
    .with_env(BTreeMap::from([("LANG".into(), "C.UTF-8".into())]));
    let mut args = vec![
        StepText::literal("-c"),
        StepText::literal("-r"),
        provider_root_arg(&chroot)?,
    ];
    for package in &packages {
        args.push(StepText::literal("-I"));
        args.push(provider_root_arg(package)?);
    }
    args.push(StepText::literal("--"));
    args.push(StepText::literal("--skippgpcheck"));
    if request.checks() == Some(false) {
        args.push(StepText::literal("--nocheck"));
    }
    let mut env = BTreeMap::from([
        ("LANG".into(), StepText::literal("C.UTF-8")),
        ("PACKAGER".into(), StepText::literal(packager)),
        ("PKGDEST".into(), StepText::root_path(workdir(&other)?)),
    ]);
    if let Some(jobs) = request.jobs() {
        env.insert("MAKEFLAGS".into(), format!("-j{jobs}").into());
    }
    let makechrootpkg = Step::build(
        "makechrootpkg",
        BuildCommand::new_typed("makechrootpkg", args)?,
    )
    .with_run_as(RunAs::Root)
    .with_workdir(workdir(&recipe_dir)?)
    .with_env(env);
    let specs = vec![provider_spec(
        &other,
        "pkg.tar.zst",
        "*.pkg.tar.zst",
        false,
    )?];
    provider_plan(
        declaration,
        vec![
            provider_dirs_step(&[build, other.clone()])?,
            mkarchroot,
            makechrootpkg,
        ],
        specs,
    )
}

impl RecipeBackend for ArchBackend {
    fn id(&self) -> &'static str {
        "arch"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["PKGBUILD"]
    }

    fn recipe_name(&self) -> Option<&'static str> {
        Some("PKGBUILD")
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        // metadata travels for the OBS adapter (.buildenv
        // incarnation/disturl/buildtime), as bs_worker
        // passes --disturl for every backend; a host_arch
        // differing from the target refuses in
        // validate_metadata, never silently native.
        &[
            "checks",
            "release",
            "metadata",
            // A declared epoch arms the reproducible profile
            // on the makepkg steps and the generated
            // makepkg.conf; provider-owns-root refuses it.
            "source_date_epoch",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
            "jobs",
        ]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &["preinstall", "vminstall", "noinstall"]
    }

    fn distro_setting_keys(&self) -> &'static [&'static str] {
        // Only the settings the plan applies: the project
        // config Release template the pkgrel stamp is judged
        // against, and the PACKAGER identity rendered into
        // TOPDIR/makepkg.conf. Solver-side directives are
        // caller data already reflected in the resolved
        // dependency set.
        &["release", "packager"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        super::refuse_modulemd_sidecar(request, "arch")?;
        // `release` is advertised as supported, so a stamp
        // shape the plan cannot apply refuses at init, before
        // a root is touched, not after staging.
        super::validate_metadata(request)?;
        let stamp = effective_release_stamp(request)?;
        // The packager identity is rendered by the plan into
        // a shell-sourced config; a value the plan would
        // refuse refuses here, before a root is touched.
        validated_packager(request)?;
        if provider_mode_requested(request) {
            refuse_provider_epoch(request)?;
            provider_arch_target(request)?;
            if stamp.is_some() {
                return Err(BackendError::Unsupported(
                    "arch release stamp cannot be honoured in provider-owns-root \n                     mode: the stamp stages a rewritten PKGBUILD copy \n                     engine-side and staging is skipped"
                        .into(),
                ));
            }
            provider_local_packages(request, "arch", Some("-I"))?;
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        super::refuse_modulemd_sidecar(request, "arch")?;
        self.declaration(request)
            .map(|(declaration, _, _)| declaration)
    }

    fn capabilities(&self) -> &'static [&'static str] {
        // `debuginfo`: the debug package makepkg may write is
        // declared as an exact optional artifact spec, so a
        // debuginfo request is collected, never dropped.
        &["arch", "debuginfo", buildcrab_core::sccache::CAPABILITY]
    }

    fn claimed(&self) -> &'static [Claimed] {
        // Claimed entry: Arch Linux x86_64. The waived
        // differences are the intentional divergences from
        // stock for this entry.
        static CLAIMED: &[Claimed] = &[Claimed {
            format: "arch",
            distro: "archlinux",
            release: None,
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
            waived_differences: &[
                "pkgrel scheduler stamp pinned on the engine arm; stock leaves the recipe pkgrel (parity-compat)",
                "scheduler release incarnation in binary names and modelled meta fields",
                "_statistics values and download subtree, shape compared per arm",
                "_buildenv content beyond presence and per-arm identity checks",
                "build log text beyond canonical stage markers",
                "makepkg.conf PACKAGER worker hostname",
                "arch builddate and packager meta fields",
                ".BUILDINFO pkgbuild_sha256sum, staged PKGBUILD pkgrel stamp; recipe identity pinned by srcmd5",
                "payload mtimes",
            ],
        }];
        CLAIMED
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        super::refuse_modulemd_sidecar(context.request(), "arch")?;
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return provider_makechrootpkg_plan(self, request);
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "arch declaration is static (literal PKGBUILD or .SRCINFO); declaration-less mode is not supported"
                    .into(),
            ));
        }
        validate_request_fields(request, self.supported_request_fields())?;
        // pacman runs install scripts for every installed
        // package; there is no scriptlet pass to defer to, so
        // `runscripts` is refused rather than claimed.
        validate_dependency_flags(request, &["preinstall", "vminstall", "noinstall"])?;
        super::validate_metadata(request)?;
        let stamp = effective_release_stamp(request)?;
        let (declaration, packages, pkgbase) = self.declaration(request)?;

        // Install mirrors stock init_buildsystem: the
        // preinstall set is tar-extracted into the empty root
        // on the host (no pacman exists there yet; the
        // package metadata members are not payload), with
        // members recorded as found (see
        // `tar_extract_step`), then
        // one chroot pacman transaction installs every
        // resolved package, preinstall included, so install
        // scripts and hooks fire once in dependency order.
        // `runscripts` selects nothing: pacman runs every
        // package's install script in the transaction, and
        // the flag stays refused rather than claimed.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        for (name, dependency, path) in &staged {
            if dependency.is_noinstall()
                || !(dependency.is_preinstall() || dependency.is_vminstall())
            {
                continue;
            }
            install_steps.push(super::tar_extract_step(
                format!("preinstall-{name}"),
                InstallPhase::Prepare,
                "arch preinstall",
                PosixPath::new(format!("/{}", buildcrab_core::backend::posix_path(path)?))
                    .map_err(|error| BackendError::Unsupported(error.to_string()))?,
                PosixPath::root(),
                &[".PKGINFO", ".MTREE", ".BUILDINFO", ".INSTALL"],
            ));
        }
        // Inside the chroot the staged packages sit at their
        // root-relative paths literally; a root_path segment
        // would resolve to the host prefix pacman cannot see.
        let files: Vec<StepText> = staged
            .iter()
            .filter(|(_, dependency, _)| !dependency.is_noinstall())
            .map(|(_, _, path)| {
                buildcrab_core::backend::posix_path(path)
                    .map(|path| StepText::literal(format!("/{path}")))
            })
            .collect::<Result<_, _>>()?;
        if !files.is_empty() {
            // Stock comments CheckSpace/DownloadUser out of
            // the root pacman.conf before installing: the
            // rootless worker cannot satisfy either.
            install_steps.push(Step::install(
                "pacman-conf",
                InstallPhase::Bulk,
                BuildCommand::new_typed(
                    "sed",
                    vec![
                        StepText::literal("-i"),
                        StepText::literal("-e"),
                        StepText::literal("s/^CheckSpace/#CheckSpace/"),
                        StepText::literal("-e"),
                        StepText::literal("s/^DownloadUser/#DownloadUser/"),
                        StepText::root_path(PosixPath::new("/etc/pacman.conf").unwrap()),
                    ],
                )?,
            ));
            let mut args = vec![
                StepText::root_path(PosixPath::new("/").unwrap()),
                StepText::literal("pacman"),
                StepText::literal("-U"),
                StepText::literal("--overwrite"),
                StepText::literal("*"),
                StepText::literal("-d"),
                StepText::literal("-d"),
                StepText::literal("--noconfirm"),
            ];
            args.extend(files);
            install_steps.push(
                Step::install(
                    "install",
                    InstallPhase::Bulk,
                    BuildCommand::new_typed("chroot", args)?,
                )
                .with_sys_chroot(true),
            );
        }
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;

        // Materialized URL sources stage beside the PKGBUILD under
        // their declared names; makepkg never fetches.
        let recipe_dir = staged_recipe_dir(request);
        let mut staging = Vec::new();
        for input in &declaration.inputs {
            if let InputSource::Url(url) = &input.source {
                let name = input.name.strip_prefix("source:").unwrap_or(&input.name);
                staging.push(StagingEntry {
                    label: input.name.clone(),
                    source: StagingSource::Materialized(url.clone()),
                    destination: recipe_dir.join(name),
                });
            }
        }

        // A release stamp rewrites the one literal pkgrel
        // line in a staged recipe copy beside the original;
        // the original stays staged untouched and makepkg
        // reads the copy through `-p`. A source file already
        // carrying the stamped name refuses here, naming it,
        // instead of being overwritten in the root.
        let mut config_files = Vec::new();
        if let Some(stamp) = &stamp {
            let beside = recipe_path(request).with_file_name(STAMPED_RECIPE);
            if beside.symlink_metadata().is_ok() {
                return Err(BackendError::Unsupported(format!(
                    "source tree already carries {STAMPED_RECIPE}; \
                     refusing to stamp over it"
                )));
            }
            let declared = &packages[0].pkgrel;
            let contents = stamp_pkgrel(&read_recipe(request)?, stamp, declared)?;
            config_files.push(ConfigFile {
                path: recipe_dir.join(STAMPED_RECIPE),
                contents,
                mode: 0o644,
            });
        }

        // Stock recipe_setup_arch TOPDIR/makepkg.conf,
        // collected with the binaries and read by every
        // makepkg step through --config, climbed from
        // the recipe dir below.
        let packager = validated_packager(request)?;
        // TOPDIR derives from the root layout, never the
        // recipe depth: the sources directory's parent
        // (usr/src/packages under OBS, the root itself
        // under the default layout), with BUILD from the
        // layout build directory and ARCHPKGS beside it,
        // where the adapter creates them. A nested recipe
        // (sub/PKGBUILD) stages deeper under SOURCES; the
        // config path the steps pass climbs from the
        // recipe dir back to TOPDIR/makepkg.conf, so it
        // is independent of that depth. Under OBS the
        // root is the filesystem root and the config
        // carries stock's absolute paths; under the
        // default layout the engine prefixes the root
        // inside the container, so BUILDDIR/PKGDEST are
        // relative to the recipe dir makepkg runs in and
        // resolve under that prefix, never at /BUILD.
        let layout = request.root_layout();
        let topdir = layout
            .sources()
            .parent()
            .map(|parent| parent.to_path_buf())
            .unwrap_or_default();
        let archpkgs = if topdir.as_os_str().is_empty() {
            "ARCHPKGS".to_owned()
        } else {
            format!("{}/ARCHPKGS", topdir.display())
        };
        let depth = recipe_dir
            .strip_prefix(&topdir)
            .map(|rest| rest.components().count())
            .unwrap_or_else(|_| recipe_dir.components().count());
        let config_arg = format!("{}makepkg.conf", "../".repeat(depth));
        let relative = |target: &Path| {
            // Recipe dir and target share the layout root;
            // climb out of the recipe dir, then descend.
            let recipe_parts: Vec<_> = recipe_dir.components().collect();
            let target_parts: Vec<_> = target.components().collect();
            let common = recipe_parts
                .iter()
                .zip(&target_parts)
                .take_while(|(a, b)| a == b)
                .count();
            let mut out = "../".repeat(recipe_parts.len() - common);
            for part in &target_parts[common..] {
                out.push_str(&part.as_os_str().to_string_lossy());
                out.push('/');
            }
            out.trim_end_matches('/').to_owned()
        };
        let (builddir, pkgdest) = if topdir.as_os_str().is_empty() {
            (relative(layout.build()), relative(Path::new(&archpkgs)))
        } else {
            (
                format!("/{}", layout.build().display()),
                format!("/{archpkgs}"),
            )
        };
        // A declared epoch re-asserts the epoch and appends
        // the profile compressor lines after the root
        // configuration is sourced, so a root assignment
        // cannot override the declared epoch and the stock
        // threaded zstd line cannot make package bytes depend
        // on the CPU count. Epoch-less, the generated
        // configuration is the stock shape exactly.
        let profile = match request.source_date_epoch() {
            Some(epoch) => format!(
                "export SOURCE_DATE_EPOCH={epoch}\n{}",
                buildcrab_core::reproducible::ARCH_PROFILE_COMPRESSORS
                    .iter()
                    .map(|line| format!("{line}\n"))
                    .collect::<String>()
            ),
            None => String::new(),
        };
        config_files.push(ConfigFile {
            path: topdir.join("makepkg.conf"),
            contents: format!(
                "source /etc/makepkg.conf\n\
                 BUILDDIR={builddir}\n\
                 PKGDEST={pkgdest}\n\
                 PACKAGER=\"{packager}\"\n\
                 {profile}"
            ),
            mode: 0o644,
        });

        // Stock pkg_initdb_arch seeds empty sync databases
        // so pacman does not refuse the fresh root.
        for repo in ["core", "extra", "community"] {
            config_files.push(ConfigFile {
                path: PathBuf::from(format!("var/lib/pacman/sync/{repo}.db")),
                contents: String::new(),
                mode: 0o644,
            });
        }

        // Stock recipe_build_arch shape: prepare sources
        // (`-so`), build (`-ef`), then the source package
        // (`-ef --allsource`), all under the TOPDIR
        // makepkg.conf the adapter writes (BUILDDIR/PKGDEST/
        // PACKAGER) with PGP source verification skipped as
        // stock skips it. Dependencies are installed by the
        // engine from the declaration, so its -s syncdeps finds them installed and no sudo runs.
        // The steps declare a login shell once, as stock's
        // `su -` entry does; stock then sources /etc/profile
        // a second time explicitly, which is not replicated.
        let makepkg_step = |id: &str, extra: &[&str]| {
            let mut args: Vec<String> = vec![
                "--config".into(),
                config_arg.clone(),
                "--skippgpcheck".into(),
            ];
            if stamp.is_some() {
                args.push("-p".into());
                args.push(STAMPED_RECIPE.into());
            }
            args.extend(extra.iter().map(|arg| (*arg).to_owned()));
            if request.checks() == Some(false) && id != "prepare" {
                args.push("--nocheck".into());
            }
            let mut env = BTreeMap::from([("LANG".into(), "C.UTF-8".into())]);
            if let Some(jobs) = request.jobs() {
                env.insert("MAKEFLAGS".into(), format!("-j{jobs}").into());
            }
            // A declared epoch arms the reproducible
            // profile on every makepkg step (prepare, build,
            // allsource alike): canonical environment, so
            // builddate and file times unify on the declared
            // epoch instead of makepkg's start date.
            for (key, value) in reproducible_step_env(
                request.source_date_epoch(),
                buildcrab_core::reproducible::arch_profile_environment,
                std::collections::BTreeMap::new,
                ZeroEpoch::Profile,
            )? {
                env.insert(key, value);
            }
            Ok::<_, BackendError>(
                Step::build(id, BuildCommand::new("makepkg", args)?)
                    .with_workdir(workdir(&recipe_dir)?)
                    .with_login_shell(true)
                    .with_env(env),
            )
        };
        let build_steps = vec![
            makepkg_step("prepare", &["-so"])?,
            makepkg_step("makepkg", &["-ef"])?,
            makepkg_step("allsource", &["-ef", "--allsource"])?,
        ];
        // A stamped build declares the exact artifact names
        // makepkg produces for the declared packages, stamped
        // pkgrel included:
        // `<name>-[<epoch>:]<pkgver>-<pkgrel>-<arch>.pkg.tar.zst`.
        // The debug package makepkg may also write, when the
        // recipe carries `options=(debug)` or the root
        // makepkg.conf enables it, is declared as an exact
        // optional spec under the pkgbase name, for each
        // declared architecture and the target architecture,
        // so stamping never drops it from collection the way
        // exact-only names would; matching nothing is fine
        // when no debug package is produced. An unstamped
        // build keeps the beside-the-recipe glob, which
        // collects the debug package with the rest.
        let specs = match &stamp {
            Some(stamp) => {
                let recipe_dir = archpkgs.clone();
                let mut specs = packages
                    .iter()
                    .map(|package| {
                        let epoch = package
                            .epoch
                            .as_ref()
                            .map(|epoch| format!("{epoch}:"))
                            .unwrap_or_default();
                        ArtifactSpec::new(
                            "pkg.tar.zst",
                            format!(
                                "{}/{}-{}{}-{}-{}.pkg.tar.zst",
                                recipe_dir,
                                package.name,
                                epoch,
                                package.pkgver,
                                stamp,
                                package.architecture,
                            ),
                        )
                        .map_err(|error| BackendError::Unsupported(error.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let mut architectures: Vec<String> = Vec::new();
                for architecture in packages
                    .iter()
                    .map(|package| package.architecture.to_string())
                    .chain([request.arch().to_owned()])
                {
                    if !architectures.contains(&architecture) {
                        architectures.push(architecture);
                    }
                }
                let epoch = packages[0]
                    .epoch
                    .as_ref()
                    .map(|epoch| format!("{epoch}:"))
                    .unwrap_or_default();
                for architecture in architectures {
                    let pattern = format!(
                        "{}/{}-debug-{}{}-{}-{}.pkg.tar.zst",
                        recipe_dir, pkgbase, epoch, packages[0].pkgver, stamp, architecture,
                    );
                    // A declared package already carrying the
                    // debug name is collected by its required
                    // spec; never declare the name twice.
                    if specs.iter().any(|spec| spec.pattern() == pattern) {
                        continue;
                    }
                    specs.push(
                        ArtifactSpec::new("pkg.tar.zst", pattern)
                            .map_err(|error| BackendError::Unsupported(error.to_string()))?
                            .optional(),
                    );
                }
                specs
            }
            None => vec![
                ArtifactSpec::new("pkg.tar.zst", format!("{archpkgs}/*.pkg.tar.zst"))
                    .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            ],
        };
        // BUILD and ARCHPKGS are declared directories so
        // the engine creates them before makepkg runs:
        // makepkg only canonicalizes a relative BUILDDIR
        // to an absolute path when the directory already
        // exists, and a still-relative BUILDDIR breaks
        // once makepkg changes directory. Under OBS the
        // adapter creates the same two under TOPDIR.
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_config_files(config_files)
            .with_staging(staging)
            .with_directories(vec![layout.build().to_owned(), PathBuf::from(&archpkgs)])
            .with_build_steps(build_steps)
            .with_artifact_specs(specs);
        let plan = buildcrab_core::sccache::apply(plan, request)?;
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buildcrab_core::install::StepOp;

    const SRCINFO: &str = "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tmakedepends = cmake\n\tdepends = glibc\n\tsource = hello-1.0.tar.gz\n\tsha256sums = SKIP\n\npkgname = hello\n";

    fn fixture(with_srcinfo: bool) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-arch-test-{}-{:?}-{with_srcinfo}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
        )
        .unwrap();
        if with_srcinfo {
            std::fs::write(dir.join(".SRCINFO"), SRCINFO).unwrap();
        }
        let request = super::super::test_request("PKGBUILD", dir.clone(), "x86_64", "arch");
        (dir, request)
    }

    fn fixture_srcinfo(srcinfo: &str) -> (PathBuf, BuildRequest) {
        let (dir, request) = fixture(false);
        std::fs::write(dir.join(".SRCINFO"), srcinfo).unwrap();
        (dir, request)
    }

    fn declare_err(srcinfo: &str) -> bool {
        let (dir, request) = fixture_srcinfo(srcinfo);
        let result = ArchBackend::new().declare(&request);
        let _ = std::fs::remove_dir_all(dir);
        result.is_err()
    }

    #[test]
    fn duplicate_pkgname_refused() {
        assert!(declare_err(
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\npkgname = hello\n\npkgname = hello\n"
        ));
    }

    #[test]
    fn duplicate_source_name_with_different_origin_refused() {
        assert!(declare_err(
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = hello.tar.gz::https://example.org/hello.tar.gz\n\tsource = hello.tar.gz::https://example.net/hello.tar.gz\n\tsha256sums = SKIP\n\tsha256sums = SKIP\n\npkgname = hello\n"
        ));
    }

    #[test]
    fn split_packages_share_one_source_input() {
        let (dir, request) = fixture_srcinfo(
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = hello-1.0.tar.gz\n\tsha256sums = SKIP\n\npkgname = hello\n\npkgname = hello-tools\n",
        );
        let declaration = ArchBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert_eq!(
            declaration
                .inputs
                .iter()
                .filter(|input| input.name == "source:hello-1.0.tar.gz")
                .count(),
            1
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn source_colliding_with_recipe_files_refused() {
        for source in ["PKGBUILD", ".SRCINFO", "."] {
            let srcinfo = format!(
                "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = {source}\n\tsha256sums = SKIP\n\npkgname = hello\n"
            );
            assert!(declare_err(&srcinfo), "{source}");
        }
    }

    #[test]
    fn plan_refuses_non_arch_tokens() {
        let (dir, mut request) = fixture(true);
        for arch in ["x86-64", "any", "X86_64"] {
            request = request.with_arch(arch).unwrap();
            assert!(
                ArchBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{arch}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_steps_run_at_root_with_root_relative_argv() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) = fixture(true);
        let preinstall = DependencyRef::new("glibc")
            .unwrap()
            .with_preinstall(true)
            .with_location("glibc.pkg.tar.zst")
            .unwrap();
        let bulk = DependencyRef::new("cmake")
            .unwrap()
            .with_location("cmake.pkg.tar.zst")
            .unwrap();
        let request = request
            .with_dependencies([preinstall, bulk].into_iter().collect())
            .unwrap();
        let plan = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.install().steps();
        // Typed preinstall tar extraction on the host,
        // the pacman.conf repair, then one chroot pacman
        // transaction over every package.
        assert_eq!(steps.len(), 3);
        assert!(matches!(
            &steps[0].op,
            Some(StepOp::TarExtract { label, archive, dest, excludes })
                if label == "arch preinstall"
                    && archive.as_str().contains("deps/0-glibc.pkg.tar.zst")
                    && dest.as_str() == "/"
                    && excludes.iter().any(|exclude| exclude == ".PKGINFO")
        ));
        assert_eq!(steps[1].command.program(), "sed");
        assert_eq!(steps[2].command.program(), "chroot");
        assert!(!steps[0].sys_chroot && !steps[1].sys_chroot);
        assert!(steps[2].sys_chroot);
        // Preinstall tar extraction is Prepare (payload
        // only, no proc/sys mount in the executor); the
        // pacman.conf repair and transaction are Bulk.
        assert_eq!(steps[0].phase, Some(InstallPhase::Prepare));
        assert_eq!(steps[1].phase, Some(InstallPhase::Bulk));
        assert_eq!(steps[2].phase, Some(InstallPhase::Bulk));
        let mut rendered: Vec<String> = steps
            .iter()
            .flat_map(|step| step.command.args().iter().map(ToString::to_string))
            .collect();
        if let Some(StepOp::TarExtract { archive, .. }) = &steps[0].op {
            rendered.push(archive.as_str().to_owned());
        }
        assert!(
            rendered
                .iter()
                .any(|arg| arg.contains("deps/0-glibc.pkg.tar.zst")),
            "{rendered:?}"
        );
        assert!(
            rendered
                .iter()
                .any(|arg| arg.contains("deps/1-cmake.pkg.tar.zst")),
            "{rendered:?}"
        );
        for step in steps {
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        // The build step names its directory explicitly.
        assert_eq!(
            plan.build_steps()[0].effective_workdir().as_str(),
            "/SOURCES"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn steps_run_under_expansion_unsafe_mount_point() {
        // No step text carries a root-relative path: install
        // argv is `deps/...`, the build workdir is typed, so a
        // expansion-unsafe mount point changes only the typed
        // `--workdir`/`--mount` values. The makepkg step
        // declares a login shell, which the container
        // executor refuses (image profile, not root profile);
        // mount resolution is exercised on the same step
        // without the declaration.
        let (dir, request) = fixture(true);
        let plan = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(plan.build_steps()[0].login_shell);
        let steps = [plan.build_steps()[0].clone().with_login_shell(false)];
        for mount in ["/build root", "/build%nil"] {
            let invocations = super::super::run_steps_under_expansion_unsafe_mount(&steps, mount);
            assert_eq!(invocations.len(), 1, "{mount}");
            let args = &invocations[0].args;
            assert!(
                args.contains(&format!("--workdir={mount}/SOURCES")),
                "{mount}: {args:?}"
            );
            assert!(args.contains(&"makepkg".to_owned()), "{mount}: {args:?}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reproducible_profile_arms_on_declared_epoch() {
        let (dir, request) = fixture(true);
        let plan = |request: &BuildRequest| {
            ArchBackend::new().plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        let makepkg_conf = |plan: &BuildPlan| {
            plan.config_files()
                .iter()
                .find(|file| file.path.ends_with("makepkg.conf"))
                .map(|file| file.contents.clone())
                .unwrap()
        };
        // Epoch-less: stock shape, no profile keys or
        // compressor lines invented.
        let built = plan(&request).unwrap();
        for step in built.build_steps() {
            assert!(!step.env.contains_key("SOURCE_DATE_EPOCH"));
            assert!(!step.env.contains_key("TZ"));
        }
        assert!(!makepkg_conf(&built).contains("COMPRESS"));
        assert!(!makepkg_conf(&built).contains("SOURCE_DATE_EPOCH"));
        // Declared epoch: canonical environment on every
        // makepkg step, the epoch re-asserted in the
        // generated makepkg.conf after the root configuration
        // is sourced, and single-threaded compressor lines
        // beside it.
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&request).unwrap();
        assert_eq!(built.build_steps().len(), 3);
        for step in built.build_steps() {
            for (key, expected) in
                buildcrab_core::reproducible::arch_profile_environment(1_767_225_600).unwrap()
            {
                assert_eq!(
                    step.env.get(&key).map(|value| value.resolve("")),
                    Some(expected.to_owned()),
                    "{} {key}",
                    step.id
                );
            }
        }
        let conf = makepkg_conf(&built);
        assert!(
            conf.contains("export SOURCE_DATE_EPOCH=1767225600\nCOMPRESSGZ=(gzip -c -f -n)"),
            "{conf}"
        );
        assert!(
            conf.find("source /etc/makepkg.conf").unwrap()
                < conf.find("export SOURCE_DATE_EPOCH=1767225600").unwrap(),
            "{conf}"
        );
        for line in buildcrab_core::reproducible::ARCH_PROFILE_COMPRESSORS {
            assert!(conf.contains(line), "{line} in {conf}");
        }
        assert!(!conf.contains("-T0"), "{conf}");
        // Provider-owns-root refuses the epoch at plan and
        // at init, naming the field.
        let error = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("source_date_epoch"), "{error}");
        let request = request.with_execution_mode(ExecutionMode::ProviderOwnsRoot);
        let error = ArchBackend::new().validate_init(&request).unwrap_err();
        assert!(error.to_string().contains("source_date_epoch"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_owns_root_makechrootpkg_plan_shape() {
        use buildcrab_core::contract::DependencyRef;
        use buildcrab_core::runner::RunAs;
        use std::num::NonZeroU32;
        assert_eq!(
            ArchBackend::new().execution_modes(),
            [ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
        );
        assert!(
            ArchBackend::new()
                .claimed()
                .iter()
                .all(|claimed| claimed.mode == ExecutionMode::EngineRoot)
        );
        let (dir, request) = fixture(true);
        let local = DependencyRef::new("cmake")
            .unwrap()
            .with_location("deps/cmake-1-1-x86_64.pkg.tar.zst")
            .unwrap();
        let request = request
            .with_dependencies([local].into_iter().collect())
            .unwrap()
            .with_jobs(NonZeroU32::new(8).unwrap())
            .with_checks(false);
        let plan = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        assert_eq!(plan.mode(), ExecutionMode::ProviderOwnsRoot);
        assert!(plan.install().steps().is_empty());
        assert!(plan.staging().is_empty());
        assert!(plan.config_files().is_empty());
        assert!(plan.directories().is_empty());
        let steps = plan.build_steps();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].command.program(), "mkdir");
        assert_eq!(
            steps[0].command.resolved_args("/buildroot").unwrap(),
            ["-p", "/buildroot/BUILD", "/buildroot/OTHER"]
        );
        assert_eq!(steps[1].id, "mkarchroot");
        assert_eq!(steps[1].run_as, RunAs::Root);
        assert_eq!(
            steps[1].command.resolved_args("/buildroot").unwrap(),
            ["/buildroot/BUILD/arch-chroot/root", "base-devel"]
        );
        assert_eq!(
            steps[1].env.get("LANG").map(|value| value.resolve("")),
            Some("C.UTF-8".to_owned())
        );
        assert_eq!(steps[2].id, "makechrootpkg");
        assert_eq!(steps[2].run_as, RunAs::Root);
        assert_eq!(steps[2].effective_workdir().as_str(), "/SOURCES");
        assert_eq!(
            steps[2].command.resolved_args("/buildroot").unwrap(),
            [
                "-c",
                "-r",
                "/buildroot/BUILD/arch-chroot",
                "-I",
                "/buildroot/deps/cmake-1-1-x86_64.pkg.tar.zst",
                "--",
                "--skippgpcheck",
                "--nocheck",
            ]
        );
        assert_eq!(
            steps[2].env.get("PKGDEST").map(|value| value.resolve("")),
            Some("/OTHER".to_owned())
        );
        assert_eq!(
            steps[2].env.get("MAKEFLAGS").map(|value| value.resolve("")),
            Some("-j8".to_owned())
        );
        assert_eq!(
            steps[2].env.get("LANG").map(|value| value.resolve("")),
            Some("C.UTF-8".to_owned())
        );
        assert!(
            steps[2]
                .env
                .get("PACKAGER")
                .map(|value| value.resolve(""))
                .is_some_and(|value| !value.is_empty()),
            "PACKAGER env pinned"
        );
        assert_eq!(plan.artifact_specs().len(), 1);
        assert_eq!(plan.artifact_specs()[0].kind(), "pkg.tar.zst");
        assert_eq!(plan.artifact_specs()[0].pattern(), "OTHER/*.pkg.tar.zst");
        assert!(plan.artifact_specs()[0].required());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_owns_root_refuses_unhonourable_shapes() {
        use buildcrab_core::contract::{DependencyRef, DistroConfig};
        let (dir, request) = fixture(true);
        let provider = |request: &BuildRequest| {
            ArchBackend::new().plan(&PlanContext::new(request, ExecutionMode::ProviderOwnsRoot))
        };
        // The release stamp stages a rewritten recipe copy
        // engine-side; provider mode refuses it naming the
        // stamp, at plan and at init.
        let stamped = request.clone().with_release("6.1").unwrap();
        let error = provider(&stamped).unwrap_err();
        assert!(error.to_string().contains("release stamp"), "{error}");
        let stamped = stamped.with_execution_mode(ExecutionMode::ProviderOwnsRoot);
        let error = ArchBackend::new().validate_init(&stamped).unwrap_err();
        assert!(error.to_string().contains("release stamp"), "{error}");
        // A fixed distro release and a non-Arch distro refuse:
        // mkarchroot builds from the host Arch repositories.
        for distro in [
            DistroConfig::new("archlinux")
                .unwrap()
                .with_release("2026.01")
                .unwrap(),
            DistroConfig::new("example").unwrap(),
        ] {
            let error = provider(&request.clone().with_distro(distro)).unwrap_err();
            assert!(error.to_string().contains("mkarchroot"), "{error}");
        }
        // The distro id case does not select a different
        // host repository set: every ASCII-case spelling
        // of arch/archlinux plans in provider mode.
        for id in [
            "arch",
            "Arch",
            "ARCH",
            "archlinux",
            "ArchLinux",
            "ARCHLINUX",
        ] {
            let cased = request.clone().with_distro(DistroConfig::new(id).unwrap());
            assert!(provider(&cased).is_ok(), "{id}");
        }
        // Dependency flags and a locationless resolved
        // dependency refuse naming the flag / -I.
        let flagged = request
            .clone()
            .with_dependencies(
                [DependencyRef::new("glibc")
                    .unwrap()
                    .with_preinstall(true)
                    .with_location("deps/glibc.pkg.tar.zst")
                    .unwrap()]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = provider(&flagged).unwrap_err();
        assert!(error.to_string().contains("preinstall"), "{error}");
        let locationless = request
            .clone()
            .with_dependencies([DependencyRef::new("glibc").unwrap()].into_iter().collect())
            .unwrap();
        let error = provider(&locationless).unwrap_err();
        assert!(error.to_string().contains("-I"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // A declared URL source refuses: staging is skipped
        // and makepkg never fetches inside the chroot.
        let (dir, request) = fixture_srcinfo(
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = https://example.org/hello-1.0.tar.gz\n\tsha256sums = SKIP\n\npkgname = hello\n",
        );
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("URL input"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn declare_reads_srcinfo() {
        let (dir, request) = fixture(true);
        let declaration = ArchBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs[0].name, "hello");
        assert!(
            declaration
                .dependencies
                .iter()
                .any(|dep| dep.name.starts_with("cmake"))
        );
        let plan = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "makepkg");
        assert_eq!(plan.artifact_specs()[0].kind(), "pkg.tar.zst");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn srcinfo_unknown_key_and_bad_relation_refuse() {
        for srcinfo in [
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tboguskey = x\n\npkgname = hello\n",
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tdepends = glibc>>2\n\npkgname = hello\n",
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 01\n\tarch = x86_64\n\npkgname = hello\n",
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tdepends_x86_64 = cmake>=3.0\n\npkgname = hello\n\tdepends = zlib\n",
        ] {
            let (dir, request) = fixture(false);
            std::fs::write(dir.join(".SRCINFO"), srcinfo).unwrap();
            let result = ArchBackend::new().declare(&request);
            if srcinfo.contains("cmake") {
                let declaration = result.unwrap();
                let names: Vec<&str> = declaration
                    .dependencies
                    .iter()
                    .map(|dep| dep.name.as_str())
                    .collect();
                assert!(names.contains(&"cmake"), "{names:?}");
                assert!(names.contains(&"zlib"), "{names:?}");
            } else {
                assert!(
                    matches!(result, Err(BackendError::Unsupported(_))),
                    "{srcinfo}: {result:?}"
                );
            }
            let _ = std::fs::remove_dir_all(dir);
        }
        assert!(valid_package_relation("glibc>=2:1.0-1"));
        assert!(!valid_package_relation("glibc>="));
        assert!(!valid_package_relation("-glibc"));
    }

    #[test]
    fn local_source_resolved_relative_to_recipe() {
        let (dir, mut request) = fixture(false);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/PKGBUILD"), "pkgname=hello\n").unwrap();
        std::fs::write(
            dir.join("sub/.SRCINFO"),
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = fix.patch\n\tsha256sums = SKIP\n\npkgname = hello\n",
        )
        .unwrap();
        std::fs::write(dir.join("sub/fix.patch"), "patch\n").unwrap();
        request = request.with_recipe(PathBuf::from("sub/PKGBUILD")).unwrap();
        let declaration = ArchBackend::new().declare(&request).unwrap();
        let source = declaration
            .inputs
            .iter()
            .find(|input| input.name == "source:fix.patch")
            .unwrap();
        assert_eq!(
            source.source,
            InputSource::File(PathBuf::from("sub/fix.patch"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn renamed_local_source_location_must_stay_beside_recipe() {
        // The destination name is bare in each case; the local
        // origin must not escape the recipe directory or alias
        // the recipe files.
        for source in [
            "fix.patch::..",
            "fix.patch::.",
            "fix.patch::PKGBUILD",
            "fix.patch::.SRCINFO",
            "fix.patch::-fix.patch",
        ] {
            let srcinfo = format!(
                "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = {source}\n\tsha256sums = SKIP\n\npkgname = hello\n"
            );
            assert!(declare_err(&srcinfo), "{source}");
        }
    }

    #[test]
    fn recipe_name_must_be_pkgbuild() {
        let (dir, mut request) = fixture(true);
        std::fs::write(dir.join("custom"), "pkgname=hello\n").unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/custom"), "pkgname=hello\n").unwrap();
        std::fs::write(dir.join("sub/PKGBUILD"), "pkgname=hello\n").unwrap();
        std::fs::write(dir.join("sub/.SRCINFO"), SRCINFO).unwrap();
        for recipe in ["custom", "sub/custom", ".SRCINFO"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(ArchBackend::new().declare(&request).is_err(), "{recipe}");
            assert!(
                ArchBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{recipe}"
            );
        }
        for recipe in ["PKGBUILD", "sub/PKGBUILD"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(
                ArchBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_ok(),
                "{recipe}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn credential_source_url_refused_without_echoing_it() {
        for source in [
            "https://user:secret@example.org/hello.tar.gz",
            "ftp://example.org/hello.tar.gz",
        ] {
            let srcinfo = format!(
                "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tsource = {source}\n\tsha256sums = SKIP\n\npkgname = hello\n"
            );
            let (dir, request) = fixture_srcinfo(&srcinfo);
            let error = ArchBackend::new().declare(&request).unwrap_err();
            assert!(!error.to_string().contains("secret"), "{error}");
            assert!(!error.to_string().contains("user:"), "{error}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn runscripts_dependency_refused() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) = fixture(true);
        let dependency = DependencyRef::new("glibc")
            .unwrap()
            .with_runscripts(true)
            .with_location("glibc.pkg.tar.zst")
            .unwrap();
        let request = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
        let error = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("runscripts"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_srcinfo_escaping_sources_refuses() {
        let (dir, request) = fixture(false);
        let outside = std::env::temp_dir().join(format!(
            "buildcrab-arch-outside-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join(".SRCINFO"), SRCINFO).unwrap();
        std::os::unix::fs::symlink(outside.join(".SRCINFO"), dir.join(".SRCINFO")).unwrap();
        let error = ArchBackend::new().declare(&request).unwrap_err();
        assert!(
            error.to_string().contains(".SRCINFO resolves outside"),
            "{error}"
        );
        // A symlink staying inside the source tree is contained
        // and declares from the in-tree file.
        std::fs::remove_file(dir.join(".SRCINFO")).unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/real.srcinfo"), SRCINFO).unwrap();
        std::os::unix::fs::symlink(dir.join("sub/real.srcinfo"), dir.join(".SRCINFO")).unwrap();
        assert!(ArchBackend::new().declare(&request).is_ok());
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(outside);
    }

    fn plan_with(
        pkgbuild: &str,
        srcinfo: &str,
        release: Option<&str>,
    ) -> Result<BuildPlan, BackendError> {
        let (dir, request) = fixture_srcinfo(srcinfo);
        std::fs::write(dir.join("PKGBUILD"), pkgbuild).unwrap();
        let request = match release {
            Some(release) => request.with_release(release).unwrap(),
            None => request,
        };
        let result =
            ArchBackend::new().plan(&PlanContext::new(&request, ExecutionMode::EngineRoot));
        let _ = std::fs::remove_dir_all(dir);
        result
    }

    #[test]
    fn release_stamp_shape_validated_at_init() {
        let backend = ArchBackend::new();
        assert!(backend.supported_request_fields().contains(&"release"));
        let (dir, request) = fixture(true);
        for good in ["6.1", "1.1", "10.20"] {
            let request = request.clone().with_release(good).unwrap();
            assert!(backend.validate_init(&request).is_ok(), "{good}");
        }
        for bad in [
            "6",
            "6.1.2",
            "<CI_CNT>.<B_CNT>",
            "a.b",
            "6.",
            ".1",
            "06.1",
            "6.01",
            "+6.1",
            "99999999999999999999999999.1",
        ] {
            let request = request.clone().with_release(bad).unwrap();
            let error = backend.validate_init(&request).unwrap_err();
            assert!(error.to_string().contains("release"), "{bad:?}: {error}");
            let error = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(error.to_string().contains("release"), "{bad:?}: {error}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn release_setting_template_judged_against_stamp() {
        // The buildconfig Release template is the stamp
        // opt-in: a matching concrete request release stamps,
        // a mismatch or a template alone refuses at init, a
        // concrete setting stamps itself, and an unapplied
        // setting key refuses naming it.
        use buildcrab_core::contract::DistroConfig;
        let backend = ArchBackend::new();
        let (dir, request) = fixture(true);
        let with_setting = |values: Vec<&str>| {
            request.clone().with_distro(
                DistroConfig::new("archlinux")
                    .unwrap()
                    .with_setting("release", values.into_iter().map(str::to_owned).collect())
                    .unwrap(),
            )
        };
        let template = with_setting(vec!["<CI_CNT>.<B_CNT>"]);
        assert!(backend.validate_init(&template).is_err());
        let error = backend
            .plan(&PlanContext::new(&template, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("release"), "{error}");
        let matched = template.clone().with_release("6.1").unwrap();
        assert!(backend.validate_init(&matched).is_ok());
        let plan = backend
            .plan(&PlanContext::new(&matched, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.pattern().contains("-6.1-")),
            "{:?}",
            plan.artifact_specs()
        );
        let mismatched = with_setting(vec!["1.<CI_CNT>"])
            .with_release("6.1")
            .unwrap();
        assert!(backend.validate_init(&mismatched).is_err());
        let error = backend
            .plan(&PlanContext::new(&mismatched, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("release"), "{error}");
        let concrete = with_setting(vec!["6.1"]);
        assert!(backend.validate_init(&concrete).is_ok());
        // A concrete setting stamps itself in the plan,
        // not only at init validation.
        let plan = backend
            .plan(&PlanContext::new(&concrete, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.pattern().contains("-6.1-")),
            "{:?}",
            plan.artifact_specs()
        );
        let conflict = concrete.with_release("6.2").unwrap();
        assert!(backend.validate_init(&conflict).is_err());
        let error = backend
            .plan(&PlanContext::new(&conflict, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("release"), "{error}");
        let extra = with_setting(vec!["6.1", "6.2"]);
        assert!(backend.validate_init(&extra).is_err());
        let error = backend
            .plan(&PlanContext::new(&extra, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("release"), "{error}");
        let unapplied = request.clone().with_distro(
            DistroConfig::new("archlinux")
                .unwrap()
                .with_setting("macros", vec!["%demo 1".into()])
                .unwrap(),
        );
        let error = backend.validate_init(&unapplied).unwrap_err();
        assert!(error.to_string().contains("macros"), "{error}");
        let error = backend
            .plan(&PlanContext::new(&unapplied, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("macros"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn packager_setting_validated_at_init() {
        // The plan renders PACKAGER inside double quotes in
        // a shell-sourced makepkg.conf; a value it would
        // refuse there refuses at init instead, before a
        // root is adopted, laid out, or marked.
        use buildcrab_core::contract::DistroConfig;
        let backend = ArchBackend::new();
        let (dir, request) = fixture(true);
        let with_packager = |values: Vec<&str>| {
            request.clone().with_distro(
                DistroConfig::new("archlinux")
                    .unwrap()
                    .with_setting("packager", values.into_iter().map(str::to_owned).collect())
                    .unwrap(),
            )
        };
        let valid = with_packager(vec!["worker1 <abuild@worker1>"]);
        assert!(backend.validate_init(&valid).is_ok());
        // The plan renders the validated worker identity
        // into TOPDIR/makepkg.conf, never the default: a
        // plan that stopped using validated_packager or
        // rendered the default fails here, not silently.
        let plan = backend
            .plan(&PlanContext::new(&valid, ExecutionMode::EngineRoot))
            .unwrap();
        let config = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("makepkg.conf"))
            .unwrap();
        assert!(
            config
                .contents
                .contains("PACKAGER=\"worker1 <abuild@worker1>\"\n"),
            "{}",
            config.contents
        );
        for bad in [
            vec!["bad\"host <abuild@bad\"host>"],
            vec!["host$HOME <abuild@host>"],
            vec![""],
            vec!["one <abuild@one>", "two <abuild@two>"],
        ] {
            let request = with_packager(bad.clone());
            let error = backend.validate_init(&request).unwrap_err();
            assert!(error.to_string().contains("packager"), "{bad:?}: {error}");
            let error = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(error.to_string().contains("packager"), "{bad:?}: {error}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn release_stamp_rewrites_pkgrel_and_names_artifacts() {
        let plan = plan_with(
            "pkgname=hello\npkgver=1.0\npkgrel=1 # bump\narch=('x86_64')\n\npackage() {\n  install -D hello.txt \"$pkgdir/usr/share/hello.txt\"\n}\n",
            SRCINFO,
            Some("6.1"),
        )
        .unwrap();
        let ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(ids, ["prepare", "makepkg", "allsource"]);
        let step = &plan.build_steps()[1];
        assert_eq!(
            step.command.args(),
            [
                "--config",
                "../makepkg.conf",
                "--skippgpcheck",
                "-p",
                "PKGBUILD.buildcrab-stamped",
                "-ef"
            ]
        );
        // Login shell declared once; no explicit profile source.
        assert!(step.login_shell);
        let effective = step.effective_command();
        assert_eq!(effective.program(), "/bin/bash");
        assert_eq!(effective.args()[0].as_literal(), Some("-l"));
        assert!(
            !effective
                .args()
                .iter()
                .any(|arg| arg.contains("/etc/profile")),
            "{:?}",
            effective.args()
        );
        assert_eq!(plan.config_files().len(), 5);
        assert_eq!(
            plan.config_files()[0].path,
            PathBuf::from("SOURCES/PKGBUILD.buildcrab-stamped")
        );
        assert!(
            plan.config_files()[0]
                .contents
                .contains("pkgrel=6.1 # bump\n"),
            "{}",
            plan.config_files()[0].contents
        );
        let patterns: Vec<&str> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert_eq!(
            patterns,
            [
                "ARCHPKGS/hello-1.0-6.1-x86_64.pkg.tar.zst",
                "ARCHPKGS/hello-debug-1.0-6.1-x86_64.pkg.tar.zst"
            ]
        );
        assert!(plan.artifact_specs()[0].required());
        assert!(!plan.artifact_specs()[1].required());
    }

    #[test]
    fn release_stamp_names_split_epoch_any_artifacts() {
        let plan = plan_with(
            "pkgbase=hello\npkgname=(hello hello-tools)\npkgver=1.0\npkgrel='1.2'\nepoch=2\narch=('any')\n",
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1.2\n\tepoch = 2\n\tarch = any\n\npkgname = hello\n\npkgname = hello-tools\n",
            Some("6.1"),
        )
        .unwrap();
        assert!(
            plan.config_files()[0].contents.contains("pkgrel=6.1\n"),
            "{}",
            plan.config_files()[0].contents
        );
        let patterns: Vec<&str> = plan
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert!(
            plan.artifact_specs()[..2]
                .iter()
                .all(|spec| spec.required())
        );
        assert!(
            plan.artifact_specs()[2..]
                .iter()
                .all(|spec| !spec.required())
        );
        assert_eq!(
            patterns,
            [
                "ARCHPKGS/hello-2:1.0-6.1-any.pkg.tar.zst",
                "ARCHPKGS/hello-tools-2:1.0-6.1-any.pkg.tar.zst",
                "ARCHPKGS/hello-debug-2:1.0-6.1-any.pkg.tar.zst",
                "ARCHPKGS/hello-debug-2:1.0-6.1-x86_64.pkg.tar.zst"
            ]
        );
    }

    #[test]
    fn unstamped_plan_keeps_glob_and_no_stamped_recipe() {
        let plan = plan_with(
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
            SRCINFO,
            None,
        )
        .unwrap();
        assert_eq!(plan.config_files().len(), 4);
        assert!(
            !plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.as_literal() == Some("-p"))
        );
        assert!(plan.build_steps()[0].login_shell);
        assert_eq!(plan.artifact_specs()[0].pattern(), "ARCHPKGS/*.pkg.tar.zst");
    }

    #[test]
    fn nested_recipe_layout_derives_from_root_layout() {
        // A recipe under sub/ stages at SOURCES/sub (or
        // TOPDIR/SOURCES/sub under OBS); makepkg.conf,
        // BUILDDIR/PKGDEST and the artifact glob derive
        // from the root layout, never the recipe depth,
        // and --config climbs back to the config.
        use buildcrab_core::contract::{DistroConfig, RootLayout};
        for (layout, config_path, builddir, pkgdest, pattern, directories) in [
            (
                RootLayout::new(super::super::test_root()).unwrap(),
                "makepkg.conf",
                "BUILDDIR=../../BUILD",
                "PKGDEST=../../ARCHPKGS",
                "ARCHPKGS/*.pkg.tar.zst",
                ["BUILD", "ARCHPKGS"],
            ),
            (
                RootLayout::new(super::super::test_root())
                    .unwrap()
                    .with_sources("usr/src/packages/SOURCES")
                    .unwrap()
                    .with_build("usr/src/packages/BUILD")
                    .unwrap(),
                "usr/src/packages/makepkg.conf",
                "BUILDDIR=/usr/src/packages/BUILD",
                "PKGDEST=/usr/src/packages/ARCHPKGS",
                "usr/src/packages/ARCHPKGS/*.pkg.tar.zst",
                ["usr/src/packages/BUILD", "usr/src/packages/ARCHPKGS"],
            ),
        ] {
            let (dir, _request) = fixture(true);
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::rename(dir.join("PKGBUILD"), dir.join("sub/PKGBUILD")).unwrap();
            std::fs::rename(dir.join(".SRCINFO"), dir.join("sub/.SRCINFO")).unwrap();
            let request = BuildRequest::new(
                None,
                "sub/PKGBUILD",
                dir.clone(),
                "x86_64",
                DistroConfig::new("arch").unwrap(),
                layout,
            )
            .unwrap();
            let plan = ArchBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            let config = plan
                .config_files()
                .iter()
                .find(|file| file.path.ends_with("makepkg.conf"))
                .unwrap();
            assert_eq!(config.path, PathBuf::from(config_path));
            assert!(config.contents.contains(builddir), "{}", config.contents);
            assert!(config.contents.contains(pkgdest), "{}", config.contents);
            assert_eq!(
                plan.build_steps()[0].command.args()[..2],
                ["--config", "../../makepkg.conf"]
            );
            assert_eq!(plan.artifact_specs()[0].pattern(), pattern);
            assert_eq!(
                plan.directories(),
                directories.map(PathBuf::from).as_slice()
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // The default layout at recipe depth one keeps
        // BUILDDIR under the engine-prefixed root, never
        // the filesystem root makepkg cannot create.
        let plan = plan_with(
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
            SRCINFO,
            None,
        )
        .unwrap();
        let config = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("makepkg.conf"))
            .unwrap();
        assert!(
            config.contents.contains("BUILDDIR=../BUILD"),
            "{}",
            config.contents
        );
        assert!(
            config.contents.contains("PKGDEST=../ARCHPKGS"),
            "{}",
            config.contents
        );
    }

    #[test]
    fn release_stamp_refuses_unmodelled_pkgrel() {
        for (name, pkgbuild) in [
            ("missing", "pkgname=hello\npkgver=1.0\narch=('x86_64')\n"),
            (
                "duplicate",
                "pkgname=hello\npkgrel=1\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "non-literal",
                "pkgname=hello\npkgrel=$_rel\narch=('x86_64')\n",
            ),
            (
                "append",
                "pkgname=hello\npkgrel=1\npkgrel+=.1\narch=('x86_64')\n",
            ),
            ("indented", "pkgname=hello\n  pkgrel=1\narch=('x86_64')\n"),
            (
                "conditional",
                "pkgname=hello\nif true; then\npkgrel=1\nfi\narch=('x86_64')\n",
            ),
            (
                "conditional one-liner",
                "pkgname=hello\n[[ -n $CARCH ]] && pkgrel=1\narch=('x86_64')\n",
            ),
            (
                "function-scoped",
                "pkgname=hello\narch=('x86_64')\npackage() {\n  pkgrel=1\n}\n",
            ),
            (
                "package override",
                "pkgname=hello\npkgrel=1\narch=('x86_64')\npackage() {\n  pkgrel=2\n}\n",
            ),
            (
                "late assignment",
                "pkgname=hello\narch=('x86_64')\npackage() {\n  true\n}\npkgrel=1\n",
            ),
            (
                "trailing command",
                "pkgname=hello\npkgrel=1; true\narch=('x86_64')\n",
            ),
            (
                "srcinfo mismatch",
                "pkgname=hello\npkgrel=2\narch=('x86_64')\n",
            ),
        ] {
            let error = plan_with(pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
        }
        // A comment naming pkgrel and a use of the variable are
        // not assignments and stay modelled.
        let plan = plan_with(
            "# pkgrel=9 is stale\npkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\nsource=(\"hello-$pkgrel.tar.gz\")\n",
            SRCINFO,
            Some("6.1"),
        )
        .unwrap();
        assert!(plan.config_files()[0].contents.contains("# pkgrel=9"));
        assert!(plan.config_files()[0].contents.contains("pkgrel=6.1\n"));
    }

    #[test]
    fn release_stamp_refuses_dynamic_and_joined_pkgrel() {
        // Copy-and-mutate: the modelled literal recipe plus one
        // dynamic or joined assignment form, or the literal
        // itself joined to a previous command. Every form
        // refuses naming pkgrel and the shape; no shell is
        // evaluated to decide.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n";
        for (name, pkgbuild, shape) in [
            ("printf -v", format!("{base}printf -v pkgrel 2\n"), "printf"),
            (
                "printf -vpkgrel",
                format!("{base}printf -vpkgrel 2\n"),
                "printf",
            ),
            (
                "printf -v quoted",
                format!("{base}printf -v 'pkgrel' 2\n"),
                "printf",
            ),
            (
                "printf -v indirect",
                format!("{base}r=pkgrel\nprintf -v \"$r\" 2\n"),
                "printf",
            ),
            ("read", format!("{base}read -r pkgrel <<<2\n"), "read"),
            ("read bare", format!("{base}read pkgrel\n"), "read"),
            (
                "while read condition",
                format!("{base}while read -r pkgrel; do :; done <rel\n"),
                "read",
            ),
            (
                "if eval condition",
                format!("{base}if eval \"pkgrel=2\"; then :; fi\n"),
                "eval",
            ),
            (
                "mapfile",
                format!("{base}mapfile -t pkgrel <rel\n"),
                "mapfile",
            ),
            (
                "readarray",
                format!("{base}readarray pkgrel <rel\n"),
                "readarray",
            ),
            (
                "for loop variable",
                format!("{base}for pkgrel in 2; do :; done\n"),
                "for",
            ),
            (
                "select loop variable",
                format!("{base}select pkgrel in 2; do break; done\n"),
                "select",
            ),
            (
                "unset plus default assign",
                format!("{base}unset pkgrel\n: ${{pkgrel:=2}}\n"),
                "unset",
            ),
            (
                "parameter assign",
                format!("{base}: ${{pkgrel:=2}}\n"),
                "parameter",
            ),
            (
                "parameter assign in string",
                format!("pkgdesc=\"${{pkgrel:=2}}\"\n{base}"),
                "parameter",
            ),
            ("array element", format!("{base}pkgrel[0]=2\n"), "array"),
            ("array assign", format!("{base}pkgrel=(2)\n"), "array"),
            ("array append", format!("{base}pkgrel+=(2)\n"), "array"),
            (
                "eval double quoted",
                format!("{base}eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "eval single quoted",
                format!("{base}eval 'pkgrel=2'\n"),
                "eval",
            ),
            (
                "nameref",
                format!("{base}declare -n r=pkgrel\nr=2\n"),
                "nameref",
            ),
            ("declare", format!("{base}declare pkgrel=2\n"), "declare"),
            ("export", format!("{base}export pkgrel=2\n"), "export"),
            ("readonly", format!("{base}readonly pkgrel=2\n"), "readonly"),
            ("source", format!("{base}source ./other.sh\n"), "sourced"),
            ("dot source", format!("{base}. ./other.sh\n"), "sourced"),
            ("let", format!("{base}let pkgrel=2\n"), "let"),
            (
                "arithmetic assign",
                format!("{base}(( pkgrel = 2 ))\n"),
                "arithmetic",
            ),
            (
                "arithmetic increment",
                format!("{base}((pkgrel++))\n"),
                "arithmetic",
            ),
            (
                "and continuation",
                "pkgname=hello\ntrue &&\npkgrel=1\narch=('x86_64')\n".to_owned(),
                "continuation",
            ),
            (
                "or continuation",
                "pkgname=hello\ntrue ||\npkgrel=1\narch=('x86_64')\n".to_owned(),
                "continuation",
            ),
            (
                "pipe continuation",
                "pkgname=hello\ntrue |\npkgrel=1\narch=('x86_64')\n".to_owned(),
                "continuation",
            ),
            (
                "backslash continuation",
                "pkgname=hello \\\npkgrel=1\narch=('x86_64')\n".to_owned(),
                "continuation",
            ),
            (
                "subshell literal",
                "pkgname=hello\n(\npkgrel=1\n)\narch=('x86_64')\n".to_owned(),
                "subshell",
            ),
            (
                "subshell second assignment",
                format!("{base}(\npkgrel=2\n)\n"),
                "subshell",
            ),
            (
                "command substitution literal",
                format!("{base}x=$(\npkgrel=2\n)\n"),
                "subshell",
            ),
            (
                "grouped literal",
                "pkgname=hello\n{\npkgrel=1\n}\narch=('x86_64')\n".to_owned(),
                "grouped",
            ),
        ] {
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
    }

    #[test]
    fn release_stamp_models_comments_strings_and_closed_blocks() {
        for (name, pkgbuild) in [
            (
                "trailing comment",
                "pkgname=hello # pkgrel=2 was wrong\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "double-quoted string",
                "pkgname=hello\npkgdesc=\"set pkgrel=1 now\"\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "single-quoted string",
                "pkgname=hello\npkgdesc='pkgrel=9'\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "comment with block words",
                "# if ( pkgrel=2\npkgname=hello\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "string with block words",
                "pkgname=hello\npkgdesc=\"if (debug) build\"\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "one-line if",
                "pkgname=hello\nif true; then :; fi\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "one-line for",
                "pkgname=hello\nfor i in 1 2; do :; done\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "one-line case",
                "pkgname=hello\ncase $CARCH in x86_64) ;; *) ;; esac\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "multiline array before literal",
                "pkgname=hello\ndepends=(\n'glibc'\n)\npkgrel=1\narch=('x86_64')\n",
            ),
            (
                "printf use",
                "pkgname=hello\npkgrel=1\nprintf '%s\\n' \"$pkgrel\"\narch=('x86_64')\n",
            ),
            (
                "read other variable",
                "pkgname=hello\npkgrel=1\nread -r other <<<x\narch=('x86_64')\n",
            ),
            (
                "function named like a builtin",
                "pkgname=hello\npkgrel=1\narch=('x86_64')\nsource() {\n  true\n}\n",
            ),
            (
                "command words as arguments",
                "pkgname=hello\npkgrel=1\necho source eval\narch=('x86_64')\n",
            ),
        ] {
            let plan = plan_with(pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.config_files()[0].contents.contains("pkgrel=6.1\n")
                    || plan.config_files()[0].contents.contains("pkgrel=6.1 "),
                "{name}: {}",
                plan.config_files()[0].contents
            );
        }
    }

    #[test]
    fn release_stamp_refuses_unmodelled_construct_classes() {
        // Copy-and-mutate over the construct classes the
        // modelled shape excludes: continuations splitting a
        // word, command prefixes, ANSI-C and translated
        // quoting in a name position, indirect targets and
        // expansions, arithmetic subscripts, and indirect
        // execution. Every form refuses naming pkgrel and
        // the class; no shell is evaluated to decide.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n";
        for (name, pkgbuild, shape) in [
            (
                "continuation printf",
                format!("{base}printf -v \\\npkgrel 2\n"),
                "printf",
            ),
            (
                "continuation read",
                format!("{base}read -r \\\npkgrel\n"),
                "read",
            ),
            (
                "continuation for",
                format!("{base}for \\\npkgrel in 2; do :; done\n"),
                "for",
            ),
            (
                "continuation split name",
                format!("{base}pkg\\\nrel=2\n"),
                "continuation",
            ),
            (
                "command prefix eval",
                format!("{base}command -p eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "time prefix eval",
                format!("{base}time -p eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "builtin prefix eval",
                format!("{base}builtin -- eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "redirect prefix eval",
                format!("{base}>/dev/null eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "redirect prefix read",
                format!("{base}</dev/null read -r pkgrel\n"),
                "read",
            ),
            (
                "command declare",
                format!("{base}command declare pkgrel=2\n"),
                "declare",
            ),
            (
                "builtin printf",
                format!("{base}builtin printf -v pkgrel 2\n"),
                "printf",
            ),
            ("time assignment", format!("{base}time pkgrel=2\n"), "time"),
            (
                "time subscript assignment",
                format!("{base}time pkgrel[0]=2\n"),
                "time",
            ),
            (
                "time nested subscript assignment",
                format!("{base}b=(0 0)\ntime pkgrel[b[0]]=2\n"),
                "time",
            ),
            (
                "time other nested subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "time other subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time -p other subscript assignment",
                format!("{base}a=(10 20 30)\ntime -p a[pkgrel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "time other subscript append",
                format!("{base}a=(10 20 30)\ntime a[pkgrel[0]=2]+=99\n"),
                "arithmetic",
            ),
            (
                "time negated other subscript assignment",
                format!("{base}a=(10 20 30)\n! time a[pkgrel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "time function other subscript assignment",
                format!("{base}a=(10 20 30)\npackage() {{\n  time a[pkgrel[0]=2]=99\n}}\n"),
                "arithmetic",
            ),
            (
                "time time other subscript assignment",
                format!("{base}a=(10 20 30)\ntime time a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time -- other subscript assignment",
                format!("{base}a=(10 20 30)\ntime -- a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time bang other subscript assignment",
                format!("{base}a=(10 20 30)\ntime ! a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time escaped subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel\\[0\\]=2]=99\n"),
                "arithmetic",
            ),
            (
                "time second assignment subscript",
                format!("{base}a=(10 20 30)\ntime x=1 a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time first assignment subscript",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]=99 x=1\n"),
                "arithmetic",
            ),
            (
                "time redirect subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]=99 >/dev/null\n"),
                "arithmetic",
            ),
            (
                "time redirect-first subscript assignment",
                format!("{base}a=(10 20 30)\ntime >/dev/null a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time stderr redirect-first subscript assignment",
                format!("{base}a=(10 20 30)\ntime 2>/dev/null a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time -p redirect-first subscript assignment",
                format!("{base}a=(10 20 30)\ntime -p >/dev/null a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time redirect between assignments",
                format!("{base}a=(10 20 30)\ntime x=1 >/dev/null a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time multiple assignments after redirect",
                format!("{base}a=(10 20 30)\ntime >/dev/null x=1 a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time second redirect subscript assignment",
                format!("{base}a=(10 20 30)\ntime >/dev/null x=1 2>/dev/null a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time heredoc subscript assignment",
                format!("{base}a=(10 20 30)\ntime <<EOF a[pkgrel=2]=99\nhi\nEOF\n"),
                "arithmetic",
            ),
            (
                "time herestring subscript assignment",
                format!("{base}a=(10 20 30)\ntime <<<x a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time negated redirect subscript assignment",
                format!("{base}a=(10 20 30)\n! time >/dev/null a[pkgrel=2]=99\n"),
                "arithmetic",
            ),
            (
                "time quoted value subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]='99'\n"),
                "arithmetic",
            ),
            (
                "time double-quoted value subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]=\"99\"\n"),
                "arithmetic",
            ),
            (
                "time merged value subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]=9'9'\n"),
                "arithmetic",
            ),
            (
                "time quoted subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[\"pkgrel=2\"]=99\n"),
                "arithmetic",
            ),
            (
                "time ansi-c value subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]=$'99'\n"),
                "arithmetic",
            ),
            (
                "time append quoted value subscript assignment",
                format!("{base}a=(10 20 30)\ntime a[pkgrel=2]+='99'\n"),
                "arithmetic",
            ),
            (
                "time pkgrel quoted value assignment",
                format!("{base}time pkgrel='2'\n"),
                "time",
            ),
            (
                "time pkgrel ansi-c value assignment",
                format!("{base}time pkgrel=$'2'\n"),
                "time",
            ),
            (
                "time redirect merged quoted assignment",
                format!("{base}a=(10 20 30)\ntime >/dev/null a[pkgrel=2]='99'\n"),
                "arithmetic",
            ),
            (
                "declare redirect assignment",
                format!("{base}declare >/dev/null pkgrel=2\n"),
                "declare",
            ),
            (
                "export redirect assignment",
                format!("{base}export >/dev/null pkgrel=2\n"),
                "export",
            ),
            (
                "readonly redirect assignment",
                format!("{base}readonly >/dev/null pkgrel=2\n"),
                "readonly",
            ),
            (
                "local redirect assignment",
                format!("{base}package() {{\n  local >/dev/null pkgrel=2\n}}\n"),
                "local",
            ),
            (
                "declare nameref redirect assignment",
                format!("{base}declare -n r >/dev/null r=pkgrel\n"),
                "nameref",
            ),
            (
                "printf redirect -v target",
                format!("{base}printf >/dev/null -v pkgrel x\n"),
                "printf",
            ),
            (
                "printf heredoc -v target",
                format!("{base}printf <<EOF -v pkgrel x\nhi\nEOF\n"),
                "printf",
            ),
            (
                "unset redirect name",
                format!("{base}unset >/dev/null pkgrel\n"),
                "unset",
            ),
            (
                "let redirect assignment",
                format!("{base}let >/dev/null pkgrel=2\n"),
                "let",
            ),
            (
                "read redirect target",
                format!("{base}read >/dev/null pkgrel\n"),
                "read",
            ),
            (
                "mapfile redirect target",
                format!("{base}mapfile >/dev/null pkgrel\n"),
                "mapfile",
            ),
            (
                "getopts redirect target",
                format!("{base}getopts >/dev/null a pkgrel\n"),
                "getopts",
            ),
            (
                "wait redirect -p target",
                format!("{base}wait >/dev/null -p pkgrel\n"),
                "wait",
            ),
            (
                "test redirect -v subscript",
                format!("{base}a=(10 20 30)\ntest >/dev/null -v a[pkgrel=2]\n"),
                "test",
            ),
            (
                "eval redirect argument",
                format!("{base}eval >/dev/null 'pkgrel=2'\n"),
                "eval",
            ),
            (
                "command redirect eval",
                format!("{base}command >/dev/null eval 'pkgrel=2'\n"),
                "eval",
            ),
            (
                "builtin redirect eval",
                format!("{base}builtin >/dev/null eval 'pkgrel=2'\n"),
                "eval",
            ),
            (
                "time redirect eval",
                format!("{base}time >/dev/null eval 'pkgrel=2'\n"),
                "eval",
            ),
            (
                "set redirect posix mode",
                format!("{base}set >/dev/null -o posix\n"),
                "mode",
            ),
            (
                "jobs redirect -x",
                format!("{base}jobs >/dev/null -x\n"),
                "jobs",
            ),
            (
                "function redirect expansion subscript",
                format!("{base}a=(10 20 30)\npackage() {{ true; }} >${{a[pkgrel=2]}}\n"),
                "arithmetic",
            ),
            (
                "compound redirect trailing word",
                format!("{base}{{ true; }} >/dev/null pkgrel=2\n"),
                "syntax",
            ),
            (
                "printf option redirect target",
                format!("{base}printf -v >/dev/null pkgrel x\n"),
                "printf",
            ),
            (
                "declare redirect integer attribute",
                format!("{base}declare >/dev/null -i q\nq=pkgrel=2\n"),
                "attribute",
            ),
            (
                "time redirect declare assignment",
                format!("{base}time >/dev/null declare pkgrel=2\n"),
                "declare",
            ),
            (
                "while time subscript assignment",
                format!("{base}a=(10 20 30)\nwhile time a[pkgrel=2]=99; do break; done\n"),
                "arithmetic",
            ),
            (
                "array backquote element subscript",
                format!("{base}a=([pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array spaced element subscript",
                format!("{base}a=([pkgrel[0] = 2]=99)\n"),
                "arithmetic",
            ),
            (
                "array append backquote element",
                format!("{base}a=(10 20 30)\na+=([pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array declare backquote element",
                format!("{base}declare a=([pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array local backquote element",
                format!("{base}package() {{\n  local a=([pkgrel[`echo 0`]=2]=99)\n}}\n"),
                "arithmetic",
            ),
            (
                "array tab spaced element",
                format!("{base}a=([pkgrel[0]\t=\t2]=99)\n"),
                "arithmetic",
            ),
            (
                "array newline spaced element",
                format!("{base}a=([pkgrel[0]\n=\n2]=99)\n"),
                "arithmetic",
            ),
            (
                "array spaced element value",
                format!("{base}a=([pkgrel[0]= 2]=99)\n"),
                "arithmetic",
            ),
            (
                "array spaced element brackets",
                format!("{base}a=([ pkgrel[0]=2 ]=99)\n"),
                "arithmetic",
            ),
            (
                "array backquote spaced element",
                format!("{base}a=([pkgrel[`echo 0`] = 2]=99)\n"),
                "arithmetic",
            ),
            (
                "array second backquote element",
                format!("{base}a=(1 [pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array plain then spaced element",
                format!("{base}a=(1 2 [pkgrel[0] = 2]=99)\n"),
                "arithmetic",
            ),
            (
                "array append backquote element assignment",
                format!("{base}a=([pkgrel[`echo 0`]=2]+=99)\n"),
                "arithmetic",
            ),
            (
                "array increment backquote element",
                format!("{base}a=([pkgrel[`echo 0`]++]=99)\n"),
                "arithmetic",
            ),
            (
                "array increment spaced element",
                format!("{base}a=([ pkgrel++ ]=99)\n"),
                "arithmetic",
            ),
            (
                "array typeset backquote element",
                format!("{base}typeset a=([pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array export backquote element",
                format!("{base}export a=([pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array readonly backquote element",
                format!("{base}readonly a=([pkgrel[`echo 0`]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array declare spaced element",
                format!("{base}declare a=([pkgrel[0] = 2]=99)\n"),
                "arithmetic",
            ),
            (
                "array escaped element subscript",
                format!("{base}a=([pkgrel\\[0\\]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c escaped element",
                format!("{base}a=([$'pkgrel\\[0\\]=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array single-quoted escaped element",
                format!("{base}a=(['pkgrel\\[0\\]=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array double-quoted escaped element",
                format!("{base}a=([\"pkgrel\\[0\\]=2\"]=99)\n"),
                "arithmetic",
            ),
            (
                "array continuation in element subscript",
                format!("{base}a=([pkgrel[0] \\\n = 2]=99)\n"),
                "arithmetic",
            ),
            (
                "array element after continuation",
                format!("{base}b=(x \\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array element after start continuation",
                format!("{base}b=(\\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array element after tab continuation",
                format!("{base}b=(x\t\\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array element after comment continuation",
                format!("{base}b=(x #c\n\\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array element after double continuation",
                format!("{base}b=(x \\\n\\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array element after quoted value continuation",
                format!("{base}b=('x' \\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array append element after continuation",
                format!("{base}b=(x \\\n[pkgrel=2]+=99)\n"),
                "arithmetic",
            ),
            (
                "array declare element after continuation",
                format!("{base}declare b=(x \\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array append assignment element after continuation",
                format!("{base}b=(1 2)\nb+=(x \\\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array local element after continuation",
                format!("{base}package() {{\n  local b=(x \\\n[pkgrel=2]=99)\n}}\n"),
                "arithmetic",
            ),
            (
                "array element after crlf continuation",
                format!("{base}b=(x \\\r\n[pkgrel=2]=99)\n"),
                "arithmetic",
            ),
            (
                "quoted subscript continuation joins name",
                format!("{base}a=(10 20 30)\na[\"pkg\\\nrel[0]=2\"]=99\n"),
                "arithmetic",
            ),
            (
                "arithmetic string continuation joins name",
                format!("{base}((q=\"pkg\\\nrel[0]=2\"))\n"),
                "arithmetic",
            ),
            (
                "quoted subscript continuation joins operator",
                format!("{base}a=(10 20 30)\na[\"pkgrel[0]+\\\n=2\"]=99\n"),
                "arithmetic",
            ),
            (
                "command substitution continuation joins name",
                format!("{base}a=(10 20 30)\na[$(echo \"pkg\\\nrel[0]=2\")]=99\n"),
                "arithmetic",
            ),
            (
                "backquote continuation joins name",
                format!("{base}a=(10 20 30)\na[`echo \"pkg\\\nrel[0]=2\"`]=99\n"),
                "arithmetic",
            ),
            (
                "array quoted element continuation joins name",
                format!("{base}b=([\"pkg\\\nrel[0]=2\"]=99)\n"),
                "arithmetic",
            ),
            (
                "expansion subscript continuation joins name",
                format!("{base}a=(10 20 30)\necho ${{a[\"pkg\\\nrel[0]=2\"]}}\n"),
                "arithmetic",
            ),
            (
                "declare quoted subscript continuation joins name",
                format!("{base}a=(10 20 30)\ndeclare 'a[\"pkg\\\nrel[0]=2\"]=99'\n"),
                "continuation",
            ),
            (
                "c-style for prefix continuation joins name",
                format!("{base}for ((++\"pkg\\\nrel\";0;)); do true; done\n"),
                "arithmetic",
            ),
            (
                "array ansi-c hex element",
                format!("{base}b=([$'pkgrel\\x5b0\\x5d=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c octal element",
                format!("{base}b=([$'pkgrel\\1330\\135=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c unicode element",
                format!("{base}b=([$'pkgrel\\u005b0\\u005d=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c hex name element",
                format!("{base}b=([$'\\x70kgrel[0]=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c hex operator element",
                format!("{base}b=([$'pkgrel[0]\\x3d2']=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c declare element",
                format!("{base}declare b=([$'pkgrel\\x5b0\\x5d=2']=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c append element",
                format!("{base}b=(1 2)\nb+=([$'pkgrel\\x5b0\\x5d=2']=99)\n"),
                "arithmetic",
            ),
            (
                "ansi-c command output subscript",
                format!("{base}a=(10 20 30)\na[$(echo $'pkgrel\\x5b0\\x5d=2')]=99\n"),
                "arithmetic",
            ),
            (
                "command substitution case after continuation",
                format!("{base}c=([pkgrel[$(\\\ncase x in x) echo ] >&2;; esac; echo 0)]=2]=x)\n"),
                "arithmetic",
            ),
            (
                "translated array element subscript",
                format!("{base}c=([ $\"pkgrel[0]=2\" ]=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c local element",
                format!("{base}package() {{\n  local c=([$'pkgrel\\x5b0\\x5d=2']=99)\n}}\n"),
                "arithmetic",
            ),
            (
                "assignment continuation before operator",
                format!("{base}a[pkgrel[0] \\\n = 2]=99\n"),
                "command",
            ),
            (
                "arithmetic continuation before operator",
                format!("{base}((pkgrel \\\n = 2))\n"),
                "arithmetic",
            ),
            (
                "printf subscript target",
                format!("{base}printf -v pkgrel[0] 2\n"),
                "printf",
            ),
            (
                "printf subscript assignment target",
                format!("{base}printf -v 'a[pkgrel=2]' x\n"),
                "printf",
            ),
            (
                "ansi-c read target",
                format!("{base}read -r $'pkgrel'\n"),
                "ANSI-C",
            ),
            (
                "ansi-c declare",
                format!("{base}declare $'pkgrel=2'\n"),
                "ANSI-C",
            ),
            (
                "ansi-c eval",
                format!("{base}$'eval' \"pkgrel=2\"\n"),
                "ANSI-C",
            ),
            (
                "ansi-c quote then second assignment",
                format!("{base}x=$'\\''\npkgrel=2\n"),
                "more than once",
            ),
            (
                "translated declare",
                format!("{base}declare $\"pkgrel=2\"\n"),
                "translated",
            ),
            (
                "quoted eval",
                format!("{base}'eval' \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "indirect read",
                format!("{base}r=pkgrel\nread -r $r\n"),
                "indirect",
            ),
            (
                "indirect declare",
                format!("{base}r=pkgrel\ndeclare $r\n"),
                "indirect",
            ),
            (
                "indirect declare assignment",
                format!("{base}declare \"$r=2\"\n"),
                "indirect",
            ),
            (
                "indirect unset",
                format!("{base}r=pkgrel\nunset $r\n"),
                "indirect",
            ),
            (
                "indirect expansion assignment",
                format!("{base}: ${{!r:=2}}\n"),
                "indirect",
            ),
            (
                "element expansion assignment",
                format!("{base}: ${{pkgrel[0]:=2}}\n"),
                "parameter",
            ),
            (
                "targetless nameref",
                format!("{base}r=pkgrel\ndeclare -n r\nr=2\n"),
                "nameref",
            ),
            ("getopts", format!("{base}getopts a pkgrel\n"), "getopts"),
            (
                "read array target",
                format!("{base}read -a pkgrel <<<2\n"),
                "read",
            ),
            (
                "old arithmetic expansion",
                format!("{base}x=$[pkgrel=2]\n"),
                "arithmetic",
            ),
            (
                "subscript arithmetic assignment",
                format!("{base}a[pkgrel=2]=x\n"),
                "arithmetic",
            ),
            (
                "subscript arithmetic increment",
                format!("{base}a[pkgrel++]=x\n"),
                "arithmetic",
            ),
            (
                "arithmetic for loop",
                format!("{base}for ((pkgrel=0; pkgrel<2; pkgrel++)); do :; done\n"),
                "arithmetic",
            ),
            (
                "pipe-stderr joined literal",
                "pkgname=hello\ntrue |&\npkgrel=1\narch=('x86_64')\n".to_owned(),
                "continuation",
            ),
            (
                "odd-backslash joined literal",
                "pkgname=hello\ntrue \\\\\\\npkgrel=1\narch=('x86_64')\n".to_owned(),
                "continuation",
            ),
            (
                "indirect command word",
                format!("{base}c=eval\n$c \"pkgrel=2\"\n"),
                "indirect",
            ),
            ("trap", format!("{base}trap 'pkgrel=2' DEBUG\n"), "trap"),
            ("alias", format!("{base}alias e=eval\n"), "alias"),
            ("exec", format!("{base}exec true\n"), "exec"),
            ("coproc", format!("{base}coproc true\n"), "coproc"),
            ("return in header", format!("{base}return\n"), "return"),
            ("enable", format!("{base}enable -n eval\n"), "enable"),
            (
                "unquoted heredoc expansion assignment",
                format!("{base}cat <<EOF\n${{pkgrel:=2}}\nEOF\n"),
                "parameter",
            ),
            (
                "command eval",
                format!("{base}command eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "assignment prefix eval",
                format!("{base}FOO=1 eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "assignment prefix declare",
                format!("{base}FOO=1 declare pkgrel=2\n"),
                "declare",
            ),
            (
                "negated eval",
                format!("{base}! eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "eval in command substitution",
                format!("{base}x=$(eval \"pkgrel=2\")\n"),
                "eval",
            ),
            (
                "source in package",
                format!("{base}package() {{\n  source ./other.sh\n}}\n"),
                "sourced",
            ),
            (
                "trap in package",
                format!("{base}package() {{\n  trap 'pkgrel=2' EXIT\n}}\n"),
                "trap",
            ),
            (
                "indirect command in package",
                format!("{base}package() {{\n  c=eval\n  $c \"pkgrel=2\"\n}}\n"),
                "indirect",
            ),
            (
                "ansi-c eval in package",
                format!("{base}package() {{\n  $'eval' \"pkgrel=2\"\n}}\n"),
                "ANSI-C",
            ),
            (
                "declare global in package",
                format!("{base}package() {{\n  declare -g pkgrel=2\n}}\n"),
                "declare",
            ),
            (
                "local nameref in package",
                format!("{base}package() {{\n  local -n r=pkgrel\n}}\n"),
                "nameref",
            ),
            (
                "read array cluster",
                format!("{base}read -ra pkgrel <<<2\n"),
                "read",
            ),
            (
                "read prompt target",
                format!("{base}read -p prompt pkgrel\n"),
                "read",
            ),
            (
                "mapfile origin target",
                format!("{base}mapfile -O 1 pkgrel <rel\n"),
                "mapfile",
            ),
            (
                "mapfile callback",
                format!("{base}mapfile -C callback other <rel\n"),
                "mapfile",
            ),
            ("unset quoted", format!("{base}unset 'pkgrel'\n"), "unset"),
            (
                "case body assignment",
                format!("{base}case x in x) pkgrel=2 ;; esac\n"),
                "conditional",
            ),
            (
                "while condition assignment",
                format!("{base}while pkgrel=2; do :; done\n"),
                "conditional",
            ),
            (
                "redirected assignment",
                format!("{base}pkgrel=2 >file\n"),
                "syntax",
            ),
            (
                "empty literal",
                "pkgname=hello\npkgrel=\narch=('x86_64')\n".to_owned(),
                "literal",
            ),
            ("quoted let", format!("{base}let 'pkgrel = 2'\n"), "let"),
            (
                "printf string target",
                format!("{base}printf -v \"pkgrel\" 2\n"),
                "printf",
            ),
            (
                "read concatenation target",
                format!("{base}read pkg''rel\n"),
                "read",
            ),
            (
                "declare raw string",
                format!("{base}declare 'pkgrel=2'\n"),
                "declare",
            ),
            (
                "concatenation eval",
                format!("{base}e''val \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "command source",
                format!("{base}command source ./other.sh\n"),
                "sourced",
            ),
            (
                "time negated eval",
                format!("{base}time ! eval \"pkgrel=2\"\n"),
                "eval",
            ),
            (
                "expansion subscript arithmetic",
                format!("{base}x=${{a[pkgrel=2]}}\n"),
                "arithmetic",
            ),
        ] {
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
    }

    #[test]
    fn release_stamp_refuses_arithmetic_text_positions() {
        // Copy-and-mutate over every arithmetic-evaluating
        // text position: an expansion offset or length, a
        // test `-v` operand subscript in all three
        // spellings, a quoted declaration assignment
        // subscript, and a string literal inside an
        // arithmetic context assign `pkgrel` when makepkg
        // sources the recipe, so each refuses naming the
        // position. An indirect expansion inside arithmetic
        // text and an escape-quoted `printf -v` option are
        // the same class: the text the arithmetic or the
        // builtin evaluates is not the literal the scan
        // sees.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\nx=abcdef\na=(10 20 30)\n";
        for (name, pkgbuild, shape) in [
            (
                "expansion offset",
                format!("{base}echo ${{x:pkgrel=2:1}}\n"),
                "syntax",
            ),
            (
                "expansion length",
                format!("{base}echo ${{x:1:pkgrel=2}}\n"),
                "syntax",
            ),
            (
                "array slice offset",
                format!("{base}echo ${{a[@]:pkgrel=2:1}}\n"),
                "syntax",
            ),
            (
                "expansion offset increment",
                format!("{base}echo ${{x:pkgrel++:1}}\n"),
                "syntax",
            ),
            (
                "expansion offset quoted",
                format!("{base}echo ${{x:\"pkgrel=2\":1}}\n"),
                "syntax",
            ),
            (
                "expansion offset indirect",
                format!("{base}r=y\ny='pkgrel=2'\necho ${{x:${{!r}}:1}}\n"),
                "arithmetic",
            ),
            (
                "indirect expansion offset",
                format!("{base}r=pkgrel\necho ${{!r:pkgrel=2:1}}\n"),
                "syntax",
            ),
            (
                "expansion offset parenthesised",
                format!("{base}echo ${{x:(pkgrel=2):1}}\n"),
                "arithmetic",
            ),
            (
                "expansion offset in package",
                format!("{base}package() {{\n  echo ${{x:pkgrel=2:1}}\n}}\n"),
                "syntax",
            ),
            (
                "test -v subscript",
                format!("{base}[[ -v a[pkgrel=2] ]]\n"),
                "test",
            ),
            (
                "test -v quoted subscript",
                format!("{base}[[ -v \"a[pkgrel=2]\" ]]\n"),
                "test",
            ),
            (
                "test -v increment subscript",
                format!("{base}[[ -v a[pkgrel++] ]]\n"),
                "test",
            ),
            (
                "bracket -v subscript",
                format!("{base}[ -v a[pkgrel=2] ]\n"),
                "syntax",
            ),
            (
                "test builtin -v subscript",
                format!("{base}test -v a[pkgrel=2]\n"),
                "test",
            ),
            (
                "bracket -v quoted subscript",
                format!("{base}[ -v \"a[pkgrel=2]\" ]\n"),
                "test",
            ),
            (
                "bracket negated -v subscript",
                format!("{base}[ ! -v a[pkgrel=2] ]\n"),
                "syntax",
            ),
            (
                "bracket -v combined subscript",
                format!("{base}[ -v a[pkgrel=2] -a -n x ]\n"),
                "syntax",
            ),
            (
                "bracket -v merged subscript",
                format!("{base}[ -v a'[pkgrel=2]' ]\n"),
                "test",
            ),
            (
                "command test -v subscript",
                format!("{base}command test -v a[pkgrel=2]\n"),
                "test",
            ),
            (
                "test -v indirect operand",
                format!("{base}r='a[pkgrel=2]'\n[[ -v $r ]]\n"),
                "indirect",
            ),
            (
                "bracket -v indirect operand",
                format!("{base}r='a[pkgrel=2]'\n[ -v \"$r\" ]\n"),
                "indirect",
            ),
            (
                "test -v ansi-c operand",
                format!("{base}[[ -v $'a[pkgrel=2]' ]]\n"),
                "ANSI-C",
            ),
            (
                "bracket ansi-c -v option",
                format!("{base}[ $'-v' 'a[pkgrel=2]' ]\n"),
                "syntax",
            ),
            (
                "declare quoted subscript",
                format!("{base}declare \"a[pkgrel=2]=99\"\n"),
                "arithmetic",
            ),
            (
                "typeset quoted subscript",
                format!("{base}typeset \"a[pkgrel=2]=99\"\n"),
                "arithmetic",
            ),
            (
                "local quoted subscript",
                format!("{base}package() {{\n  local \"a[pkgrel=2]=99\"\n}}\n"),
                "arithmetic",
            ),
            (
                "declare quoted subscript append",
                format!("{base}declare \"a[pkgrel=2]+=99\"\n"),
                "arithmetic",
            ),
            (
                "declare merged subscript",
                format!("{base}declare a\"[pkgrel=2]=99\"\n"),
                "arithmetic",
            ),
            (
                "declare single-quoted subscript",
                format!("{base}declare 'a[pkgrel=2]=99'\n"),
                "arithmetic",
            ),
            (
                "escaped bracket assignment subscript",
                format!("{base}a[pkgrel\\[0\\]=2]=99\n"),
                "arithmetic",
            ),
            (
                "escaped bracket append subscript",
                format!("{base}a[pkgrel\\[0\\]=2]+=99\n"),
                "arithmetic",
            ),
            (
                "escaped bracket declare subscript",
                format!("{base}declare a[pkgrel\\[0\\]=2]=99\n"),
                "arithmetic",
            ),
            (
                "escaped bracket declare quoted subscript",
                format!("{base}declare 'a[pkgrel\\[0\\]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "escaped bracket local subscript",
                format!("{base}package() {{\n  local a[pkgrel\\[0\\]=2]=99\n}}\n"),
                "arithmetic",
            ),
            (
                "escaped bracket pattern subscript",
                format!("{base}y=x\necho ${{y/${{a[pkgrel\\[0\\]=2]}}/w}}\n"),
                "arithmetic",
            ),
            (
                "escaped bracket trim subscript",
                format!("{base}y=x\necho ${{y#${{a[pkgrel\\[0\\]=2]}}}}\n"),
                "arithmetic",
            ),
            (
                "escaped bracket array element",
                format!("{base}a=([pkgrel\\[0\\]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "escaped bracket read target",
                format!("{base}read 'a[pkgrel\\[0\\]=2]' </dev/null\n"),
                "read",
            ),
            (
                "escaped bracket printf target",
                format!("{base}printf -v 'a[pkgrel\\[0\\]=2]' 99\n"),
                "printf",
            ),
            (
                "escaped bracket unset target",
                format!("{base}unset 'a[pkgrel\\[0\\]=2]'\n"),
                "unset",
            ),
            (
                "escaped bracket expansion subscript",
                format!("{base}echo ${{a[pkgrel\\[0\\]=2]}}\n"),
                "arithmetic",
            ),
            (
                "escaped bracket arithmetic command",
                format!("{base}((a[pkgrel\\[0\\]=2]=99))\n"),
                "arithmetic",
            ),
            (
                "escaped bracket arithmetic expansion",
                format!("{base}echo $((a[pkgrel\\[0\\]=2]=99))\n"),
                "arithmetic",
            ),
            (
                "escaped bracket old arithmetic",
                format!("{base}echo $[a[pkgrel\\[0\\]=2]=99]\n"),
                "arithmetic",
            ),
            (
                "escaped bracket let",
                format!("{base}let 'a[pkgrel\\[0\\]=2]=99'\n"),
                "let",
            ),
            (
                "escaped bracket test -v subscript",
                format!("{base}test -v 'a[pkgrel\\[0\\]=2]'\n"),
                "test",
            ),
            (
                "escaped bracket expansion offset",
                format!("{base}echo ${{x:(pkgrel\\[0\\]=2):1}}\n"),
                "arithmetic",
            ),
            (
                "escaped bracket expansion length",
                format!("{base}echo ${{#a[pkgrel\\[0\\]=2]}}\n"),
                "arithmetic",
            ),
            (
                "escaped bracket arithmetic string literal",
                format!("{base}((x=\"pkgrel\\[0\\]=2\"))\n"),
                "arithmetic",
            ),
            (
                "escaped bracket c-style string literal",
                format!("{base}for ((i=\"pkgrel\\[0\\]=2\"; i<3; i++)); do :; done\n"),
                "arithmetic",
            ),
            (
                "escaped bracket command substitution output",
                format!("{base}a[$(echo pkgrel\\[0\\]=2)]=99\n"),
                "arithmetic",
            ),
            (
                "escaped bracket backquote output",
                format!("{base}a[`echo pkgrel\\[0\\]=2`]=99\n"),
                "arithmetic",
            ),
            (
                "escaped bracket case pattern subscript",
                format!("{base}case x in ${{a[pkgrel\\[0\\]=2]}}) ;; esac\n"),
                "arithmetic",
            ),
            (
                "escaped bracket test pattern subscript",
                format!("{base}[[ x == ${{a[pkgrel\\[0\\]=2]}} ]]\n"),
                "arithmetic",
            ),
            (
                "escaped bracket arithmetic ternary",
                format!("{base}((x = 1 ? a[pkgrel\\[0\\]=2] : 0))\n"),
                "arithmetic",
            ),
            (
                "export quoted subscript",
                format!("{base}export \"a[pkgrel=2]=99\"\n"),
                "arithmetic",
            ),
            (
                "arithmetic string literal",
                format!("{base}((x=\"pkgrel=2\"))\n"),
                "arithmetic",
            ),
            (
                "arithmetic bare string literal",
                format!("{base}((\"pkgrel=2\"))\n"),
                "arithmetic",
            ),
            (
                "arithmetic comma string literal",
                format!("{base}((x=1, \"pkgrel=2\"))\n"),
                "arithmetic",
            ),
            (
                "arithmetic parenthesised string literal",
                format!("{base}(( (\"pkgrel=2\") ))\n"),
                "arithmetic",
            ),
            (
                "arithmetic ternary string literal",
                format!("{base}((y = 1 ? \"pkgrel=2\" : 0))\n"),
                "arithmetic",
            ),
            (
                "arithmetic expansion string literal",
                format!("{base}echo $((x=\"pkgrel=2\"))\n"),
                "arithmetic",
            ),
            (
                "c-style for string literal",
                format!("{base}for ((i=\"pkgrel=2\"; i<3; i++)); do :; done\n"),
                "arithmetic",
            ),
            (
                "old arithmetic string literal",
                format!("{base}echo $[x=\"pkgrel=2\"]\n"),
                "arithmetic",
            ),
            (
                "arithmetic subscript string literal",
                format!("{base}((x=\"a[pkgrel=2]\"))\n"),
                "arithmetic",
            ),
            (
                "arithmetic indirect string literal",
                format!("{base}r=y\ny='pkgrel=2'\n((x=\"${{!r}}\"))\n"),
                "arithmetic",
            ),
            (
                "arithmetic indirect expansion",
                format!("{base}r=y\ny='pkgrel=2'\n((x=${{!r}}))\n"),
                "arithmetic",
            ),
            (
                "subscript indirect expansion",
                format!("{base}r=y\ny='pkgrel=2'\na[${{!r}}]=99\n"),
                "arithmetic",
            ),
            (
                "printf subscript indirect expansion",
                format!("{base}r=y\ny='pkgrel=2'\nprintf -v 'a[${{!r}}]' 99\n"),
                "printf",
            ),
            (
                "unset subscript indirect expansion",
                format!("{base}r=y\ny='pkgrel=2'\nunset 'a[${{!r}}]'\n"),
                "unset",
            ),
            (
                "test arithmetic indirect operand",
                format!("{base}r=y\ny='pkgrel=2'\n[[ ${{!r}} -eq 2 ]]\n"),
                "indirect",
            ),
            (
                "test arithmetic ansi-c operand",
                format!("{base}[[ $'pkgrel=2' -eq 2 ]]\n"),
                "ANSI-C",
            ),
            (
                "printf ansi-c -v option",
                format!("{base}printf $'-v' pkgrel 2\n"),
                "printf",
            ),
            (
                "printf ansi-c escaped -v option",
                format!("{base}printf $'\\x2dv' pkgrel 2\n"),
                "printf",
            ),
            (
                "test indirect -v option",
                format!("{base}op=-v\ntest \"$op\" \"a[pkgrel=2]\"\n"),
                "test",
            ),
            (
                "indirect keys subscript",
                format!("{base}echo ${{!a[pkgrel=2]}}\n"),
                "arithmetic",
            ),
            (
                "length subscript",
                format!("{base}echo ${{#a[pkgrel=2]}}\n"),
                "arithmetic",
            ),
            (
                "arithmetic raw string literal",
                format!("{base}((x='pkgrel=2'))\n"),
                "arithmetic",
            ),
            (
                "arithmetic ansi-c string literal",
                format!("{base}((x=$'pkgrel=2'))\n"),
                "syntax",
            ),
            (
                "test arithmetic string operand",
                format!("{base}[[ \"pkgrel=2\" -eq 2 ]]\n"),
                "test",
            ),
            (
                "unset subscript assignment",
                format!("{base}unset 'a[pkgrel=2]'\n"),
                "unset",
            ),
            (
                "nameref subscript target",
                format!("{base}declare -n r='a[pkgrel=2]'\n"),
                "nameref",
            ),
            (
                "printf translated -v option",
                format!("{base}printf $\"-v\" pkgrel 2\n"),
                "printf",
            ),
            // A quoted `pkgrel` name split from its operator
            // by the closing quote is the same arithmetic
            // assignment in every arithmetic-evaluating
            // position, for every operator spelling.
            (
                "assignment subscript quote-split name",
                format!("{base}a[\"pkgrel\"=2]=99\n"),
                "arithmetic",
            ),
            (
                "assignment subscript quote-split increment",
                format!("{base}a[\"pkgrel\"++]=99\n"),
                "arithmetic",
            ),
            (
                "assignment subscript quote-split append",
                format!("{base}a[\"pkgrel\"+=2]=99\n"),
                "arithmetic",
            ),
            (
                "assignment subscript quote-split spaced",
                format!("{base}a[\"pkgrel\" = 2]=99\n"),
                "arithmetic",
            ),
            (
                "assignment subscript quote-split string plus",
                format!("{base}a[\"pkgrel\"+\"=2\"]=99\n"),
                "arithmetic",
            ),
            (
                "assignment subscript quote-split prefix",
                format!("{base}a[++\"pkgrel\"]=99\n"),
                "arithmetic",
            ),
            (
                "expansion subscript quote-split name",
                format!("{base}echo ${{a[\"pkgrel\"=2]}}\n"),
                "arithmetic",
            ),
            (
                "array element quote-split name",
                format!("{base}b=([\"pkgrel\"=2]=x)\n"),
                "arithmetic",
            ),
            (
                "declare subscript quote-split name",
                format!("{base}declare 'a[\"pkgrel\"=2]=99'\n"),
                "arithmetic",
            ),
            (
                "printf target quote-split name",
                format!("{base}printf -v 'a[\"pkgrel\"=2]' 99\n"),
                "printf",
            ),
            (
                "unset subscript quote-split name",
                format!("{base}unset 'a[\"pkgrel\"=2]'\n"),
                "unset",
            ),
            (
                "test -v subscript quote-split name",
                format!("{base}test -v 'a[\"pkgrel\"=2]'\n"),
                "test",
            ),
            (
                "test -v subscript quote-split increment",
                format!("{base}test -v 'a[\"pkgrel\"++]'\n"),
                "test",
            ),
            (
                "nameref subscript quote-split name",
                format!("{base}declare -n q='a[\"pkgrel\"=2]'\n"),
                "nameref",
            ),
            (
                "read subscript quote-split name",
                format!("{base}read 'a[\"pkgrel\"=2]'\n"),
                "read",
            ),
            (
                "let subscript quote-split name",
                format!("{base}let 'a[\"pkgrel\"=2]=99'\n"),
                "let",
            ),
            (
                "arithmetic quote-split assignment",
                format!("{base}((x=\"pkgrel\"=2))\n"),
                "arithmetic",
            ),
            (
                "arithmetic bare quote-split assignment",
                format!("{base}((\"pkgrel\"=2))\n"),
                "arithmetic",
            ),
            (
                "arithmetic expansion quote-split assignment",
                format!("{base}echo $((x=\"pkgrel\"=2))\n"),
                "arithmetic",
            ),
            (
                "arithmetic quote-split postfix",
                format!("{base}((x=\"pkgrel\"++))\n"),
                "arithmetic",
            ),
            (
                "arithmetic quote-split prefix",
                format!("{base}((x=++\"pkgrel\"))\n"),
                "arithmetic",
            ),
            (
                "arithmetic chained assignment",
                format!("{base}((x=pkgrel=2))\n"),
                "arithmetic",
            ),
            (
                "arithmetic chained append",
                format!("{base}((x=pkgrel+=2))\n"),
                "arithmetic",
            ),
            (
                "arithmetic prefix increment",
                format!("{base}((++pkgrel))\n"),
                "arithmetic",
            ),
            (
                "arithmetic quote-split prefix decrement",
                format!("{base}((x=--\"pkgrel\"))\n"),
                "arithmetic",
            ),
            // An escape-quoted word merged with adjacent
            // literal or escape parts to spell `-v` is the
            // same `printf -v` option, including an
            // attached target and an indirect part that
            // could supply the spelling. The sibling
            // merged-option positions refuse the same way.
            (
                "printf merged ansi-c dash option",
                format!("{base}printf $'-'v pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged ansi-c v option",
                format!("{base}printf -$'v' pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged empty ansi-c option",
                format!("{base}printf $''-v pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged translated dash option",
                format!("{base}printf $\"-\"v pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged ansi-c raw option",
                format!("{base}printf $'-''v' pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged ansi-c subscript target",
                format!("{base}printf $'-'v 'a[pkgrel=2]' 99\n"),
                "printf",
            ),
            (
                "printf merged ansi-c attached target",
                format!("{base}printf $'-v'pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged ansi-c indirect option",
                format!("{base}x=v\nprintf $'-'$x pkgrel 2\n"),
                "printf",
            ),
            (
                "printf merged empty ansi-c indirect option",
                format!("{base}x=-v\nprintf $''$x pkgrel 2\n"),
                "printf",
            ),
            (
                "read merged ansi-c option",
                format!("{base}read $'-'a pkgrel\n"),
                "ANSI-C",
            ),
            (
                "wait merged ansi-c option",
                format!("{base}wait $'-'p pkgrel\n"),
                "unmodelled",
            ),
            (
                "command merged ansi-c prefix",
                format!("{base}command $'-'p printf -v pkgrel 2\n"),
                "ANSI-C",
            ),
            (
                "declare merged ansi-c option",
                format!("{base}declare $'-'n r=pkgrel\n"),
                "ANSI-C",
            ),
            (
                "unset merged ansi-c option",
                format!("{base}unset $'-'v pkgrel\n"),
                "ANSI-C",
            ),
            (
                "test merged ansi-c option",
                format!("{base}test $'-'v 'a[pkgrel=2]'\n"),
                "unmodelled",
            ),
            // A nested subscript inside the assigned
            // element (`a[pkgrel[b[0]]=2]`) is the same
            // arithmetic assignment in every position
            // above, for every operator spelling: the
            // subscript scan matches the closing bracket
            // by nesting depth, so the operator after the
            // inner subscript is judged, not the first
            // closing bracket.
            (
                "declare nested subscript",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript offset",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]+1]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript parenthesised",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[(b[0])]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript increment",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]]++]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript append",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]]+=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript quote-split name",
                format!("{base}b=(0 0)\ndeclare 'a[\"pkgrel\"[b[0]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare deep nested subscript",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[c[0]]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript spaced",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[ b[0] ] = 2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript bracket quote-split",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel\"[\"b[0]\"]\"=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript operator quote-split",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]]\"=\"2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested subscript append tail",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]]=2]+=99'\n"),
                "arithmetic",
            ),
            (
                "typeset nested subscript",
                format!("{base}b=(0 0)\ntypeset 'a[pkgrel[b[0]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "local nested subscript",
                format!("{base}b=(0 0)\npackage() {{\n  local 'a[pkgrel[b[0]]=2]=99'\n}}\n"),
                "arithmetic",
            ),
            (
                "export nested subscript",
                format!("{base}b=(0 0)\nexport 'a[pkgrel[b[0]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "readonly nested subscript",
                format!("{base}b=(0 0)\nreadonly 'a[pkgrel[b[0]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "let nested subscript",
                format!("{base}b=(0 0)\nlet 'x=pkgrel[b[0]]=2'\n"),
                "let",
            ),
            (
                "let element nested subscript",
                format!("{base}b=(0 0)\nlet 'a[pkgrel[b[0]]=2]=99'\n"),
                "let",
            ),
            (
                "let nested subscript append",
                format!("{base}b=(0 0)\nlet 'x=pkgrel[b[0]]+=2'\n"),
                "let",
            ),
            (
                "let nested subscript postfix",
                format!("{base}b=(0 0)\nlet 'x=pkgrel[b[0]]++'\n"),
                "let",
            ),
            (
                "let nested subscript prefix",
                format!("{base}b=(0 0)\nlet 'x=++pkgrel[b[0]]'\n"),
                "let",
            ),
            (
                "let nested subscript chained",
                format!("{base}b=(0 0)\nlet 'x=y=pkgrel[b[0]]=2'\n"),
                "let",
            ),
            (
                "array element nested subscript",
                format!("{base}b=(0 0)\nc=([pkgrel[b[0]]=2]=x)\n"),
                "arithmetic",
            ),
            (
                "array element nested subscript append",
                format!("{base}b=(0 0)\nc=([pkgrel[b[0]]=2]+=x)\n"),
                "arithmetic",
            ),
            (
                "printf target nested subscript",
                format!("{base}b=(0 0)\nprintf -v 'a[pkgrel[b[0]]=2]' 99\n"),
                "printf",
            ),
            (
                "printf attached target nested subscript",
                format!("{base}b=(0 0)\nprintf -v'a[pkgrel[b[0]]=2]' 99\n"),
                "printf",
            ),
            (
                "unset nested subscript",
                format!("{base}b=(0 0)\nunset 'a[pkgrel[b[0]]=2]'\n"),
                "unset",
            ),
            (
                "test -v nested subscript",
                format!("{base}b=(0 0)\ntest -v 'a[pkgrel[b[0]]=2]'\n"),
                "test",
            ),
            (
                "bracket -v nested subscript",
                format!("{base}b=(0 0)\n[ -v 'a[pkgrel[b[0]]=2]' ]\n"),
                "test",
            ),
            (
                "test command -v nested subscript",
                format!("{base}b=(0 0)\n[[ -v a[pkgrel[b[0]]=2] ]]\n"),
                "test",
            ),
            (
                "test command -v quoted nested subscript",
                format!("{base}b=(0 0)\n[[ -v 'a[pkgrel[b[0]]=2]' ]]\n"),
                "test",
            ),
            (
                "test arithmetic nested subscript",
                format!("{base}b=(0 0)\n[[ pkgrel[b[0]]=2 -eq 2 ]]\n"),
                "test",
            ),
            (
                "test arithmetic element nested subscript",
                format!("{base}b=(0 0)\n[[ a[pkgrel[b[0]]=2] -eq 99 ]]\n"),
                "test",
            ),
            (
                "nameref nested subscript target",
                format!("{base}b=(0 0)\ndeclare -n q='a[pkgrel[b[0]]=2]'\nq=99\n"),
                "nameref",
            ),
            (
                "read nested subscript",
                format!("{base}b=(0 0)\nread 'a[pkgrel[b[0]]=2]' <<<99\n"),
                "read",
            ),
            (
                "getopts nested subscript target",
                format!("{base}b=(0 0)\ngetopts a 'a[pkgrel[b[0]]=2]'\n"),
                "getopts",
            ),
            (
                "mapfile nested subscript target",
                format!("{base}b=(0 0)\nmapfile 'a[pkgrel[b[0]]=2]' <<<hi\n"),
                "mapfile",
            ),
            (
                "wait nested subscript target",
                format!("{base}b=(0 0)\nwait -p 'a[pkgrel[b[0]]=2]'\n"),
                "wait",
            ),
            (
                "wait attached nested subscript target",
                format!("{base}b=(0 0)\nwait -p'a[pkgrel[b[0]]=2]'\n"),
                "wait",
            ),
            (
                "read array nested subscript target",
                format!("{base}b=(0 0)\nread -a 'a[pkgrel[b[0]]=2]' <<<hi\n"),
                "read",
            ),
            (
                "arithmetic string nested subscript",
                format!("{base}b=(0 0)\n((x=\"pkgrel[b[0]]=2\"))\n"),
                "arithmetic",
            ),
            (
                "nameref element nested subscript",
                format!("{base}b=(0 0)\ndeclare -n 'a[pkgrel[b[0]]=2]=x'\n"),
                "arithmetic",
            ),
            // An expansion pattern or trim bracket is
            // pattern text, not subscript nesting: the
            // operator after the whole subscript is the
            // one judged, in both bracket directions and
            // every position that extracts a subscript.
            // A bracket inside a command substitution or
            // a quoted pattern brace is the same class.
            (
                "declare expansion pattern close subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y/]/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion pattern open subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y/[/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "typeset expansion pattern close subscript",
                format!("{base}y=x\ntypeset 'a[pkgrel[${{y/]/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "local expansion pattern open subscript",
                format!("{base}y=x\npackage() {{\n  local 'a[pkgrel[${{y/[/z}}]=2]=99'\n}}\n"),
                "arithmetic",
            ),
            (
                "declare expansion trim close subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y#]}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion trim open subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y%[}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion replace-all pattern subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y//]/}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion extglob pattern subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y/+(])/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare deep expansion pattern subscript",
                format!("{base}y=x\nb=(0 0)\ndeclare 'a[pkgrel[b[${{y/]/z}}]]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare nested expansion subscript pattern",
                format!("{base}y=x\nb=(0 0)\ndeclare 'a[pkgrel[${{b[0]/]/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare quoted pattern brace subscript",
                format!("{base}y='}}]'\ndeclare 'a[pkgrel[${{y/\"}}]\"/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare command substitution close subscript",
                format!("{base}declare 'a[pkgrel[$(echo ] >&2; echo 0)]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare command substitution open subscript",
                format!("{base}declare 'a[pkgrel[$(echo [ >&2; echo 0)]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare backquote close subscript",
                format!("{base}declare 'a[pkgrel[`echo ] >&2; echo 0`]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare arithmetic expansion pattern subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[$(( ${{y/]/z}} ))]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "let expansion pattern close subscript",
                format!("{base}y=x\nlet 'x=pkgrel[${{y/]/z}}]=2'\n"),
                "let",
            ),
            (
                "let expansion pattern open subscript",
                format!("{base}y=x\nlet 'x=pkgrel[${{y/[/z}}]=2'\n"),
                "let",
            ),
            (
                "test -v expansion pattern close subscript",
                format!("{base}y=x\ntest -v 'a[pkgrel[${{y/]/z}}]=2]'\n"),
                "test",
            ),
            (
                "test -v expansion pattern open subscript",
                format!("{base}y=x\ntest -v 'a[pkgrel[${{y/[/z}}]=2]'\n"),
                "test",
            ),
            (
                "test command -v expansion pattern close subscript",
                format!("{base}y=x\n[[ -v 'a[pkgrel[${{y/]/z}}]=2]' ]]\n"),
                "test",
            ),
            (
                "test command -v expansion pattern open subscript",
                format!("{base}y=x\n[[ -v 'a[pkgrel[${{y/[/z}}]=2]' ]]\n"),
                "test",
            ),
            (
                "array element expansion pattern open subscript",
                format!("{base}y=x\nc=([pkgrel[${{y/[/z}}]=2]=x)\n"),
                "arithmetic",
            ),
            (
                "array element expansion pattern close subscript",
                format!("{base}y=x\nc=([pkgrel[${{y/]/z}}]=2]=x)\n"),
                "syntax",
            ),
            (
                "expansion subscript pattern open",
                format!("{base}y=x\nz=${{a[pkgrel[${{y/[/z}}]=2]}}\n"),
                "arithmetic",
            ),
            (
                "expansion subscript pattern close",
                format!("{base}y=x\nz=${{a[pkgrel[${{y/]/z}}]=2]}}\n"),
                "syntax",
            ),
            (
                "test arithmetic expansion pattern close subscript",
                format!("{base}y=x\n[[ pkgrel[${{y/]/z}}]=2 -eq 2 ]]\n"),
                "syntax",
            ),
            (
                "test arithmetic expansion pattern open subscript",
                format!("{base}y=x\n[[ pkgrel[${{y/[/z}}]=2 -eq 2 ]]\n"),
                "test",
            ),
            (
                "test arithmetic element expansion pattern open subscript",
                format!("{base}y=x\n[[ a[pkgrel[${{y/[/z}}]=2] -eq 99 ]]\n"),
                "test",
            ),
            (
                "printf target expansion pattern close subscript",
                format!("{base}y=x\nprintf -v 'a[pkgrel[${{y/]/z}}]=2]' 99\n"),
                "printf",
            ),
            (
                "printf target expansion pattern open subscript",
                format!("{base}y=x\nprintf -v 'a[pkgrel[${{y/[/z}}]=2]' 99\n"),
                "printf",
            ),
            (
                "unset expansion pattern close subscript",
                format!("{base}y=x\nunset 'a[pkgrel[${{y/]/z}}]=2]'\n"),
                "unset",
            ),
            (
                "nameref expansion pattern close subscript",
                format!("{base}y=x\ndeclare -n q='a[pkgrel[${{y/]/z}}]=2]'\nq=99\n"),
                "nameref",
            ),
            (
                "read expansion pattern close subscript",
                format!("{base}y=x\nread 'a[pkgrel[${{y/]/z}}]=2]' <<<99\n"),
                "read",
            ),
            (
                "getopts expansion pattern close subscript",
                format!("{base}y=x\ngetopts a 'a[pkgrel[${{y/]/z}}]=2]'\n"),
                "getopts",
            ),
            (
                "mapfile expansion pattern close subscript",
                format!("{base}y=x\nmapfile 'a[pkgrel[${{y/]/z}}]=2]' <<<hi\n"),
                "mapfile",
            ),
            (
                "wait expansion pattern close subscript",
                format!("{base}y=x\nwait -p 'a[pkgrel[${{y/]/z}}]=2]'\n"),
                "wait",
            ),
            (
                "time expansion pattern subscript",
                format!("{base}y=x\ntime pkgrel[${{y/]/z}}]=2\n"),
                "syntax",
            ),
            (
                "arithmetic string expansion pattern subscript",
                format!("{base}y=x\n((x=\"pkgrel[${{y/]/z}}]=2\"))\n"),
                "syntax",
            ),
            (
                "declare expansion default indirect subscript",
                format!("{base}r=y\ny=0\ndeclare 'a[${{z:-${{!r}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion replace-all open pattern subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y//[/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion long trim close subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y##]}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion long trim open subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y%%[}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion pattern increment subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y/]/z}}]++]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion pattern prefix subscript",
                format!("{base}y=x\ndeclare 'a[++pkgrel[${{y/]/z}}]]=99'\n"),
                "arithmetic",
            ),
            (
                "declare quote-split name pattern subscript",
                format!("{base}y=x\ndeclare 'a[pkg\"rel\"[${{y/]/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare command substitution quoted bracket subscript",
                format!("{base}declare 'a[pkgrel[$(echo \") [\" >&2; echo 0)]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion pattern command brace subscript",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y/$(echo }})/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion replacement assignment subscript",
                format!("{base}y=x\ndeclare 'a[${{y/x/pkgrel=2}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare expansion default assignment subscript",
                format!("{base}declare 'a[${{y:-pkgrel=2}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare command substitution assignment subscript",
                format!("{base}declare 'a[$(echo pkgrel=2)]=99'\n"),
                "arithmetic",
            ),
            (
                "declare old arithmetic assignment subscript",
                format!("{base}declare 'a[$[pkgrel=2]]=99'\n"),
                "arithmetic",
            ),
            (
                "declare arithmetic expansion pattern assignment subscript",
                format!("{base}y=x\ndeclare 'a[$((pkgrel[${{y/[/z}}]=2))]=99'\n"),
                "arithmetic",
            ),
            (
                "arithmetic command expansion pattern subscript",
                format!("{base}y=x\n((pkgrel[${{y/[/z}}]=2))\n"),
                "arithmetic",
            ),
            (
                "test command -v unquoted expansion pattern subscript",
                format!("{base}y=x\n[[ -v a[pkgrel[${{y/[/z}}]=2] ]]\n"),
                "test",
            ),
            (
                "export expansion pattern subscript",
                format!("{base}y=x\nexport 'a[pkgrel[${{y/]/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "readonly expansion pattern subscript",
                format!("{base}y=x\nreadonly 'a[pkgrel[${{y/]/z}}]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "test arithmetic expansion default operand",
                format!("{base}[[ ${{y:-pkgrel=2}} -eq 2 ]]\n"),
                "test",
            ),
            // A nested expansion inside pattern, trim, or
            // case-modification text is evaluated to build
            // the pattern: only the pattern literal assigns
            // nothing, and a direct assignment in a nested
            // subscript, offset, or arithmetic expansion
            // there assigns in every position, judged
            // arithmetic text and plain word alike.
            (
                "declare pattern nested subscript",
                format!("{base}declare 'a[${{x/${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare replace-all pattern nested subscript",
                format!("{base}declare 'a[${{x//${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare anchored pattern nested subscript",
                format!("{base}declare 'a[${{x/#${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare anchored end pattern nested subscript",
                format!("{base}declare 'a[${{x/%${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare trim nested subscript",
                format!("{base}declare 'a[${{x#${{a[pkgrel=2]}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare long trim nested subscript",
                format!("{base}declare 'a[${{x##${{a[pkgrel=2]}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare end trim nested subscript",
                format!("{base}declare 'a[${{x%${{a[pkgrel=2]}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare long end trim nested subscript",
                format!("{base}declare 'a[${{x%%${{a[pkgrel=2]}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare case-mod nested arithmetic",
                format!("{base}declare 'a[${{x^$((pkgrel=2))}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare case-mod all nested subscript",
                format!("{base}declare 'a[${{x^^${{a[pkgrel=2]}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare lower case-mod nested subscript",
                format!("{base}declare 'a[${{x,${{a[pkgrel=2]}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare lower case-mod all nested arithmetic",
                format!("{base}declare 'a[${{x,,$((pkgrel=2))}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested arithmetic",
                format!("{base}declare 'a[${{x/$((pkgrel=2))/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested old arithmetic",
                format!("{base}declare 'a[${{x/$[pkgrel=2]/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested offset",
                format!("{base}z=xyz\ndeclare 'a[${{x/${{z:pkgrel=2:1}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested length subscript",
                format!("{base}declare 'a[${{x/${{#a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested indirect subscript",
                format!("{base}r=a\ndeclare 'a[${{x/${{!r[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern extglob nested subscript",
                format!("{base}declare 'a[${{x/+(${{a[pkgrel=2]}})/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern bracket nested subscript",
                format!("{base}declare 'a[${{x/[${{a[pkgrel=2]}}]/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern quoted nested subscript",
                format!("{base}declare 'a[${{x/\"${{a[pkgrel=2]}}\"/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested assign expansion",
                format!("{base}declare 'a[${{x/${{pkgrel:=2}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested indirect assign expansion",
                format!("{base}r=pkgrel\ndeclare 'a[${{x/${{!r:=2}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare replacement nested pattern subscript",
                format!("{base}z=x\ndeclare 'a[${{x/x/${{z/${{a[pkgrel=2]}}/w}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare default nested pattern subscript",
                format!("{base}declare 'a[${{q:-${{x/${{a[pkgrel=2]}}/w}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare alternate nested pattern subscript",
                format!("{base}q=1\ndeclare 'a[${{q:+${{x/${{a[pkgrel=2]}}/w}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare error nested pattern subscript",
                format!("{base}declare 'a[${{q:?${{x/${{a[pkgrel=2]}}/w}}}}]=99'\n"),
                "arithmetic",
            ),
            (
                "let pattern nested subscript",
                format!("{base}let 'z=a[${{x/${{a[pkgrel=2]}}/w}}]'\n"),
                "let",
            ),
            (
                "test -v pattern nested subscript",
                format!("{base}test -v 'a[${{x/${{a[pkgrel=2]}}/w}}]'\n"),
                "test",
            ),
            (
                "test command -v pattern nested subscript",
                format!("{base}[[ -v 'a[${{x/${{a[pkgrel=2]}}/w}}]' ]]\n"),
                "test",
            ),
            (
                "printf pattern nested subscript",
                format!("{base}printf -v 'a[${{x/${{a[pkgrel=2]}}/w}}]' 99\n"),
                "printf",
            ),
            (
                "array element pattern nested subscript",
                format!("{base}c=([${{x/${{a[pkgrel=2]}}/w}}]=x)\n"),
                "arithmetic",
            ),
            (
                "expansion subscript pattern nested subscript",
                format!("{base}z=${{a[${{x/${{a[pkgrel=2]}}/w}}]}}\n"),
                "arithmetic",
            ),
            (
                "test arithmetic pattern nested subscript",
                format!("{base}[[ a[${{x/${{a[pkgrel=2]}}/w}}] -eq 99 ]]\n"),
                "test",
            ),
            (
                "unquoted declare pattern nested subscript",
                format!("{base}declare a[${{x/${{a[pkgrel=2]}}/w}}]=99\n"),
                "arithmetic",
            ),
            (
                "echo pattern nested subscript",
                format!("{base}echo ${{x/${{a[pkgrel=2]}}/w}}\n"),
                "arithmetic",
            ),
            (
                "echo trim nested subscript",
                format!("{base}echo ${{x#${{a[pkgrel=2]}}}}\n"),
                "arithmetic",
            ),
            (
                "echo case-mod nested arithmetic",
                format!("{base}echo ${{x^$((pkgrel=2))}}\n"),
                "arithmetic",
            ),
            (
                "assignment pattern nested subscript",
                format!("{base}z=${{x/${{a[pkgrel=2]}}/w}}\n"),
                "arithmetic",
            ),
            (
                "array value pattern nested subscript",
                format!("{base}c=(${{x/${{a[pkgrel=2]}}/w}})\n"),
                "arithmetic",
            ),
            (
                "test equality pattern nested subscript",
                format!("{base}[[ ${{x/${{a[pkgrel=2]}}/w}} == x ]]\n"),
                "arithmetic",
            ),
            (
                "double-quoted pattern nested subscript",
                format!("{base}echo \"${{x/${{a[pkgrel=2]}}/w}}\"\n"),
                "arithmetic",
            ),
            (
                "case subject pattern nested subscript",
                format!("{base}case ${{x/${{a[pkgrel=2]}}/w}} in x) echo hi;; esac\n"),
                "arithmetic",
            ),
            (
                "regex pattern nested subscript",
                format!("{base}[[ x =~ ${{x/${{a[pkgrel=2]}}/w}} ]]\n"),
                "arithmetic",
            ),
            (
                "offset pattern nested subscript",
                format!("{base}echo ${{x:${{x/${{a[pkgrel=2]}}/w}}:1}}\n"),
                "arithmetic",
            ),
            (
                "alternate nested subscript",
                format!("{base}q=1\necho ${{q:+${{a[pkgrel=2]}}}}\n"),
                "arithmetic",
            ),
            (
                "error nested pattern subscript",
                format!("{base}echo ${{q:?${{x/${{a[pkgrel=2]}}/w}}}}\n"),
                "arithmetic",
            ),
            // A comment, heredoc, or case construct inside a
            // command substitution in judged arithmetic text
            // is outside the span lexer's bound: a parenthesis
            // or bracket there is not the span's own nesting,
            // so the subscript extraction cannot be matched
            // exactly and the shape refuses instead of
            // guessing. The same constructs in a plain
            // command substitution are the parser's nodes and
            // stay modelled below.
            (
                "declare comment command substitution subscript",
                format!("{base}declare 'a[pkgrel[$(echo 0 #)\necho [ >&2)]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "array comment command substitution subscript",
                format!("{base}c=([pkgrel[$(echo 0 #)\necho [ >&2)]=2]=x)\n"),
                "arithmetic",
            ),
            (
                "array case command substitution subscript",
                format!("{base}c=([pkgrel[$(case x in x) echo ] >&2;; esac; echo 0)]=2]=x)\n"),
                "arithmetic",
            ),
            (
                "declare comment command substitution read",
                format!("{base}declare 'a[$(echo 0 # comment ] )\n)]=99'\n"),
                "arithmetic",
            ),
            (
                "array case command substitution read",
                format!("{base}c=([$(case x in x) echo 0;; *) echo 1;; esac)]=x)\n"),
                "arithmetic",
            ),
            (
                "array heredoc command substitution read",
                format!("{base}c=([$(cat <<EOF\n0\nEOF\n)]=x)\n"),
                "arithmetic",
            ),
            (
                "declare pattern case command substitution",
                format!("{base}declare 'a[${{x/$(case x in x) echo x;; esac)/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "echo pattern case command substitution",
                format!("{base}echo ${{x/$(case x in x) echo x;; esac)/w}}\n"),
                "syntax",
            ),
            (
                "echo trim comment command substitution",
                format!("{base}echo ${{x#$(echo x # hi\n)}}\n"),
                "pattern",
            ),
            (
                "case pattern word nested subscript",
                format!("{base}case x in ${{x/${{a[pkgrel=2]}}/w}}) echo hi;; esac\n"),
                "arithmetic",
            ),
            (
                "extglob argument pattern nested subscript",
                format!("{base}echo +(${{x/${{a[pkgrel=2]}}/w}})\n"),
                "syntax",
            ),
            (
                "brace argument pattern nested subscript",
                format!("{base}echo {{a,${{x/${{a[pkgrel=2]}}/w}}}}\n"),
                "arithmetic",
            ),
            (
                "test extglob pattern nested subscript",
                format!("{base}[[ x == +(${{x/${{a[pkgrel=2]}}/w}}) ]]\n"),
                "arithmetic",
            ),
            (
                "for list pattern nested subscript",
                format!("{base}for i in ${{x/${{a[pkgrel=2]}}/w}}; do echo $i; done\n"),
                "arithmetic",
            ),
            (
                "arithmetic command pattern nested subscript",
                format!("{base}((z=${{x/${{a[pkgrel=2]}}/w}}))\n"),
                "arithmetic",
            ),
            (
                "typeset pattern nested subscript",
                format!("{base}typeset 'a[${{x/${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "local pattern nested subscript",
                format!("{base}package() {{\n  local 'a[${{x/${{a[pkgrel=2]}}/w}}]=99'\n}}\n"),
                "arithmetic",
            ),
            (
                "export pattern nested subscript",
                format!("{base}export 'a[${{x/${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "readonly pattern nested subscript",
                format!("{base}readonly 'a[${{x/${{a[pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "unset pattern nested subscript",
                format!("{base}unset 'a[${{x/${{a[pkgrel=2]}}/w}}]'\n"),
                "unset",
            ),
            (
                "read pattern nested subscript",
                format!("{base}read 'a[${{x/${{a[pkgrel=2]}}/w}}]' <<<99\n"),
                "read",
            ),
            (
                "wait pattern nested subscript",
                format!("{base}wait -p 'a[${{x/${{a[pkgrel=2]}}/w}}]'\n"),
                "wait",
            ),
            (
                "nameref pattern nested subscript",
                format!("{base}declare -n q='a[${{x/${{a[pkgrel=2]}}/w}}]'\n"),
                "nameref",
            ),
            (
                "declare pattern nested increment",
                format!("{base}declare 'a[${{x/${{a[pkgrel++]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested prefix increment",
                format!("{base}declare 'a[${{x/${{a[++pkgrel]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested compound assign",
                format!("{base}declare 'a[${{x/${{a[pkgrel+=1]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested chained assign",
                format!("{base}declare 'a[${{x/${{a[z=pkgrel=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested element assign",
                format!("{base}declare 'a[${{x/${{a[pkgrel[0]=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "declare pattern nested quote-split assign",
                format!("{base}declare 'a[${{x/${{a[pkg\"rel\"=2]}}/w}}]=99'\n"),
                "arithmetic",
            ),
            (
                "let comment command substitution subscript",
                format!("{base}let 'z=a[pkgrel[$(echo 0 #)\necho [ >&2)]=2]'\n"),
                "let",
            ),
            (
                "test -v comment command substitution subscript",
                format!("{base}test -v 'a[pkgrel[$(echo 0 #)\necho [ >&2)]=2]'\n"),
                "test",
            ),
            (
                "printf case command substitution subscript",
                format!(
                    "{base}printf -v 'a[pkgrel[$(case x in x) echo ] >&2;; esac; echo 0)]=2]' 99\n"
                ),
                "printf",
            ),
            (
                "expansion subscript comment command substitution",
                format!("{base}z=${{a[pkgrel[$(echo 0 #)\necho [ >&2)]=2]}}\n"),
                "arithmetic",
            ),
            (
                "test arithmetic comment command substitution operand",
                format!("{base}[[ a[pkgrel[$(echo 0 #)\necho [ >&2)]=2] -eq 99 ]]\n"),
                "test",
            ),
            (
                "declare backquote comment subscript",
                format!("{base}declare 'a[pkgrel[`echo 0 #)\necho [ >&2`]=2]=99'\n"),
                "arithmetic",
            ),
            (
                "declare heredoc tab-strip command substitution read",
                format!("{base}declare 'a[$(cat <<-EOF\n\t0\n\tEOF\n)]=99'\n"),
                "arithmetic",
            ),
            (
                "declare heredoc quoted command substitution read",
                format!("{base}declare 'a[$(cat <<'EOF'\n0\nEOF\n)]=99'\n"),
                "arithmetic",
            ),
            // A heredoc delimiter may start with a digit or
            // punctuation (`<<123`, `<<+EOF`, `<<.EOF`,
            // `<<:EOF`, `<<$EOF`, `<<=EOF`, `<<-123`): the
            // operator refuses whatever delimiter word
            // follows it, in every judged position, because
            // the subscript text the scan judges is
            // truncated at the heredoc and the operator
            // after its terminator would never be judged.
            (
                "assign heredoc digit delimiter subscript",
                format!("{base}y=hello\na[pkgrel[$(cat <<123 >&2\n]\n123\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc plus delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<+EOF >&2\n]\n+EOF\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc dot delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<.EOF >&2\n]\n.EOF\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc colon delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<:EOF >&2\n]\n:EOF\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc dollar delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<$EOF >&2\n]\n$EOF\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc percent delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<%EOF >&2\n]\n%EOF\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc tab-strip digit delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<-123 >&2\n]\n123\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc spaced digit delimiter subscript",
                format!("{base}a[pkgrel[$(cat << 123 >&2\n]\n123\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign heredoc quoted digit delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<'123' >&2\n]\n123\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "declare unquoted heredoc digit delimiter subscript",
                format!("{base}declare a[pkgrel[$(cat <<123 >&2\n]\n123\necho 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "append heredoc digit delimiter subscript",
                format!("{base}a[pkgrel[$(cat <<123 >&2\n]\n123\necho 0)]=2]+=99\n"),
                "arithmetic",
            ),
            (
                "local heredoc digit delimiter subscript",
                format!(
                    "{base}package() {{\n  local a[pkgrel[$(cat <<123 >&2\n]\n123\necho 0)]=2]=99\n}}\n"
                ),
                "arithmetic",
            ),
            (
                "pattern heredoc digit delimiter subscript",
                format!(
                    "{base}y=hello\na[pkgrel[${{y/$(cat <<123 >&2\n]\n123\necho z)/w}}]=2]=99\n"
                ),
                "arithmetic",
            ),
            (
                "declare heredoc digit delimiter read",
                format!("{base}declare 'a[$(cat <<123\n0\n123\n)]=99'\n"),
                "arithmetic",
            ),
            (
                "declare heredoc equals delimiter read",
                format!("{base}declare 'a[$(cat <<=EOF\n0\n=EOF\n)]=99'\n"),
                "arithmetic",
            ),
            (
                "array heredoc digit delimiter read",
                format!("{base}c=([$(cat <<123\n0\n123\n)]=x)\n"),
                "arithmetic",
            ),
            (
                "declare double-quoted heredoc digit delimiter read",
                format!("{base}declare 'a[$(echo \"$(cat <<123\n0\n123\n)\" >&2; echo 0)]=99'\n"),
                "arithmetic",
            ),
            (
                "arithmetic expansion heredoc digit delimiter read",
                format!("{base}echo $(( $(cat <<123\n1\n123\n) + 1 ))\n"),
                "arithmetic",
            ),
            (
                "echo trim heredoc digit delimiter read",
                format!("{base}echo ${{x#$(cat <<123\nx\n123\n)}}\n"),
                "pattern",
            ),
            (
                "declare herestring beside heredoc read",
                format!("{base}declare 'a[$(cat <<<x<<123 >&2\n]\n123\necho 0)]=99'\n"),
                "arithmetic",
            ),
            // A nested subscript assignment in a plain,
            // append, or unquoted declaration assignment
            // assigns `pkgrel` when makepkg sources the
            // recipe, whatever spelling the nested index
            // carries: the full subscript text is judged,
            // not the parser's truncated index node, so a
            // herestring-bearing command substitution there
            // is judged on the operator after the nested
            // subscript the same way the quoted form is.
            (
                "assign herestring nested subscript",
                format!("{base}a[pkgrel[$(cat <<<x >&2; echo 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign command substitution nested subscript",
                format!("{base}a[pkgrel[$(echo 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign expansion nested subscript",
                format!("{base}y=0\na[pkgrel[${{y}}]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign arithmetic expansion nested subscript",
                format!("{base}a[pkgrel[$((0))]=2]=99\n"),
                "arithmetic",
            ),
            (
                "assign literal nested subscript",
                format!("{base}a[pkgrel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "append herestring nested subscript",
                format!("{base}a[pkgrel[$(cat <<<x >&2; echo 0)]=2]+=99\n"),
                "arithmetic",
            ),
            (
                "declare unquoted herestring nested subscript",
                format!("{base}declare a[pkgrel[$(cat <<<x >&2; echo 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "typeset unquoted herestring nested subscript",
                format!("{base}typeset a[pkgrel[$(cat <<<x >&2; echo 0)]=2]=99\n"),
                "arithmetic",
            ),
            (
                "local unquoted herestring nested subscript",
                format!(
                    "{base}package() {{\n  local a[pkgrel[$(cat <<<x >&2; echo 0)]=2]=99\n}}\n"
                ),
                "arithmetic",
            ),
            (
                "pattern herestring nested subscript",
                format!("{base}y=x\na[pkgrel[${{y/$(cat <<<x >&2; echo z)/w}}]=2]=99\n"),
                "arithmetic",
            ),
            // An indirect form bash rejects outright is not
            // a modelled pattern read: the parser surfaces
            // no node for it inside a pattern part, so the
            // nested judgement refuses it there. The valid
            // indirect-prefix and special-name reads stay
            // modelled below.
            (
                "echo pattern indirect transformation star",
                format!("{base}pre_a=1\necho ${{x/${{!pre@*}}/w}}\n"),
                "pattern",
            ),
            (
                "echo pattern indirect length prefix",
                format!("{base}pre_a=1\necho ${{x/${{!#pre*}}/w}}\n"),
                "pattern",
            ),
            // A shift spelled at shell level inside such a
            // command substitution, outside a skipped
            // arithmetic span or command, is heredoc-shaped
            // to the scan and refuses the same way; the
            // plain forms outside judged text stay modelled
            // below.
            (
                "declare command substitution subscript shift read",
                format!("{base}declare 'a[$(b[1<<2]=9; echo 0)]=99'\n"),
                "arithmetic",
            ),
            (
                "declare command substitution for shift read",
                format!(
                    "{base}declare 'a[$(for ((i=1;i<<2<8;i++)); do echo $i >&2; done; echo 0)]=99'\n"
                ),
                "arithmetic",
            ),
            // An indirect-prefix read in judged arithmetic
            // text is an indirect expansion there and
            // refuses, and a word operator after the prefix
            // form is not the modelled read.
            (
                "declare indirect prefix arithmetic",
                format!("{base}pre_a=1\ndeclare 'a[${{!pre*}}]=99'\n"),
                "arithmetic",
            ),
            (
                "echo pattern indirect prefix assign",
                format!("{base}pre_a=1\necho ${{x/${{!pre*:=2}}/w}}\n"),
                "pattern",
            ),
            (
                "echo pattern indirect prefix doubled",
                format!("{base}pre_a=1\necho ${{x/${{!pre**}}/w}}\n"),
                "pattern",
            ),
            (
                "arithmetic expansion comment command substitution",
                format!("{base}echo $(( $(echo 1 # hi\n) + 1 ))\n"),
                "arithmetic",
            ),
            (
                "arithmetic expansion command substitution output",
                format!("{base}echo $(( $(echo pkgrel=2) ))\n"),
                "arithmetic",
            ),
            (
                "arithmetic command command substitution output",
                format!("{base}(( $(echo pkgrel=2) ))\n"),
                "arithmetic",
            ),
        ] {
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
    }

    #[test]
    fn release_stamp_refuses_default_fragment_concatenation() {
        // Copy-and-mutate over the fragment-concatenation
        // class in judged arithmetic text: a literal
        // default, alternate, or assign-default word
        // concatenated with the rest of the name or the
        // operator (`${z:-pkg}rel[0]=2`) assigns `pkgrel`
        // when makepkg sources the recipe, in every
        // judged position, and the literal fragment is
        // neither a carried value nor computed output, so
        // it is outside the named residual. Quoted,
        // ANSI-C, translated, escaped, and nested literal
        // fragments in the word, an escaped name fragment
        // in a word-expansion position, and a default
        // fragment spelled inside a quoted, ANSI-C, or
        // command-substitution part of the judged text
        // are the same class. A literal read and the
        // carried or computed fragments stay modelled
        // under the stated bound.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\na=(10 20 30)\n";
        for (name, pkgbuild, shape) in [
            (
                "array default fragment",
                format!("{base}b=([${{z:-pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array default no-colon fragment",
                format!("{base}b=([${{z-pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array assign-default fragment",
                format!("{base}b=([${{z:=pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array assign-default no-colon fragment",
                format!("{base}b=([${{z=pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array whole-name default",
                format!("{base}b=([${{z:-pkgrel}}[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array whole-subscript default",
                format!("{base}b=([${{z:-pkgrel[0]}}=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array quoted default fragment",
                format!("{base}b=([${{z:-'pkg'}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array double-quoted default fragment",
                format!("{base}b=([${{z:-\"pkg\"}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c default fragment",
                format!("{base}b=([${{z:-$'pkg'}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c hex default fragment",
                format!("{base}b=([${{z:-$'\\x70kg'}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array quoted fragment in default word",
                format!("{base}b=([${{z:-'p'kg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array ansi-c fragment in default word",
                format!("{base}b=([${{z:-p$'k'g}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array alternate fragment",
                format!("{base}z=1\nb=([${{z:+pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "array alternate no-colon fragment",
                format!("{base}z=1\nb=([${{z+pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "assignment subscript default fragment",
                format!("{base}a[${{z:-pkg}}rel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "declare array default fragment",
                format!("{base}declare b=([${{z:-pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "append array default fragment",
                format!("{base}b=(1)\nb+=([${{z:-pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "local array default fragment",
                format!("{base}package() {{\n  local b=([${{z:-pkg}}rel[0]=2]=99)\n}}\n"),
                "arithmetic",
            ),
            (
                "declare merged default fragment",
                format!("{base}declare a[${{z:-pkg}}rel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "expansion subscript default fragment",
                format!("{base}echo ${{a[${{z:-pkg}}rel[0]=2]}}\n"),
                "arithmetic",
            ),
            (
                "test -v single-quoted default fragment",
                format!("{base}test -v 'a[${{z:-pkg}}rel[0]=2]'\n"),
                "test",
            ),
            (
                "test comparison default fragment",
                format!("{base}[[ ${{z:-pkg}}rel=2 -eq 2 ]]\n"),
                "test",
            ),
            (
                "time assignment default fragment",
                format!("{base}time a[${{z:-pkg}}rel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "time redirect assignment default fragment",
                format!("{base}time >/dev/null a[${{z:-pkg}}rel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "pattern nested default fragment",
                format!("{base}y=x\necho ${{y/${{a[${{z:-pkg}}rel[0]=2]}}/w}}\n"),
                "arithmetic",
            ),
            (
                "arithmetic string default fragment",
                format!("{base}((q=\"${{z:-pkg}}rel[0]=2\"))\n"),
                "arithmetic",
            ),
            (
                "redirect destination default fragment",
                format!("{base}true >${{a[${{z:-pkg}}rel[0]=2]}}\n"),
                "arithmetic",
            ),
            (
                "function redirect default fragment",
                format!("{base}package() {{ true; }} >${{a[${{z:-pkg}}rel[0]=2]}}\n"),
                "arithmetic",
            ),
            (
                "array element after continuation default fragment",
                format!("{base}b=(x \\\n[${{z:-pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "prefix default fragment",
                format!("{base}b=([pkg${{z:-rel}}[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "operator default fragment",
                format!("{base}b=([pkgrel${{z:-=2}}]=99)\n"),
                "arithmetic",
            ),
            (
                "multiple default fragments",
                format!("{base}b=([${{z:-p}}${{w:-kg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "nested default fragment",
                format!("{base}b=([${{z:-${{w:-pkg}}}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "escaped default fragment",
                format!("{base}b=([${{z:-p\\kg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "translated default fragment",
                format!("{base}a[${{z:-$\"pkg\"}}rel[0]=2]=99\n"),
                "syntax",
            ),
            (
                "ansi-c containing default fragment",
                format!("{base}b=([$'${{z:-pkg}}rel[0]=2']=99)\n"),
                "arithmetic",
            ),
            (
                "single-quoted containing default fragment",
                format!("{base}b=(['${{z:-pkg}}rel[0]=2']=99)\n"),
                "arithmetic",
            ),
            (
                "command substitution echo default fragment",
                format!("{base}b=([$(echo ${{z:-pkg}}rel[0]=2)]=99)\n"),
                "arithmetic",
            ),
            (
                "escaped dollar default fragment",
                format!("{base}b=([\\${{z:-pkg}}rel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "escaped name fragment in array",
                format!("{base}b=([p\\kgrel[0]=2]=99)\n"),
                "arithmetic",
            ),
            (
                "escaped name fragment in declare merged",
                format!("{base}declare a[p\\kgrel[0]=2]=99\n"),
                "arithmetic",
            ),
            (
                "escaped operator fragment in array",
                format!("{base}b=([pkgrel[0]\\=2]=99)\n"),
                "arithmetic",
            ),
            (
                "printf -v single-quoted default fragment",
                format!("{base}printf -v 'a[${{z:-pkg}}rel[0]=2]' x\n"),
                "printf",
            ),
            (
                "unset single-quoted default fragment",
                format!("{base}unset 'a[${{z:-pkg}}rel[0]=2]'\n"),
                "unset",
            ),
            (
                "let double-quoted default fragment",
                format!("{base}let \"${{z:-pkg}}rel[0]=2\"\n"),
                "let",
            ),
            (
                "read default fragment target",
                format!("{base}read -r ${{z:-pkg}}rel <<<2\n"),
                "read",
            ),
            (
                "brace printf -v target",
                format!("{base}printf -v a[{{pkg,}}rel[0]=2] x\n"),
                "printf",
            ),
            (
                "escaped printf -v target",
                format!("{base}printf -v a[p\\kgrel[0]=2] x\n"),
                "printf",
            ),
        ] {
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
        for (name, pkgbuild) in [
            (
                "default numeric read",
                format!("{base}b=([${{z:-0}}]=99)\n"),
            ),
            (
                "default fragment read",
                format!("{base}b=([${{z:-pkg}}rel]=99)\n"),
            ),
            (
                "default fragment argument",
                format!("{base}echo ${{z:-pkg}}rel\n"),
            ),
            (
                "default numeric comparison read",
                format!("{base}[[ ${{z:-0}} -eq 0 ]]\n"),
            ),
            (
                "carried offset fragment",
                format!("{base}w=pkgx\nb=([${{w:0:3}}rel[0]=2]=99)\n"),
            ),
            (
                "carried case-modification fragment",
                format!("{base}w=PKG\nb=([${{w,,}}rel[0]=2]=99)\n"),
            ),
            (
                "carried pattern fragment",
                format!("{base}w=pxg\nb=([${{w/x/k}}rel[0]=2]=99)\n"),
            ),
            (
                "carried replacement fragment",
                format!("{base}y=x\nb=([${{y/x/pkg}}rel[0]=2]=99)\n"),
            ),
            (
                "carried trim fragment",
                format!("{base}w=xpkg\nb=([${{w#x}}rel[0]=2]=99)\n"),
            ),
            (
                "carried error-word fragment",
                format!("{base}z=pkg\nb=([${{z:?x}}rel[0]=2]=99)\n"),
            ),
            (
                "computed command fragment",
                format!("{base}b=([$(echo p)kgrel[0]=2]=99)\n"),
            ),
            (
                "carried default word",
                format!("{base}w=pkg\nb=([${{z:-$w}}rel[0]=2]=99)\n"),
            ),
            (
                "computed default word",
                format!("{base}b=([${{z:-$(echo pkg)}}rel[0]=2]=99)\n"),
            ),
            (
                "pattern literal default fragment",
                format!("{base}y=x\nb=([${{y/${{z:-pkg}}rel[0]=2/w}}]=99)\n"),
            ),
        ] {
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.artifact_specs()
                    .iter()
                    .any(|spec| spec.pattern().contains("6.1")),
                "{name}"
            );
        }
    }

    #[test]
    fn release_stamp_refuses_glob_prompt_and_integer_special_assignments() {
        // Copy-and-mutate over three sibling classes. An
        // unquoted glob char-class target word is
        // pathname-expanded before the builtin sees it, so
        // `printf -v pkgre[l] 2` with a `pkgrel` file in
        // the build directory assigns `pkgrel`, in every
        // dynamic-target, unset, and declaration-name
        // position, for every class spelling that can
        // match `pkgrel` or a judged special name. `PS4`
        // is prompt-expanded for every xtrace line, so a
        // literal expansion in its value assigns the same
        // way a trap or eval string would. `RANDOM`,
        // `SRANDOM`, `HISTCMD`, and `OPTIND` carry an
        // implicit integer attribute, so a literal string
        // assigned to them is arithmetic-evaluated. A
        // dynamic target, nameref target, loop variable,
        // or fd allocation naming a judged special
        // refuses outright, because its value source is
        // not a literal assignment word the scan judges.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\na=(10 20 30)\n";
        // A brace word past the expansion bound (302
        // alternatives, or nesting 40 deep) in a judged
        // position: the expanded sequence assigns
        // `pkgrel`, so the overflow refuses fail-closed
        // in every judged position, while `echo` and a
        // `printf --` format overflow assign nothing.
        let cap = |first: &str| {
            format!(
                "{{{first},{}}}",
                (0..300)
                    .map(|index| format!("x{index}"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let deep = |inner: &str| {
            let mut word = inner.to_owned();
            for _ in 0..40 {
                word = format!("{{{word},x}}");
            }
            word
        };
        for (name, pkgbuild, shape) in [
            (
                "glob printf target",
                format!("{base}touch pkgrel\nprintf -v pkgre[l] 2\n"),
                "printf",
            ),
            (
                "glob printf class set",
                format!("{base}printf -v pkgre[lm] 2\n"),
                "printf",
            ),
            (
                "glob printf class negation",
                format!("{base}printf -v pkgre[!x] 2\n"),
                "printf",
            ),
            (
                "glob printf class caret",
                format!("{base}printf -v pkgre[^x] 2\n"),
                "printf",
            ),
            (
                "glob printf class range",
                format!("{base}printf -v pkgre[a-z] 2\n"),
                "printf",
            ),
            (
                "glob printf class posix",
                format!("{base}printf -v pkgre[[:alpha:]] 2\n"),
                "printf",
            ),
            (
                "glob printf class escaped",
                format!("{base}printf -v pkgre[\\\\l] 2\n"),
                "printf",
            ),
            (
                "glob printf class bracket first",
                format!("{base}printf -v pkgre[]l] 2\n"),
                "printf",
            ),
            (
                "glob printf class trailing dash",
                format!("{base}printf -v pkgre[l-] 2\n"),
                "printf",
            ),
            (
                "glob printf class leading dash",
                format!("{base}printf -v pkgre[-l] 2\n"),
                "printf",
            ),
            (
                "glob printf nocase",
                format!("{base}shopt -s nocaseglob\nprintf -v PKGRE[L] 2\n"),
                "printf",
            ),
            (
                "glob printf attached",
                format!("{base}printf -vpkgre[l] 2\n"),
                "printf",
            ),
            (
                "glob read target",
                format!("{base}read -r pkgre[l] <<<2\n"),
                "read",
            ),
            (
                "glob read array target",
                format!("{base}read -a pkgre[l] <<<2\n"),
                "read",
            ),
            (
                "glob read attached array target",
                format!("{base}read -apkgre[l] <<<2\n"),
                "read",
            ),
            (
                "glob mapfile target",
                format!("{base}mapfile -t pkgre[l] <<<2\n"),
                "mapfile",
            ),
            (
                "glob readarray target",
                format!("{base}readarray -t pkgre[l] <<<2\n"),
                "readarray",
            ),
            (
                "glob getopts target",
                format!("{base}getopts a pkgre[l] -a\n"),
                "getopts",
            ),
            (
                "glob wait target",
                format!("{base}wait -p pkgre[l]\n"),
                "wait",
            ),
            (
                "glob wait attached target",
                format!("{base}wait -ppkgre[l]\n"),
                "wait",
            ),
            (
                "glob unset name",
                format!("{base}unset pkgre[l]\n"),
                "unset",
            ),
            (
                "glob declare name",
                format!("{base}declare pkgre[l]\n"),
                "refusing",
            ),
            (
                "glob readonly name",
                format!("{base}readonly pkgre[l]\n"),
                "refusing",
            ),
            (
                "glob export name",
                format!("{base}export pkgre[l]\n"),
                "refusing",
            ),
            (
                "glob typeset name",
                format!("{base}typeset pkgre[l]\n"),
                "refusing",
            ),
            (
                "glob local name",
                format!("{base}package() {{\n  local pkgre[l]\n}}\n"),
                "refusing",
            ),
            (
                "glob printf prompt name",
                format!("{base}printf -v PS[4] '%s' '$((pkgrel=2)) '\n"),
                "printf",
            ),
            (
                "glob printf integer name",
                format!("{base}printf -v RANDO[M] '%s' 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob declare prompt name",
                format!("{base}declare PS[4]\n"),
                "refusing",
            ),
            (
                "glob declare redirect name",
                format!("{base}declare >/dev/null pkgre[l]\n"),
                "declaration",
            ),
            (
                "glob extglob target",
                format!("{base}shopt -s extglob\nprintf -v pkgre@(l) 2\n"),
                "refusing",
            ),
            (
                "glob printf optind name",
                format!("{base}printf -v OPTIN[D] '%s' 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob unset prompt name",
                format!("{base}unset PS[4]\n"),
                "unset",
            ),
            (
                "prompt array value",
                format!("{base}PS4=('$((pkgrel=2)) ')\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt prefix external",
                format!("{base}PS4='$((pkgrel=2)) ' true\n"),
                "PS4",
            ),
            (
                "prompt element printf target",
                format!("{base}printf -v 'PS4[0]' '%s' '$((pkgrel=2)) '\n"),
                "PS4",
            ),
            (
                "integer array value",
                format!("{base}RANDOM=('pkgrel=2')\n"),
                "RANDOM",
            ),
            (
                "integer prefix external",
                format!("{base}RANDOM='pkgrel=2' true\n"),
                "RANDOM",
            ),
            (
                "integer assign-default",
                format!("{base}: ${{RANDOM:=pkgrel=2}}\n"),
                "RANDOM",
            ),
            (
                "integer local in package",
                format!("{base}package() {{\n  local RANDOM='pkgrel=2'\n}}\n"),
                "RANDOM",
            ),
            (
                "glob printf redirect target",
                format!("{base}printf >/dev/null -v pkgre[l] 2\n"),
                "printf",
            ),
            (
                "glob printf command prefix",
                format!("{base}command printf -v pkgre[l] 2\n"),
                "printf",
            ),
            (
                "glob unset option name",
                format!("{base}unset -v pkgre[l]\n"),
                "unset",
            ),
            (
                "glob unset dashdash name",
                format!("{base}unset -- pkgre[l]\n"),
                "unset",
            ),
            (
                "glob printf equivalence class",
                format!("{base}touch pkgrel\nprintf -v pkgre[[=l=]] 2\n"),
                "printf",
            ),
            (
                "glob printf collating class",
                format!("{base}printf -v pkgre[[.l.]] 2\n"),
                "printf",
            ),
            (
                "glob printf unknown posix negation",
                format!("{base}printf -v pkgre[![:foo:]] 2\n"),
                "printf",
            ),
            (
                "glob read equivalence class",
                format!("{base}read -r pkgre[[=l=]] <<<2\n"),
                "read",
            ),
            (
                "glob read array collating class",
                format!("{base}read -a pkgre[[.l.]] <<<2\n"),
                "read",
            ),
            (
                "glob read attached equivalence class",
                format!("{base}read -apkgre[[=l=]] <<<2\n"),
                "read",
            ),
            (
                "glob mapfile equivalence class",
                format!("{base}mapfile -t pkgre[[=l=]] <<<2\n"),
                "mapfile",
            ),
            (
                "glob readarray collating class",
                format!("{base}readarray -t pkgre[[.l.]] <<<2\n"),
                "readarray",
            ),
            (
                "glob getopts equivalence class",
                format!("{base}getopts a pkgre[[=l=]] -a\n"),
                "getopts",
            ),
            (
                "glob unset equivalence class",
                format!("{base}unset pkgre[[=l=]]\n"),
                "unset",
            ),
            (
                "glob unset collating class",
                format!("{base}unset pkgre[[.l.]]\n"),
                "unset",
            ),
            (
                "glob unset unknown posix negation",
                format!("{base}unset pkgre[![:foo:]]\n"),
                "unset",
            ),
            (
                "glob printf attached equivalence class",
                format!("{base}printf -vpkgre[[=l=]] 2\n"),
                "printf",
            ),
            (
                "glob printf attached collating class",
                format!("{base}printf -vpkgre[[.l.]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated equivalence class",
                format!("{base}printf -v pkgre[![=x=]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated collating class",
                format!("{base}printf -v pkgre[![.x.]] 2\n"),
                "printf",
            ),
            (
                "glob printf equivalence extra after",
                format!("{base}printf -v pkgre[[=l=]m] 2\n"),
                "printf",
            ),
            (
                "glob printf equivalence extra before",
                format!("{base}printf -v pkgre[m[=l=]] 2\n"),
                "printf",
            ),
            (
                "glob printf collating range low",
                format!("{base}printf -v pkgre[[.a.]-z] 2\n"),
                "printf",
            ),
            (
                "glob printf collating range high",
                format!("{base}printf -v pkgre[a-[.z.]] 2\n"),
                "printf",
            ),
            (
                "glob printf collating range both",
                format!("{base}printf -v pkgre[[.a.]-[.z.]] 2\n"),
                "printf",
            ),
            (
                "glob printf nocase equivalence class",
                format!("{base}shopt -s nocaseglob\nprintf -v PKGRE[[=L=]] 2\n"),
                "printf",
            ),
            (
                "glob printf nocase collating class",
                format!("{base}shopt -s nocaseglob\nprintf -v PKGRE[[.L.]] 2\n"),
                "printf",
            ),
            (
                "glob printf prompt equivalence name",
                format!("{base}printf -v PS[[=4=]] '%s' '$((pkgrel=2)) '\n"),
                "printf",
            ),
            (
                "glob printf integer equivalence name",
                format!("{base}printf -v RANDO[[=M=]] '%s' 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob printf prompt unknown posix negation",
                format!("{base}printf -v PS[![:foo:]] '%s' '$((pkgrel=2)) '\n"),
                "printf",
            ),
            (
                "glob printf prompt collating name",
                format!("{base}printf -v PS[[.4.]] '%s' '$((pkgrel=2)) '\n"),
                "printf",
            ),
            (
                "glob printf word class",
                format!("{base}printf -v pkgre[[:word:]] 2\n"),
                "printf",
            ),
            (
                "glob printf ascii class",
                format!("{base}printf -v pkgre[[:ascii:]] 2\n"),
                "printf",
            ),
            (
                "glob printf unknown posix negation extra",
                format!("{base}printf -v pkgre[![:foo:]x] 2\n"),
                "printf",
            ),
            (
                "glob printf unknown posix uppercase negation",
                format!("{base}printf -v pkgre[![:ALPHA:]] 2\n"),
                "printf",
            ),
            (
                "glob printf multi equivalence negation",
                format!("{base}printf -v pkgre[![=ll=]] 2\n"),
                "printf",
            ),
            (
                "glob printf multi collating negation",
                format!("{base}printf -v pkgre[![.ll.]] 2\n"),
                "printf",
            ),
            (
                "glob printf multi equivalence class",
                format!("{base}printf -v pkgre[[=ll=]] 2\n"),
                "printf",
            ),
            (
                "glob printf empty equivalence class",
                format!("{base}printf -v pkgre[[==]] 2\n"),
                "printf",
            ),
            (
                "glob printf empty collating class",
                format!("{base}printf -v pkgre[[..]] 2\n"),
                "printf",
            ),
            (
                "glob printf posix equivalence mixed",
                format!("{base}printf -v pkgre[[:alpha:][=x=]] 2\n"),
                "printf",
            ),
            (
                "glob printf equivalence posix mixed",
                format!("{base}printf -v pkgre[[=x=][:alpha:]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated digit equivalence",
                format!("{base}printf -v pkgre[![:digit:][=x=]] 2\n"),
                "printf",
            ),
            (
                "glob printf bracket first equivalence",
                format!("{base}printf -v pkgre[][=l=]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated bracket first equivalence",
                format!("{base}printf -v pkgre[!][=x=]] 2\n"),
                "printf",
            ),
            (
                "glob printf dash first equivalence",
                format!("{base}printf -v pkgre[-[=l=]] 2\n"),
                "printf",
            ),
            (
                "glob printf dash last equivalence",
                format!("{base}printf -v pkgre[[=l=]-] 2\n"),
                "printf",
            ),
            (
                "glob declare equivalence name",
                format!("{base}declare pkgre[[=l=]]\n"),
                "refusing",
            ),
            (
                "glob wait equivalence target",
                format!("{base}wait -p pkgre[[=l=]]\n"),
                "wait",
            ),
            (
                "glob extglob equivalence target",
                format!("{base}shopt -s extglob\nprintf -v pkgre@([[=l=]]) 2\n"),
                "refusing",
            ),
            (
                "glob brace equivalence target",
                format!("{base}printf -v pkgre{{[[=l=]],x}} 2\n"),
                "printf",
            ),
            (
                "glob printf quoted inside equivalence",
                format!("{base}printf -v pkgre[[='l'=]] 2\n"),
                "printf",
            ),
            (
                "glob wait attached equivalence target",
                format!("{base}wait -ppkgre[[=l=]]\n"),
                "wait",
            ),
            (
                "glob unset option equivalence name",
                format!("{base}unset -v pkgre[[=l=]]\n"),
                "unset",
            ),
            (
                "glob getopts unknown posix negation",
                format!("{base}getopts a pkgre[![:foo:]] -a\n"),
                "getopts",
            ),
            (
                "glob mapfile collating class",
                format!("{base}mapfile -t pkgre[[.l.]] <<<2\n"),
                "mapfile",
            ),
            (
                "glob printf caret unknown posix negation",
                format!("{base}printf -v pkgre[^[:foo:]] 2\n"),
                "printf",
            ),
            (
                "glob readonly equivalence name",
                format!("{base}readonly pkgre[[=l=]]\n"),
                "refusing",
            ),
            (
                "glob declare redirect prompt name",
                format!("{base}declare >/dev/null PS[4]\n"),
                "declaration",
            ),
            (
                "glob printf negated other case",
                format!("{base}touch pkgrel\nprintf -v pkgre[!L] 2\n"),
                "printf",
            ),
            (
                "glob printf negated caret other case",
                format!("{base}touch pkgrel\nprintf -v pkgre[^L] 2\n"),
                "printf",
            ),
            (
                "glob printf negated upper range",
                format!("{base}touch pkgrel\nprintf -v pkgre[!A-Z] 2\n"),
                "printf",
            ),
            (
                "glob printf negated mixed range",
                format!("{base}touch pkgrel\nprintf -v pkgre[!a-Z] 2\n"),
                "printf",
            ),
            (
                "glob printf negated collating other case",
                format!("{base}touch pkgrel\nprintf -v pkgre[![.L.]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated upper subrange",
                format!("{base}touch pkgrel\nprintf -v pkgre[!K-M] 2\n"),
                "printf",
            ),
            (
                "glob printf negated collating range high",
                format!("{base}touch pkgrel\nprintf -v pkgre[!a-[.Z.]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated collating range both",
                format!("{base}touch pkgrel\nprintf -v pkgre[![.A.]-[.Z.]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated escaped other case",
                format!("{base}touch pkgrel\nprintf -v pkgre[!\\L] 2\n"),
                "printf",
            ),
            (
                "glob printf negated other case extra",
                format!("{base}touch pkgrel\nprintf -v pkgre[!Lx] 2\n"),
                "printf",
            ),
            (
                "glob printf negated quoted other case",
                format!("{base}touch pkgrel\nprintf -v pkgre[!'L'] 2\n"),
                "printf",
            ),
            (
                "glob printf negated equivalence other case",
                format!("{base}touch pkgrel\nprintf -v pkgre[![=L=]] 2\n"),
                "printf",
            ),
            (
                "glob printf c locale negated equivalence",
                format!("{base}export LC_ALL=C\ntouch pkgrel\nprintf -v pkgre[![=L=]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated upper posix",
                format!("{base}touch pkgrel\nprintf -v pkgre[![:upper:]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated bracket collating",
                format!("{base}touch pkgrel\nprintf -v pkgre[![.].]] 2\n"),
                "printf",
            ),
            (
                "glob printf non-ascii equivalence",
                format!("{base}touch pkgrel\nprintf -v pkgre[[=ł=]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated non-ascii equivalence",
                format!("{base}touch pkgrel\nprintf -v pkgre[![=ł=]] 2\n"),
                "printf",
            ),
            (
                "glob printf accented equivalence",
                format!("{base}touch pkgrel\nprintf -v pkgr[[=é=]]l 2\n"),
                "printf",
            ),
            (
                "glob printf non-ascii collating range",
                format!("{base}touch pkgrel\nprintf -v pkgre[[.à.]-[.ÿ.]] 2\n"),
                "printf",
            ),
            (
                "glob printf negated non-ascii collating range",
                format!("{base}touch pkgrel\nprintf -v pkgre[![.à.]-[.ÿ.]] 2\n"),
                "printf",
            ),
            (
                "glob read negated other case",
                format!("{base}touch pkgrel\nread -r pkgre[!L] <<<2\n"),
                "read",
            ),
            (
                "glob read array negated other case",
                format!("{base}touch pkgrel\nread -a pkgre[!L] <<<2\n"),
                "read",
            ),
            (
                "glob read attached negated other case",
                format!("{base}touch -- -apkgrel\nread -apkgre[!L] <<<2\n"),
                "read",
            ),
            (
                "glob mapfile negated other case",
                format!("{base}touch pkgrel\nmapfile -t pkgre[!L] <<<2\n"),
                "mapfile",
            ),
            (
                "glob readarray negated other case",
                format!("{base}touch pkgrel\nreadarray -t pkgre[!L] <<<2\n"),
                "readarray",
            ),
            (
                "glob getopts negated other case",
                format!("{base}touch pkgrel\ngetopts a pkgre[!L] -a\n"),
                "getopts",
            ),
            (
                "glob wait negated other case",
                format!("{base}touch pkgrel\nwait -p pkgre[!L]\n"),
                "wait",
            ),
            (
                "glob wait attached negated other case",
                format!("{base}touch -- -ppkgrel\nwait -ppkgre[!L]\n"),
                "wait",
            ),
            (
                "glob unset negated other case",
                format!("{base}touch pkgrel\nunset pkgre[!L]\n"),
                "unset",
            ),
            (
                "glob unset option negated other case",
                format!("{base}touch pkgrel\nunset -v pkgre[!L]\n"),
                "unset",
            ),
            (
                "glob unset dashdash negated other case",
                format!("{base}touch pkgrel\nunset -- pkgre[!L]\n"),
                "unset",
            ),
            (
                "glob printf attached negated other case",
                format!("{base}touch -- -vpkgrel\nprintf -vpkgre[!L] 2\n"),
                "printf",
            ),
            (
                "glob declare negated other case",
                format!("{base}touch pkgrel\ndeclare pkgre[!L]\n"),
                "refusing",
            ),
            (
                "glob readonly negated other case",
                format!("{base}touch pkgrel\nreadonly pkgre[!L]\n"),
                "refusing",
            ),
            (
                "glob printf integer negated other case",
                format!("{base}touch RANDOM\nprintf -v RANDO[!m] 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob printf seed negated other case",
                format!("{base}touch SRANDOM\nprintf -v SRANDO[!m] 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob printf history negated other case",
                format!("{base}touch HISTCMD\nprintf -v HISTCM[!d] 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob printf option index negated other case",
                format!("{base}touch OPTIND\nprintf -v OPTIN[!d] 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob printf integer negated equivalence",
                format!("{base}touch RANDOM\nprintf -v RANDO[![=m=]] 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob printf integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nprintf -v RANDO[!#-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf integer caret punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nprintf -v RANDO[^#-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf integer negated bang range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nprintf -v RANDO[!!-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf folded negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch pkgrel\nprintf -v PKGRE[!#-^] 2\n"),
                "printf",
            ),
            (
                "glob read integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nread -r RANDO[!#-^] <<<'pkgrel=2'\n"
                ),
                "read",
            ),
            (
                "glob read array integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nread -a RANDO[!#-^] <<<'pkgrel=2'\n"
                ),
                "read",
            ),
            (
                "glob read attached integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch -- -aRANDOM\nread -aRANDO[!#-^] <<<'pkgrel=2'\n"
                ),
                "read",
            ),
            (
                "glob mapfile integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nmapfile -t RANDO[!#-^] <<<'pkgrel=2'\n"
                ),
                "mapfile",
            ),
            (
                "glob readarray integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch RANDOM\nreadarray -t RANDO[!#-^] <<<'pkgrel=2'\n"
                ),
                "readarray",
            ),
            (
                "glob getopts integer negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch RANDOM\ngetopts a RANDO[!#-^] -a\n"),
                "getopts",
            ),
            (
                "glob wait integer negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch RANDOM\nwait -p RANDO[!#-^]\n"),
                "wait",
            ),
            (
                "glob wait attached integer negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch -- -pRANDOM\nwait -pRANDO[!#-^]\n"),
                "wait",
            ),
            (
                "glob unset integer negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch RANDOM\nunset RANDO[!#-^]\n"),
                "unset",
            ),
            (
                "glob unset option integer negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch RANDOM\nunset -v RANDO[!#-^]\n"),
                "unset",
            ),
            (
                "glob printf attached integer negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch -- -vRANDOM\nprintf -vRANDO[!#-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob declare integer negated punctuation range",
                format!("{base}shopt -s nocaseglob\ntouch RANDOM\ndeclare RANDO[!#-^]\n"),
                "refusing",
            ),
            (
                "glob printf seed negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch SRANDOM\nprintf -v SRANDO[!#-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf history negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch HISTCMD\nprintf -v HISTCM[!#-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf option index negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch OPTIND\nprintf -v OPTIN[!#-^] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf prompt negated punctuation range",
                format!(
                    "{base}shopt -s nocaseglob\ntouch PS4\nprintf -v P[!#-^]4 '%s' '$((pkgrel=2)) '\n"
                ),
                "printf",
            ),
            (
                "glob printf collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nprintf -v pkgre[a-[.0.]] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf collating range digit bound nine",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nprintf -v pkgre[a-[.9.]] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf collating range low digit",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nprintf -v pkgre[[.a.]-0] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf collating range both digit",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nprintf -v pkgre[[.a.]-[.0.]] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf negated collating range tilde bound",
                format!(
                    "{base}export LC_ALL=en_US.UTF-8\ntouch pkgrel\nprintf -v pkgre[!a-[.~.]] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf negated collating range low tilde",
                format!(
                    "{base}export LC_ALL=en_US.UTF-8\ntouch pkgrel\nprintf -v pkgre[![.a.]-~] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf negated collating range both tilde",
                format!(
                    "{base}export LC_ALL=en_US.UTF-8\ntouch pkgrel\nprintf -v pkgre[![.a.]-[.~.]] 2\n"
                ),
                "printf",
            ),
            (
                "glob printf collating range reversed",
                format!("{base}printf -v pkgre[[.z.]-a] 2\n"),
                "printf",
            ),
            (
                "glob printf negated collating range cannot match spelling",
                format!("{base}printf -v pkgre[!a-[.z.]] 2\n"),
                "printf",
            ),
            (
                "glob read collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nread -r pkgre[a-[.0.]] <<<2\n"
                ),
                "read",
            ),
            (
                "glob read array collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nread -a pkgre[a-[.0.]] <<<2\n"
                ),
                "read",
            ),
            (
                "glob read attached collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch -- -apkgrel\nread -apkgre[a-[.0.]] <<<2\n"
                ),
                "read",
            ),
            (
                "glob mapfile collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nmapfile -t pkgre[a-[.0.]] <<<2\n"
                ),
                "mapfile",
            ),
            (
                "glob readarray negated collating range tilde bound",
                format!(
                    "{base}export LC_ALL=en_US.UTF-8\ntouch pkgrel\nreadarray -t pkgre[!a-[.~.]] <<<2\n"
                ),
                "readarray",
            ),
            (
                "glob getopts collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\ngetopts a pkgre[a-[.0.]] -a\n"
                ),
                "getopts",
            ),
            (
                "glob wait collating range digit bound",
                format!("{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nwait -p pkgre[a-[.0.]]\n"),
                "wait",
            ),
            (
                "glob wait attached negated collating range tilde bound",
                format!(
                    "{base}export LC_ALL=en_US.UTF-8\ntouch -- -ppkgrel\nwait -ppkgre[!a-[.~.]]\n"
                ),
                "wait",
            ),
            (
                "glob unset collating range digit bound",
                format!("{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nunset pkgre[a-[.0.]]\n"),
                "unset",
            ),
            (
                "glob unset option negated collating range tilde bound",
                format!(
                    "{base}export LC_ALL=en_US.UTF-8\ntouch pkgrel\nunset -v pkgre[!a-[.~.]]\n"
                ),
                "unset",
            ),
            (
                "glob printf attached collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch -- -vpkgrel\nprintf -vpkgre[a-[.0.]] 2\n"
                ),
                "printf",
            ),
            (
                "glob declare collating range digit bound",
                format!("{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\ndeclare pkgre[a-[.0.]]\n"),
                "refusing",
            ),
            (
                "glob printf integer collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch RANDOM\nprintf -v RANDO[a-[.0.]] 'pkgrel=2'\n"
                ),
                "printf",
            ),
            (
                "glob printf prompt collating range digit bound",
                format!(
                    "{base}export LC_ALL=cs_CZ.UTF-8\ntouch PS4\nprintf -v PS[a-[.9.]] '%s' '$((pkgrel=2)) '\n"
                ),
                "printf",
            ),
            (
                "glob printf option attached",
                format!("{base}touch -- -vpkgrel\nprintf [-]vpkgrel 2\n"),
                "printf",
            ),
            (
                "glob printf option star",
                format!("{base}touch -- -vpkgrel\nprintf *vpkgrel 2\n"),
                "printf",
            ),
            (
                "glob printf option equivalence punct",
                format!("{base}touch -- -vpkgrel\nprintf [[=!=]]vpkgrel 2\n"),
                "printf",
            ),
            (
                "glob printf option posix punct",
                format!("{base}touch -- -vpkgrel\nprintf [[:punct:]]vpkgrel 2\n"),
                "printf",
            ),
            (
                "glob printf option separate",
                format!("{base}touch -- -v\nprintf [-]v pkgrel 2\n"),
                "printf",
            ),
            (
                "glob printf option after target",
                format!("{base}touch -- -vpkgrel\nprintf -v x [-]vpkgrel 2\n"),
                "printf",
            ),
            (
                "glob printf option integer attached",
                format!("{base}touch -- -vRANDOM\nprintf [-]vRANDOM 'pkgrel=2'\n"),
                "printf",
            ),
            (
                "glob wait option attached",
                format!("{base}touch -- -ppkgrel\nwait [-]ppkgrel\n"),
                "wait",
            ),
            (
                "glob wait option separate",
                format!("{base}touch -- -p\nwait [-]p pkgrel\n"),
                "wait",
            ),
            (
                "glob wait option cluster attached",
                format!("{base}touch -- -nppkgrel\nwait [-]nppkgrel\n"),
                "wait",
            ),
            (
                "glob jobs option",
                format!("{base}touch -- -x\nsleep 0.2 &\njobs [-]x printf -v pkgrel 2\n"),
                "jobs",
            ),
            (
                "glob test option",
                format!("{base}touch -- -v\ntest [-]v 'a[pkgrel=2]'\n"),
                "test",
            ),
            (
                "brace printf option separate",
                format!("{base}printf {{-v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "brace printf option empty alternative",
                format!("{base}printf {{-v,}} pkgrel 2\n"),
                "printf",
            ),
            (
                "brace printf option attached",
                format!("{base}printf {{-vpkgrel,}} 2\n"),
                "printf",
            ),
            (
                "brace printf option attached format alternative",
                format!("{base}printf {{-vpkgrel,x}} 2\n"),
                "printf",
            ),
            (
                "brace printf option after target",
                format!("{base}printf -v x {{-v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "brace printf option nested",
                format!("{base}printf {{{{-v,pkgrel}},x}} 2\n"),
                "printf",
            ),
            (
                "glob printf option supply attached",
                format!("{base}export LC_ALL=C\ntouch -- -vpkgrel 2\nprintf [-a-z0-9]*\n"),
                "printf",
            ),
            (
                "glob printf option attached element",
                format!("{base}touch -- '-va[pkgrel=2]'\nprintf [-]va[[]pkgrel=2[]] 2\n"),
                "printf",
            ),
            (
                "glob printf option supply star",
                format!("{base}export LC_ALL=C\ntouch -- -vpkgrel x\nprintf *\n"),
                "printf",
            ),
            (
                "brace wait option separate",
                format!("{base}sleep 0.2 &\nwait {{-p,pkgrel}}\n"),
                "wait",
            ),
            (
                "brace wait option attached",
                format!("{base}sleep 0.2 &\nwait {{-ppkgrel,}}\n"),
                "wait",
            ),
            (
                "glob wait option repeated cluster",
                format!("{base}sleep 0.2 &\ntouch -- -nnp\nwait [-]nnp pkgrel\n"),
                "wait",
            ),
            (
                "glob wait option repeated mixed cluster",
                format!("{base}sleep 0.2 &\ntouch -- -nfnfp\nwait [-]nfnfp pkgrel\n"),
                "wait",
            ),
            (
                "glob wait option repeated cluster integer",
                format!("{base}sleep 0.2 &\ntouch -- -nnpRANDOM\nwait [-]nnpRANDOM\n"),
                "wait",
            ),
            (
                "brace jobs option",
                format!("{base}sleep 0.2 &\njobs {{-x,printf,-v,pkgrel,2}}\n"),
                "jobs",
            ),
            (
                "brace jobs dash cluster",
                format!("{base}sleep 0.2 &\njobs -{{x,l}} printf -v pkgrel 2\n"),
                "jobs",
            ),
            (
                "glob jobs option supply",
                format!(
                    "{base}export LC_ALL=C\nsleep 0.2 &\ntouch -- -x declare 'pkgrel=2'\njobs *\n"
                ),
                "jobs",
            ),
            (
                "glob jobs option repeated cluster",
                format!("{base}sleep 0.2 &\ntouch -- -xx\njobs *xx printf -v pkgrel 2\n"),
                "jobs",
            ),
            (
                "brace test option",
                format!("{base}test {{-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "brace test option after conjunction",
                format!("{base}test -n x -a {{-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "glob test option supply",
                format!("{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest [-a]*\n"),
                "test",
            ),
            (
                "glob test option supply after conjunction",
                format!("{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest -n x -a [-a]*\n"),
                "test",
            ),
            (
                "glob test conjunction supply",
                format!("{base}export LC_ALL=C\ntouch -- -a -v 'a[pkgrel=2]'\ntest x = y [!x]*\n"),
                "test",
            ),
            (
                "glob test operand element",
                format!("{base}touch 'a[pkgrel=2]'\ntest -v [a-c]*\n"),
                "test",
            ),
            (
                "brace read prompt target",
                format!("{base}read -p {{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace read delimiter target",
                format!("{base}read -d {{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace read initial target",
                format!("{base}read -i {{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace read count target",
                format!("{base}read -n {{1,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace read exact count target",
                format!("{base}read -N {{1,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace read timeout target",
                format!("{base}read -t {{1,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace read fd target",
                format!("{base}read -u {{0,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "glob read prompt shift",
                format!("{base}touch a pkgrel\nread -p [a-z]* x <<<2\n"),
                "read",
            ),
            (
                "brace read option word",
                format!("{base}read {{-a,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "brace mapfile delimiter target",
                format!("{base}mapfile -d {{x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "brace mapfile quantum target",
                format!("{base}mapfile -c {{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "brace mapfile count target",
                format!("{base}mapfile -n {{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "brace mapfile origin target",
                format!("{base}mapfile -O {{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "brace mapfile skip target",
                format!("{base}mapfile -s {{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "brace mapfile fd target",
                format!("{base}mapfile -u {{0,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "glob mapfile delimiter shift",
                format!("{base}touch a pkgrel\nmapfile -d [a-z]* x <<<2\n"),
                "mapfile",
            ),
            (
                "glob mapfile callback shift",
                format!("{base}touch -- -C eval\nmapfile -d [-Ceval]* x <<<2\n"),
                "mapfile",
            ),
            (
                "brace mapfile option word",
                format!("{base}mapfile {{-d,x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "brace getopts optstring target",
                format!("{base}getopts {{a,pkgrel}} x -a\n"),
                "getopts",
            ),
            (
                "glob getopts optstring shift",
                format!("{base}touch a pkgrel\ngetopts [a-z]* x -a\n"),
                "getopts",
            ),
            (
                "brace set posix mode",
                format!("{base}set {{-o,posix}}\n"),
                "shell mode",
            ),
            (
                "glob set mode option",
                format!("{base}touch -- -o\nset *o posix\n"),
                "shell mode",
            ),
            (
                "glob set mode supply",
                format!("{base}touch -- -o posix\nset *\n"),
                "shell mode",
            ),
            (
                "brace shopt lastpipe mode",
                format!("{base}shopt {{-s,lastpipe}}\n"),
                "shell mode",
            ),
            (
                "glob shopt mode option",
                format!("{base}touch -- -s\nshopt *s lastpipe\n"),
                "shell mode",
            ),
            (
                "glob shopt mode supply",
                format!("{base}touch -- -s lastpipe\nshopt *\n"),
                "shell mode",
            ),
            (
                "brace declare integer attribute",
                format!("{base}declare {{-i,x}}\nx=pkgrel=2\n"),
                "declaration attribute",
            ),
            (
                "brace unset name",
                format!("{base}unset {{-v,pkgrel}}\n"),
                "unset",
            ),
            (
                "brace cap read prompt target",
                format!("{base}read -p {} <<<2\n", cap("prompt,pkgrel")),
                "read",
            ),
            (
                "brace cap read delimiter target",
                format!("{base}read -d {} <<<2\n", cap("x,pkgrel")),
                "read",
            ),
            (
                "brace cap read initial target",
                format!("{base}read -i {} <<<2\n", cap("x,pkgrel")),
                "read",
            ),
            (
                "brace cap read count target",
                format!("{base}read -n {} <<<2\n", cap("1,pkgrel")),
                "read",
            ),
            (
                "brace cap read exact count target",
                format!("{base}read -N {} <<<2\n", cap("1,pkgrel")),
                "read",
            ),
            (
                "brace cap read timeout target",
                format!("{base}read -t {} <<<2\n", cap("1,pkgrel")),
                "read",
            ),
            (
                "brace cap read fd target",
                format!("{base}read -u {} <<<2\n", cap("0,pkgrel")),
                "read",
            ),
            (
                "brace cap read array target",
                format!("{base}read -a {} <<<2\n", cap("pkgrel")),
                "read",
            ),
            (
                "brace cap read target",
                format!("{base}read {} <<<2\n", cap("pkgrel")),
                "read",
            ),
            (
                "brace cap mapfile delimiter target",
                format!("{base}mapfile -d {} <<<2\n", cap("x,pkgrel")),
                "mapfile",
            ),
            (
                "brace cap mapfile quantum target",
                format!("{base}mapfile -c {} <<<2\n", cap("1,pkgrel")),
                "mapfile",
            ),
            (
                "brace cap mapfile count target",
                format!("{base}mapfile -n {} <<<2\n", cap("1,pkgrel")),
                "mapfile",
            ),
            (
                "brace cap mapfile origin target",
                format!("{base}mapfile -O {} <<<2\n", cap("1,pkgrel")),
                "mapfile",
            ),
            (
                "brace cap mapfile skip target",
                format!("{base}mapfile -s {} <<<2\n", cap("1,pkgrel")),
                "mapfile",
            ),
            (
                "brace cap mapfile fd target",
                format!("{base}mapfile -u {} <<<2\n", cap("0,pkgrel")),
                "mapfile",
            ),
            (
                "brace cap mapfile target",
                format!("{base}mapfile {} <<<2\n", cap("pkgrel")),
                "mapfile",
            ),
            (
                "brace cap getopts optstring target",
                format!("{base}getopts {} x -a\n", cap("a,pkgrel")),
                "getopts",
            ),
            (
                "brace cap getopts target",
                format!("{base}getopts a {} -a\n", cap("pkgrel")),
                "getopts",
            ),
            (
                "brace cap test option",
                format!("{base}test {}\n", cap("-v,a[pkgrel=2]")),
                "test",
            ),
            (
                "brace cap test conjunction operand",
                format!("{base}test x = {}\n", cap("-a,-v,a[pkgrel=2]")),
                "test",
            ),
            (
                "brace cap printf option",
                format!("{base}printf {} 2\n", cap("-v,pkgrel")),
                "printf",
            ),
            (
                "brace cap printf target",
                format!("{base}printf -v {} 2\n", cap("pkgrel")),
                "printf",
            ),
            (
                "brace cap wait option",
                format!("{base}sleep 0.2 &\nwait {}\n", cap("-p,pkgrel")),
                "wait",
            ),
            (
                "brace cap jobs option",
                format!("{base}sleep 0.2 &\njobs {}\n", cap("-x,let,pkgrel=2")),
                "jobs",
            ),
            (
                "brace cap declare name",
                format!("{base}declare {}\n", cap("pkgrel=2")),
                "declaration",
            ),
            (
                "brace cap unset name",
                format!("{base}unset {}\n", cap("-v,pkgrel")),
                "unset",
            ),
            (
                "brace cap set mode",
                format!("{base}set {}\n", cap("-o,posix")),
                "shell mode",
            ),
            (
                "brace cap shopt mode",
                format!("{base}shopt {}\n", cap("-s,lastpipe")),
                "shell mode",
            ),
            (
                "brace depth read prompt target",
                format!("{base}read -p {} <<<2\n", deep("{prompt,pkgrel}")),
                "read",
            ),
            (
                "brace depth mapfile delimiter target",
                format!("{base}mapfile -d {} <<<2\n", deep("{x,pkgrel}")),
                "mapfile",
            ),
            (
                "brace depth getopts optstring target",
                format!("{base}getopts {} x -a\n", deep("{a,pkgrel}")),
                "getopts",
            ),
            (
                "brace depth test option",
                format!("{base}test {}\n", deep("{-v,a[pkgrel=2]}")),
                "test",
            ),
            (
                "brace depth printf option",
                format!("{base}printf {} 2\n", deep("{-v,pkgrel}")),
                "printf",
            ),
            (
                "brace depth wait option",
                format!("{base}sleep 0.2 &\nwait {}\n", deep("{-p,pkgrel}")),
                "wait",
            ),
            (
                "ansi-c brace read prompt target",
                format!("{base}read -p $''{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read prompt suffix",
                format!("{base}read -p {{prompt,pkgrel}}$'' <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read prompt inside alternative",
                format!("{base}read -p {{prompt,$''pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read second consumed word",
                format!("{base}read -p x -p $''{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read option word",
                format!("{base}read $''{{-pprompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read delimiter target",
                format!("{base}read -d $''{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read initial target",
                format!("{base}read -i $''{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read count target",
                format!("{base}read -n $''{{1,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read timeout target",
                format!("{base}read -t $''{{1,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read fd target",
                format!("{base}read -u $''{{0,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read array target",
                format!("{base}read -a $''{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace read target",
                format!("{base}read $''{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "ansi-c brace mapfile delimiter target",
                format!("{base}mapfile -d $''{{x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile delimiter suffix",
                format!("{base}mapfile -d {{x,pkgrel}}$'' <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile delimiter inside alternative",
                format!("{base}mapfile -d {{x,$''pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile quantum target",
                format!("{base}mapfile -c $''{{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile count target",
                format!("{base}mapfile -n $''{{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile origin target",
                format!("{base}mapfile -O $''{{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile skip target",
                format!("{base}mapfile -s $''{{1,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile fd target",
                format!("{base}mapfile -u $''{{0,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile target",
                format!("{base}mapfile $''{{x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace mapfile callback shift",
                format!("{base}mapfile -c 1 -d $''{{!,-C}} typeset <<<pkgrel=2\n"),
                "mapfile",
            ),
            (
                "ansi-c brace getopts optstring target",
                format!("{base}getopts $''{{a,pkgrel}} x -a\n"),
                "getopts",
            ),
            (
                "ansi-c brace getopts optstring suffix",
                format!("{base}getopts {{a,pkgrel}}$'' x -a\n"),
                "getopts",
            ),
            (
                "ansi-c brace getopts optstring inside alternative",
                format!("{base}getopts {{a,$''pkgrel}} x -a\n"),
                "getopts",
            ),
            (
                "ansi-c brace printf option separate",
                format!("{base}printf $''{{-v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "ansi-c brace printf option suffix",
                format!("{base}printf {{-v,pkgrel}}$'' 2\n"),
                "printf",
            ),
            (
                "ansi-c brace printf option inside alternative",
                format!("{base}printf {{-v,$''pkgrel}} 2\n"),
                "printf",
            ),
            (
                "ansi-c brace printf option attached",
                format!("{base}printf $''{{-vpkgrel,x}} 2\n"),
                "printf",
            ),
            (
                "ansi-c brace printf option after target",
                format!("{base}printf -v x $''{{-v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "ansi-c brace printf option unknown escape",
                format!("{base}printf {{$'\\x2d'v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "ansi-c brace test option",
                format!("{base}test $''{{-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "ansi-c brace test option suffix",
                format!("{base}test {{-v,a[pkgrel=2]}}$''\n"),
                "test",
            ),
            (
                "ansi-c brace test operand inside alternative",
                format!("{base}test {{-v,$''a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "ansi-c brace test conjunction operand",
                format!("{base}test x = x $''{{-a,-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "ansi-c brace test negated operand",
                format!("{base}test $''{{!,-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "ansi-c test unknown escape conjunction",
                format!("{base}test x = x $'\\x2d'a $''-v a[pkgrel=2]\n"),
                "test",
            ),
            (
                "translated brace read prompt target",
                format!("{base}read -p $\"\"{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "translated brace mapfile delimiter target",
                format!("{base}mapfile -d $\"\"{{x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "translated brace getopts optstring target",
                format!("{base}getopts $\"\"{{a,pkgrel}} x -a\n"),
                "getopts",
            ),
            (
                "translated brace printf option separate",
                format!("{base}printf $\"\"{{-v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "translated brace test option",
                format!("{base}test $\"\"{{-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "ansi-c brace declare name",
                format!("{base}declare $''{{x,pkgrel=2}}\n"),
                "declare",
            ),
            (
                "ansi-c brace unset name",
                format!("{base}unset $''{{-v,pkgrel}}\n"),
                "unset",
            ),
            (
                "ansi-c brace wait option",
                format!("{base}sleep 0.2 &\nwait $''{{-p,pkgrel}}\n"),
                "wait",
            ),
            (
                "ansi-c brace jobs option",
                format!("{base}sleep 0.2 &\njobs $''{{-x,let,pkgrel=2}}\n"),
                "jobs",
            ),
            (
                "ansi-c brace set mode",
                format!("{base}set $''{{-o,posix}}\n"),
                "shell mode",
            ),
            (
                "ansi-c brace shopt mode",
                format!("{base}shopt $''{{-s,lastpipe}}\n"),
                "shell mode",
            ),
            (
                "ansi-c brace let expression",
                format!("{base}let $''{{x,pkgrel=2}}\n"),
                "let",
            ),
            (
                "ansi-c glob read prompt shift",
                format!("{base}touch a pkgrel\nread -p $''[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "ansi-c glob read prompt suffix shift",
                format!("{base}touch a pkgrel\nread -p [a-z]*$'' x <<<2\n"),
                "read",
            ),
            (
                "ansi-c glob read prompt element shift",
                format!(
                    "{base}export LC_ALL=C\ntouch -- '!' 'a[pkgrel=2]'\nread -p $''[!x]* <<<99\n"
                ),
                "read",
            ),
            (
                "ansi-c glob mapfile delimiter shift",
                format!("{base}touch a pkgrel\nmapfile -d $''[a-z]* x <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c glob getopts optstring shift",
                format!("{base}touch a pkgrel\ngetopts $''[a-z]* x -a\n"),
                "getopts",
            ),
            (
                "ansi-c glob printf option separate",
                format!("{base}touch -- -v\nprintf $''[-]v pkgrel 2\n"),
                "printf",
            ),
            (
                "ansi-c glob printf option attached",
                format!("{base}touch -- -vpkgrel\nprintf $''[-]vpkgrel 2\n"),
                "printf",
            ),
            (
                "ansi-c glob printf option supply attached",
                format!("{base}export LC_ALL=C\ntouch -- -vpkgrel 2\nprintf $''[-a-z0-9]*\n"),
                "printf",
            ),
            (
                "ansi-c glob test option supply",
                format!("{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest $''[-a]*\n"),
                "test",
            ),
            (
                "ansi-c glob test conjunction supply",
                format!(
                    "{base}export LC_ALL=C\ntouch -- -a -v 'a[pkgrel=2]'\ntest x = x $''[-a]*\n"
                ),
                "test",
            ),
            (
                "translated glob read prompt shift",
                format!("{base}touch a pkgrel\nread -p $\"\"[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "translated glob printf option separate",
                format!("{base}touch -- -v\nprintf $\"\"[-]v pkgrel 2\n"),
                "printf",
            ),
            (
                "translated glob test option supply",
                format!("{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest $\"\"[-a]*\n"),
                "test",
            ),
            (
                "ansi-c glob mapfile callback shift",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d $''[!a-zA-Z]* typeset <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "ansi-c glob printf option supply separate element",
                format!(
                    "{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]' zzz\nprintf $''[-avz0-9\\[\\]=]*\n"
                ),
                "printf",
            ),
            (
                "ansi-c brace cap read prompt target",
                format!("{base}read -p $''{} <<<2\n", cap("prompt,pkgrel")),
                "read",
            ),
            (
                "ansi-c brace cap mapfile delimiter target",
                format!("{base}mapfile -d $''{} <<<2\n", cap("x,pkgrel")),
                "mapfile",
            ),
            (
                "ansi-c brace cap getopts optstring target",
                format!("{base}getopts $''{} x -a\n", cap("a,pkgrel")),
                "getopts",
            ),
            (
                "ansi-c brace cap printf option",
                format!("{base}printf $''{} 2\n", cap("-v,pkgrel")),
                "printf",
            ),
            (
                "ansi-c brace cap test option",
                format!("{base}test $''{}\n", cap("-v,a[pkgrel=2]")),
                "test",
            ),
            (
                "ansi-c brace cap test conjunction operand",
                format!("{base}test x = x $''{}\n", cap("-a,-v,a[pkgrel=2]")),
                "test",
            ),
            (
                "ansi-c brace depth read prompt target",
                format!("{base}read -p $''{} <<<2\n", deep("{prompt,pkgrel}")),
                "read",
            ),
            (
                "ansi-c brace depth mapfile delimiter target",
                format!("{base}mapfile -d $''{} <<<2\n", deep("{x,pkgrel}")),
                "mapfile",
            ),
            (
                "ansi-c brace depth getopts optstring target",
                format!("{base}getopts $''{} x -a\n", deep("{a,pkgrel}")),
                "getopts",
            ),
            (
                "ansi-c brace depth printf option",
                format!("{base}printf $''{} 2\n", deep("{-v,pkgrel}")),
                "printf",
            ),
            (
                "ansi-c brace depth test option",
                format!("{base}test $''{}\n", deep("{-v,a[pkgrel=2]}")),
                "test",
            ),
            (
                "translated brace declare name",
                format!("{base}declare $\"\"{{x,pkgrel=2}}\n"),
                "declare",
            ),
            (
                "translated brace unset name",
                format!("{base}unset $\"\"{{-v,pkgrel}}\n"),
                "unset",
            ),
            (
                "translated brace wait option",
                format!("{base}sleep 0.2 &\nwait $\"\"{{-p,pkgrel}}\n"),
                "wait",
            ),
            (
                "translated brace jobs option",
                format!("{base}sleep 0.2 &\njobs $\"\"{{-x,let,pkgrel=2}}\n"),
                "jobs",
            ),
            (
                "translated brace set mode",
                format!("{base}set $\"\"{{-o,posix}}\n"),
                "shell mode",
            ),
            (
                "translated brace shopt mode",
                format!("{base}shopt $\"\"{{-s,lastpipe}}\n"),
                "shell mode",
            ),
            (
                "translated brace let expression",
                format!("{base}let $\"\"{{x,pkgrel=2}}\n"),
                "let",
            ),
            (
                "translated brace read array target",
                format!("{base}read -a $\"\"{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "translated brace mapfile target",
                format!("{base}mapfile $\"\"{{x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c glob declare name",
                format!("{base}declare $''[a-z]*\n"),
                "declaration",
            ),
            (
                "ansi-c glob unset name",
                format!("{base}unset $''[a-z]*\n"),
                "unset",
            ),
            (
                "ansi-c glob wait option",
                format!("{base}sleep 0.2 &\nwait $''[-]p pkgrel\n"),
                "wait",
            ),
            (
                "ansi-c glob jobs option",
                format!("{base}sleep 0.2 &\njobs $''[-]x printf -v pkgrel 2\n"),
                "jobs",
            ),
            (
                "ansi-c glob set mode",
                format!("{base}set $''[-]o posix\n"),
                "shell mode",
            ),
            (
                "ansi-c glob shopt mode",
                format!("{base}shopt $''[-]s lastpipe\n"),
                "shell mode",
            ),
            (
                "ansi-c glob let expression",
                format!("{base}let $''[a-z]*\n"),
                "let",
            ),
            (
                "ansi-c brace command prefix",
                format!("{base}command $''{{printf,-v}} pkgrel 2\n"),
                "command word",
            ),
            (
                "ansi-c brace builtin prefix",
                format!("{base}builtin $''{{printf,-v}} pkgrel 2\n"),
                "command word",
            ),
            (
                "ansi-c brace time prefix",
                format!("{base}time $''{{printf,-v,pkgrel,2}}\n"),
                "command word",
            ),
            (
                "ansi-c brace mapfile second consumed word",
                format!("{base}mapfile -d x -d $''{{y,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "ansi-c glob printf option suffix",
                format!("{base}touch -- -v\nprintf [-]v$'' pkgrel 2\n"),
                "printf",
            ),
            (
                "ansi-c glob test option suffix",
                format!("{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest [-a]*$''\n"),
                "test",
            ),
            (
                "test ansi-c operator before comparison",
                format!("{base}test $''-v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test ansi-c operator before inequality",
                format!("{base}test $''-v a[pkgrel=2] != x\n"),
                "test",
            ),
            (
                "test ansi-c operator before equality",
                format!("{base}test $''-v a[pkgrel=2] == x\n"),
                "test",
            ),
            (
                "test ansi-c operator before numeric comparison",
                format!("{base}test $''-v a[pkgrel=2] -eq 1\n"),
                "test",
            ),
            (
                "test translated operator before comparison",
                format!("{base}test $\"-v\" a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test unknown escape operator before comparison",
                format!("{base}test $'\\x2d'v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test default fragment operator before comparison",
                format!("{base}test ${{z:-}}-v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test ansi-c operator after conjunction before comparison",
                format!("{base}test -n x -a $''-v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test ansi-c operator negated before comparison",
                format!("{base}test ! $''-v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test ansi-c operator parenthesised before comparison",
                format!("{base}test \\( $''-v a[pkgrel=2] = x \\)\n"),
                "test",
            ),
            (
                "test default fragment comparison",
                format!("{base}test $''-v a[pkgrel=2] ${{z:-}}= x\n"),
                "test",
            ),
            (
                "test default fragment conjunction",
                format!("{base}test x = x ${{z:-}}-a $''-v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "test default fragment negation",
                format!("{base}test ${{z:-}}! $''-v a[pkgrel=2] = x\n"),
                "test",
            ),
            (
                "default fragment brace read prompt target",
                format!("{base}read -p ${{z:-}}{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read no-colon target",
                format!("{base}read -p ${{z-}}{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "assign-default fragment brace read prompt target",
                format!("{base}read -p ${{z:=}}{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read nested target",
                format!("{base}read -p ${{z:-${{w:-}}}}{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read ansi-c prefix target",
                format!("{base}read -p ${{z:-}}$''{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read translated prefix target",
                format!("{base}read -p ${{z:-}}$\"\"{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read quoted prefix target",
                format!("{base}read -p \"${{z:-}}\"{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "alternate fragment brace read prompt target",
                format!("{base}z=1\nread -p ${{z:+}}{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read inside alternative",
                format!("{base}read -p {{prompt,${{z:-pkgrel}}}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read suffix",
                format!("{base}read -p {{prompt,pkgrel}}${{z:-}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read second consumed word",
                format!("{base}read -p x -p ${{z:-}}{{prompt,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read delimiter target",
                format!("{base}read -d ${{z:-}}{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read array target",
                format!("{base}read -a ${{z:-}}{{x,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace read option word",
                format!("{base}read ${{z:-}}{{-a,pkgrel}} <<<2\n"),
                "read",
            ),
            (
                "default fragment brace test option",
                format!("{base}test ${{z:-}}{{-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "assign-default fragment brace test option",
                format!("{base}test ${{z=}}{{-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "default fragment brace test conjunction operand",
                format!("{base}test x = x ${{z:-}}{{-a,-v,a[pkgrel=2]}}\n"),
                "test",
            ),
            (
                "default fragment brace mapfile delimiter target",
                format!("{base}mapfile -d ${{z:-}}{{x,pkgrel}} <<<2\n"),
                "mapfile",
            ),
            (
                "default fragment brace mapfile callback shift",
                format!("{base}mapfile -c 1 -d ${{z:-}}{{!,-C}} typeset <<<pkgrel=2\n"),
                "mapfile",
            ),
            (
                "default fragment brace getopts optstring target",
                format!("{base}getopts ${{z:-}}{{a,pkgrel}} x -a\n"),
                "getopts",
            ),
            (
                "default fragment brace printf option",
                format!("{base}printf ${{z:-}}{{-v,pkgrel}} 2\n"),
                "printf",
            ),
            (
                "default fragment brace wait option",
                format!("{base}sleep 0.2 &\nwait ${{z:-}}{{-p,pkgrel}}\n"),
                "wait",
            ),
            (
                "default fragment brace jobs option",
                format!("{base}sleep 0.2 &\njobs ${{z:-}}{{-x,printf,-v,pkgrel,2}}\n"),
                "jobs",
            ),
            (
                "default fragment brace declare name",
                format!("{base}declare ${{z:-}}{{x,pkgrel=2}}\n"),
                "declare",
            ),
            (
                "default fragment brace unset name",
                format!("{base}unset ${{z:-}}{{-v,pkgrel}}\n"),
                "unset",
            ),
            (
                "default fragment brace set mode",
                format!("{base}set ${{z:-}}{{-o,posix}}\n"),
                "shell mode",
            ),
            (
                "default fragment brace shopt mode",
                format!("{base}shopt ${{z:-}}{{-s,lastpipe}}\n"),
                "shell mode",
            ),
            (
                "default fragment brace cap read prompt target",
                format!("{base}read -p ${{z:-}}{} <<<2\n", cap("prompt,pkgrel")),
                "read",
            ),
            (
                "default fragment brace cap mapfile delimiter target",
                format!("{base}mapfile -d ${{z:-}}{} <<<2\n", cap("x,pkgrel")),
                "mapfile",
            ),
            (
                "default fragment brace cap getopts optstring target",
                format!("{base}getopts ${{z:-}}{} x -a\n", cap("a,pkgrel")),
                "getopts",
            ),
            (
                "default fragment brace cap test option",
                format!("{base}test ${{z:-}}{}\n", cap("-v,a[pkgrel=2]")),
                "test",
            ),
            (
                "default fragment brace depth read prompt target",
                format!("{base}read -p ${{z:-}}{} <<<2\n", deep("{prompt,pkgrel}")),
                "read",
            ),
            (
                "default fragment glob read prompt shift",
                format!("{base}touch a pkgrel\nread -p ${{z:-p}}[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "default fragment glob read empty fragment shift",
                format!("{base}touch a pkgrel\nread -p ${{z:-}}[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "default fragment glob read ansi-c prefix shift",
                format!("{base}touch a pkgrel\nread -p $''${{z:-p}}[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "default fragment glob read quoted prefix shift",
                format!("{base}touch a pkgrel\nread -p \"${{z:-p}}\"[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "alternate fragment glob read prompt shift",
                format!("{base}z=1\ntouch a pkgrel\nread -p ${{z:+p}}[a-z]* x <<<2\n"),
                "read",
            ),
            (
                "default fragment glob read class shift",
                format!("{base}touch a pkgrel\nread -p [${{z:-a}}-z]* x <<<2\n"),
                "read",
            ),
            (
                "default fragment glob mapfile delimiter shift",
                format!("{base}touch a pkgrel\nmapfile -d ${{z:-}}[a-z]* x <<<2\n"),
                "mapfile",
            ),
            (
                "default fragment glob getopts optstring shift",
                format!("{base}touch a pkgrel\ngetopts ${{z:-}}[a-z]* x -a\n"),
                "getopts",
            ),
            (
                "default fragment glob test option supply",
                format!("{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest ${{z:-}}[-a]*\n"),
                "test",
            ),
            (
                "default fragment glob test ansi-c prefix supply",
                format!(
                    "{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest $''${{z:-}}[-a]*\n"
                ),
                "test",
            ),
            (
                "alternate fragment glob test option supply",
                format!(
                    "{base}z=1\nexport LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest ${{z:+}}[-a]*\n"
                ),
                "test",
            ),
            (
                "default fragment glob test translated prefix supply",
                format!(
                    "{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]'\ntest $\"${{z:-}}\"[-a]*\n"
                ),
                "test",
            ),
            (
                "default fragment glob test conjunction supply",
                format!(
                    "{base}export LC_ALL=C\ntouch -- -a -v 'a[pkgrel=2]'\ntest x = x ${{z:-}}[-a]*\n"
                ),
                "test",
            ),
            (
                "default fragment glob mapfile callback shift",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d ${{z:-}}[!a-zA-Z]* typeset <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "default fragment glob printf option separate",
                format!("{base}touch -- -v\nprintf ${{z:-}}[-]v pkgrel 2\n"),
                "printf",
            ),
            (
                "default fragment glob wait option",
                format!("{base}sleep 0.2 &\ntouch -- -p\nwait ${{z:-}}[-]p pkgrel\n"),
                "wait",
            ),
            (
                "default fragment glob jobs option",
                format!("{base}sleep 0.2 &\ntouch -- -x\njobs ${{z:-}}[-]x printf -v pkgrel 2\n"),
                "jobs",
            ),
            (
                "glob jobs option supply let",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\nsleep 0.2 &\ntouch -- -x let 'pkgrel=2'\njobs [!d=]*\n"
                ),
                "jobs",
            ),
            (
                "glob jobs option supply mapfile",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\nsleep 0.2 &\ntouch -- -x mapfile pkgrel\njobs [!d]* <<<2\n"
                ),
                "jobs",
            ),
            (
                "glob jobs option supply eval",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\nsleep 0.2 &\ntouch -- -x eval 'pkgrel=2'\njobs [!d]*\n"
                ),
                "jobs",
            ),
            (
                "glob jobs option supply typeset",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\nsleep 0.2 &\ntouch -- -x typeset 'pkgrel=2'\njobs [!d]*\n"
                ),
                "jobs",
            ),
            (
                "glob mapfile callback shift typeset",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d [!a-zA-Z]* typeset <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob mapfile callback shift export",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d [!a-zA-Z]* export <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob mapfile callback shift readonly",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d [!a-zA-Z]* readonly <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob mapfile callback shift let",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d [!a-zA-Z]* let <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob mapfile callback shift declare",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C\nmapfile -c 1 -d [!a-zA-Z]* declare <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob mapfile callback shift pattern callback",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C typeset\nmapfile -c 1 -d [!a-zA-Z]* [a-z]* <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob mapfile callback supply",
                format!(
                    "{base}export LC_ALL=C\nmkdir sub\ncd sub\ntouch -- '!' -C typeset\nmapfile -c 1 -d [!deprs]* <<<pkgrel=2\n"
                ),
                "mapfile",
            ),
            (
                "glob read prompt element shift",
                format!("{base}export LC_ALL=C\ntouch -- '!' 'a[pkgrel=2]'\nread -p [!x]* <<<99\n"),
                "read",
            ),
            (
                "glob read prompt element class shift",
                format!("{base}touch 'a[pkgrel=2]' 'b[pkgrel=2]'\nread -p [a-c]* x <<<99\n"),
                "read",
            ),
            (
                "glob printf option supply separate element",
                format!(
                    "{base}export LC_ALL=C\ntouch -- -v 'a[pkgrel=2]' zzz\nprintf [-avz0-9\\[\\]=]*\n"
                ),
                "printf",
            ),
            (
                "glob printf prompt negated other case",
                format!("{base}touch PS4\nprintf -v P[!s]4 '%s' '$((pkgrel=2)) '\n"),
                "printf",
            ),
            (
                "prompt in package assignment",
                format!("{base}package() {{\n  PS4='$((pkgrel=2)) '\n  set -x\n  :\n}}\n"),
                "PS4",
            ),
            (
                "prompt declare global in package",
                format!("{base}package() {{\n  declare -g PS4='$((pkgrel=2)) '\n}}\n"),
                "PS4",
            ),
            (
                "prompt read array target",
                format!("{base}read -a PS4 <<<x\n"),
                "PS4",
            ),
            (
                "prompt select variable",
                format!("{base}select PS4 in x; do break; done <<<1\n"),
                "refusing",
            ),
            (
                "prompt element assign-default",
                format!("{base}: ${{PS4[0]:='$((pkgrel=2)) '}}\n"),
                "PS4",
            ),
            (
                "prompt concatenated value",
                format!("{base}PS4='$((pkgrel''=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt ansi-c value",
                format!("{base}PS4=$'$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt ternary",
                format!("{base}PS4='$((1?pkgrel=2:0)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "integer in package assignment",
                format!("{base}package() {{\n  RANDOM='pkgrel=2'\n}}\n"),
                "RANDOM",
            ),
            (
                "integer concatenated value",
                format!("{base}RANDOM='pkg'rel=2\n"),
                "RANDOM",
            ),
            (
                "integer translated value",
                format!("{base}RANDOM=$\"pkgrel=2\"\n"),
                "RANDOM",
            ),
            (
                "integer ternary",
                format!("{base}RANDOM='1?pkgrel=2:0'\n"),
                "RANDOM",
            ),
            (
                "integer element printf target",
                format!("{base}printf -v 'RANDOM[0]' '%s' 'pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "nameref quoted prompt target",
                format!("{base}declare -n 'r=PS4'\nr='$((pkgrel=2)) '\n"),
                "PS4",
            ),
            (
                "nameref element prompt target",
                format!("{base}declare -n r='PS4[0]'\n"),
                "PS4",
            ),
            (
                "prompt assignment",
                format!("{base}PS4='$((pkgrel=2)) '\nset -x\n:\nset +x\n"),
                "PS4",
            ),
            (
                "prompt subscript",
                format!("{base}PS4='${{a[pkgrel=2]}} '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt default fragment",
                format!("{base}PS4='${{a[${{z:-pkg}}rel[0]=2]}} '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt assign-default expansion",
                format!("{base}PS4='${{pkgrel:=2}} '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt old arithmetic",
                format!("{base}PS4='$[pkgrel=2] '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt quoted subscript name",
                format!("{base}PS4='${{a[\"pkgrel\"=2]}} '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt single-quoted expansion",
                format!("{base}PS4=\"'$((pkgrel=2))' \"\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt append",
                format!("{base}PS4='+ '\nPS4+='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt element",
                format!("{base}PS4[0]='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt declare",
                format!("{base}declare PS4='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt typeset",
                format!("{base}typeset PS4='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt export",
                format!("{base}export PS4='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt readonly",
                format!("{base}readonly PS4='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt quoted declaration",
                format!("{base}declare 'PS4=$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt local in package",
                format!("{base}package() {{\n  local PS4='$((pkgrel=2)) '\n  set -x\n  :\n}}\n"),
                "PS4",
            ),
            (
                "prompt printf target",
                format!("{base}printf -v PS4 '%s' '$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt read target",
                format!("{base}read -r PS4 <<<'$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt mapfile target",
                format!("{base}mapfile -t PS4 <<<'$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt getopts target",
                format!("{base}getopts a PS4 -a\n"),
                "PS4",
            ),
            ("prompt wait target", format!("{base}wait -p PS4\n"), "PS4"),
            (
                "prompt for variable",
                format!("{base}for PS4 in '$((pkgrel=2)) '; do set -x; :; done\n"),
                "PS4",
            ),
            (
                "prompt nameref target",
                format!("{base}declare -n r=PS4\nr='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt assign-default",
                format!("{base}unset PS4\n: ${{PS4:='$((pkgrel=2)) '}}\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt value fragment",
                format!("{base}PS4=${{z:-'$((pkgrel=2)) '}}\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt command output literal",
                format!("{base}PS4=$(echo '$((pkgrel=2)) ')\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt prefix to function",
                format!("{base}package() {{\n  set -x\n  :\n}}\nPS4='$((pkgrel=2)) ' package\n"),
                "PS4",
            ),
            (
                "prompt time assignment",
                format!("{base}time PS4='$((pkgrel=2)) '\nset -x\n:\n"),
                "PS4",
            ),
            (
                "prompt fd allocation",
                format!("{base}true {{PS4}}>/dev/null\n"),
                "PS4",
            ),
            (
                "integer RANDOM",
                format!("{base}RANDOM='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer SRANDOM",
                format!("{base}SRANDOM='pkgrel=2'\n"),
                "SRANDOM",
            ),
            (
                "integer HISTCMD",
                format!("{base}HISTCMD='pkgrel=2'\n"),
                "HISTCMD",
            ),
            (
                "integer OPTIND",
                format!("{base}OPTIND='pkgrel=2'\n"),
                "OPTIND",
            ),
            (
                "integer append",
                format!("{base}RANDOM+='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer unquoted",
                format!("{base}RANDOM=pkgrel=2\n"),
                "RANDOM",
            ),
            (
                "integer subscript text",
                format!("{base}RANDOM='a[pkgrel=2]'\n"),
                "RANDOM",
            ),
            (
                "integer declare",
                format!("{base}declare RANDOM='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer export",
                format!("{base}export RANDOM='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer readonly",
                format!("{base}readonly RANDOM='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer typeset",
                format!("{base}typeset RANDOM='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer quoted declaration",
                format!("{base}declare 'RANDOM=pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer printf target",
                format!("{base}printf -v RANDOM '%s' 'pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer read target",
                format!("{base}read -r RANDOM <<<'pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer for variable",
                format!("{base}for RANDOM in 'pkgrel=2'; do :; done\n"),
                "RANDOM",
            ),
            (
                "integer mapfile target",
                format!("{base}mapfile -t RANDOM <<<'pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer getopts target",
                format!("{base}getopts a RANDOM -a\n"),
                "RANDOM",
            ),
            (
                "integer wait target",
                format!("{base}wait -p RANDOM\n"),
                "RANDOM",
            ),
            (
                "integer nameref target",
                format!("{base}declare -n r=RANDOM\nr='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer element",
                format!("{base}RANDOM[0]='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer value fragment",
                format!("{base}RANDOM=${{z:-pkg}}rel=2\n"),
                "RANDOM",
            ),
            (
                "integer ansi-c encoded",
                format!("{base}RANDOM=$'pkgrel\\x3d2'\n"),
                "RANDOM",
            ),
            (
                "integer command output literal",
                format!("{base}RANDOM=$(echo pkgrel=2)\n"),
                "RANDOM",
            ),
            (
                "integer time assignment",
                format!("{base}time RANDOM='pkgrel=2'\n"),
                "RANDOM",
            ),
            (
                "integer fd allocation",
                format!("{base}true {{RANDOM}}>/dev/null\n"),
                "RANDOM",
            ),
        ] {
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                error.to_string().contains(shape),
                "{name}: {error} does not name {shape}"
            );
        }
        for (name, pkgbuild) in [
            (
                "quoted glob target",
                format!("{base}printf -v 'pkgre[l]' 2\n"),
            ),
            (
                "escaped glob target",
                format!("{base}printf -v pkgre\\[l\\] 2\n"),
            ),
            (
                "partially quoted glob target",
                format!("{base}printf -v pkgre'[l]' 2\n"),
            ),
            (
                "double-quoted glob target",
                format!("{base}printf -v \"pkgre[l]\" 2\n"),
            ),
            (
                "glob target cannot match",
                format!("{base}printf -v pkgre[x] 2\n"),
            ),
            ("element target", format!("{base}printf -v other[0] 2\n")),
            (
                "glob equivalence target cannot match",
                format!("{base}printf -v pkgre[[=x=]] 2\n"),
            ),
            (
                "glob collating target cannot match",
                format!("{base}printf -v pkgre[[.x.]] 2\n"),
            ),
            (
                "glob negated equivalence target cannot match",
                format!("{base}printf -v pkgre[![=l=]] 2\n"),
            ),
            (
                "glob negated collating target cannot match",
                format!("{base}printf -v pkgre[![.l.]] 2\n"),
            ),
            (
                "glob unknown posix target cannot match",
                format!("{base}printf -v pkgre[[:foo:]] 2\n"),
            ),
            (
                "glob unknown posix extra target cannot match",
                format!("{base}printf -v pkgre[[:foo:]x] 2\n"),
            ),
            (
                "glob negated word target cannot match",
                format!("{base}printf -v pkgre[![:word:]] 2\n"),
            ),
            (
                "glob negated ascii target cannot match",
                format!("{base}printf -v pkgre[![:ascii:]] 2\n"),
            ),
            (
                "glob negated alpha equivalence cannot match",
                format!("{base}printf -v pkgre[![:alpha:][=x=]] 2\n"),
            ),
            (
                "quoted equivalence glob target",
                format!("{base}printf -v 'pkgre[[=l=]]' 2\n"),
            ),
            (
                "escaped equivalence glob target",
                format!("{base}printf -v pkgre\\[\\[=l=\\]\\] 2\n"),
            ),
            (
                "glob equivalence range low cannot match",
                format!("{base}printf -v pkgre[[=a=]-z] 2\n"),
            ),
            (
                "glob plain range digit bound cannot match",
                format!("{base}export LC_ALL=cs_CZ.UTF-8\ntouch pkgrel\nprintf -v pkgre[a-0] 2\n"),
            ),
            (
                "glob plain negated range tilde bound cannot match",
                format!("{base}export LC_ALL=en_US.UTF-8\ntouch pkgrel\nprintf -v pkgre[!a-~] 2\n"),
            ),
            (
                "glob equivalence range high cannot match",
                format!("{base}printf -v pkgre[a-[=z=]] 2\n"),
            ),
            (
                "glob printf option cannot match",
                format!("{base}touch -- -xpkgrel\nprintf [-]xpkgrel 2\n"),
            ),
            (
                "glob printf option attached no format cannot assign",
                format!("{base}touch -- -vpkgrel\nprintf [-]vpkgrel\n"),
            ),
            (
                "glob printf option separate no format cannot assign",
                format!("{base}touch -- -v\nprintf [-]v pkgrel\n"),
            ),
            (
                "glob printf option after dashdash cannot match",
                format!("{base}touch -- -vpkgrel\nprintf -- [-]vpkgrel 2\n"),
            ),
            (
                "glob wait option cannot match",
                format!("{base}touch -- -xpkgrel\nwait [-]xpkgrel\n"),
            ),
            (
                "glob wait option separate alone cannot assign",
                format!("{base}touch -- -p\nwait [-]p\n"),
            ),
            (
                "glob jobs option cannot match",
                format!("{base}touch -- -l\njobs [-]l\n"),
            ),
            (
                "glob jobs option alone cannot assign",
                format!("{base}touch -- -x\njobs [-]x\n"),
            ),
            (
                "glob test option cannot match",
                format!("{base}touch -- -x\ntest [-]x 'a[pkgrel=2]'\n"),
            ),
            (
                "brace printf format cannot assign",
                format!("{base}printf {{%s,x}} hi\n"),
            ),
            (
                "brace printf dashdash cannot assign",
                format!("{base}printf -- {{-v,pkgrel}} 2\n"),
            ),
            (
                "brace read prompt cannot assign",
                format!("{base}read -p {{prompt,x}} <<<2\n"),
            ),
            (
                "glob read prompt cannot match",
                format!("{base}touch aa ab\nread -p [a-c][a-c] x <<<2\n"),
            ),
            (
                "brace mapfile delimiter cannot assign",
                format!("{base}mapfile -d {{x,y}} <<<2\n"),
            ),
            (
                "glob mapfile delimiter cannot match",
                format!("{base}touch a b\nmapfile -d [a-c]* x <<<2\n"),
            ),
            (
                "brace getopts optstring cannot assign",
                format!("{base}getopts {{a,b}} x -a\n"),
            ),
            (
                "brace set positional cannot assign",
                format!("{base}set {{--,x}}\n"),
            ),
            (
                "glob set option cannot match",
                format!("{base}touch -- -x\nset [-]x\n"),
            ),
            (
                "brace shopt query cannot assign",
                format!("{base}shopt {{-q,nullglob}}\n"),
            ),
            (
                "brace shopt modelled mode cannot assign",
                format!("{base}shopt {{-s,nullglob}}\n"),
            ),
            (
                "glob shopt query cannot match",
                format!("{base}touch -- -q\nshopt *q nullglob\n"),
            ),
            (
                "brace declare names cannot assign",
                format!("{base}declare {{x,y}}\n"),
            ),
            (
                "brace unset names cannot assign",
                format!("{base}unset {{x,y}}\n"),
            ),
            (
                "brace wait flags cannot assign",
                format!("{base}sleep 0.2 &\nwait {{-n,-f}}\n"),
            ),
            (
                "brace wait jobspec cannot assign",
                format!("{base}sleep 0.2 &\nwait %1 {{-p,pkgrel}}\n"),
            ),
            (
                "brace jobs listing cannot assign",
                format!("{base}jobs {{-l,-n}}\n"),
            ),
            (
                "brace test read cannot assign",
                format!("{base}test {{-n,x}}\n"),
            ),
            (
                "brace cap echo cannot assign",
                format!("{base}echo {}\n", cap("pkgrel=2")),
            ),
            (
                "brace cap printf dashdash cannot assign",
                format!("{base}printf -- {} 2\n", cap("-v,pkgrel")),
            ),
            (
                "brace cap printf argument cannot assign",
                format!("{base}printf '%s\\n' {}\n", cap("-v,pkgrel")),
            ),
            (
                "brace depth echo cannot assign",
                format!("{base}echo {}\n", deep("{pkgrel=2}")),
            ),
            (
                "ansi-c brace echo cannot assign",
                format!("{base}echo $''{{pkgrel=2,x}}\n"),
            ),
            (
                "ansi-c brace printf dashdash cannot assign",
                format!("{base}printf -- $''{{-v,pkgrel}} 2\n"),
            ),
            (
                "ansi-c brace printf argument cannot assign",
                format!("{base}printf '%s\\n' $''{{-v,pkgrel}}\n"),
            ),
            (
                "ansi-c brace read prompt cannot assign",
                format!("{base}read -p $''{{prompt,x}} <<<2\n"),
            ),
            (
                "ansi-c brace mapfile delimiter cannot assign",
                format!("{base}mapfile -d $''{{x,y}} <<<2\n"),
            ),
            (
                "ansi-c brace getopts optstring cannot assign",
                format!("{base}getopts $''{{a,b}} x -a\n"),
            ),
            (
                "ansi-c brace getopts target extra cannot assign",
                format!("{base}getopts a $''{{x,pkgrel}} -a\n"),
            ),
            (
                "ansi-c brace printf format cannot assign",
                format!("{base}printf $''{{%s,x}} hi\n"),
            ),
            (
                "ansi-c brace test read cannot assign",
                format!("{base}test $''{{-n,x}}\n"),
            ),
            (
                "ansi-c brace declare names cannot assign",
                format!("{base}declare $''{{x,y}}\n"),
            ),
            (
                "ansi-c brace unset names cannot assign",
                format!("{base}unset $''{{x,y}}\n"),
            ),
            (
                "ansi-c brace wait flags cannot assign",
                format!("{base}sleep 0.2 &\nwait $''{{-n,-f}}\n"),
            ),
            (
                "ansi-c brace jobs listing cannot assign",
                format!("{base}jobs $''{{-l,-n}}\n"),
            ),
            (
                "ansi-c brace set positional cannot assign",
                format!("{base}set $''{{--,x}}\n"),
            ),
            (
                "ansi-c brace shopt query cannot assign",
                format!("{base}shopt $''{{-q,nullglob}}\n"),
            ),
            (
                "ansi-c glob read prompt cannot match",
                format!("{base}touch aa ab\nread -p $''[a-c][a-c] x <<<2\n"),
            ),
            (
                "ansi-c glob mapfile delimiter cannot match",
                format!("{base}touch a b\nmapfile -d $''[a-c]* x <<<2\n"),
            ),
            (
                "ansi-c glob printf option cannot match",
                format!("{base}touch -- -xpkgrel\nprintf $''[-]xpkgrel 2\n"),
            ),
            (
                "ansi-c glob test option cannot match",
                format!("{base}touch -- -x\ntest $''[-]x\n"),
            ),
            (
                "ansi-c quoted glob printf format cannot assign",
                format!("{base}printf $'[-]v' pkgrel 2\n"),
            ),
            (
                "ansi-c brace cap echo cannot assign",
                format!("{base}echo $''{}\n", cap("pkgrel=2")),
            ),
            (
                "ansi-c brace depth echo cannot assign",
                format!("{base}echo $''{}\n", deep("{pkgrel=2}")),
            ),
            (
                "ansi-c brace cap printf dashdash cannot assign",
                format!("{base}printf -- $''{} 2\n", cap("-v,pkgrel")),
            ),
            (
                "ansi-c brace depth printf dashdash cannot assign",
                format!("{base}printf -- $''{} 2\n", deep("{-v,pkgrel}")),
            ),
            (
                "default fragment brace echo cannot assign",
                format!("{base}echo ${{z:-}}{{pkgrel=2,x}}\n"),
            ),
            (
                "default fragment brace printf dashdash cannot assign",
                format!("{base}printf -- ${{z:-}}{{-v,pkgrel}} 2\n"),
            ),
            (
                "default fragment brace read prompt cannot assign",
                format!("{base}read -p ${{z:-}}{{prompt,x}} <<<2\n"),
            ),
            (
                "default fragment brace mapfile delimiter cannot assign",
                format!("{base}mapfile -d ${{z:-}}{{x,y}} <<<2\n"),
            ),
            (
                "default fragment brace getopts optstring cannot assign",
                format!("{base}getopts ${{z:-}}{{a,b}} x -a\n"),
            ),
            (
                "default fragment brace printf format cannot assign",
                format!("{base}printf ${{z:-}}{{%s,x}} hi\n"),
            ),
            (
                "default fragment brace test read cannot assign",
                format!("{base}test ${{z:-}}{{-n,x}}\n"),
            ),
            (
                "default fragment brace cap echo cannot assign",
                format!("{base}echo ${{z:-}}{}\n", cap("pkgrel=2")),
            ),
            (
                "default fragment brace cap printf dashdash cannot assign",
                format!("{base}printf -- ${{z:-}}{} 2\n", cap("-v,pkgrel")),
            ),
            (
                "default fragment glob read prompt cannot match",
                format!("{base}touch aa ab\nread -p ${{z:-}}[a-c][a-c] x <<<2\n"),
            ),
            (
                "default fragment glob echo cannot assign",
                format!("{base}echo ${{z:-}}[a-z]*\n"),
            ),
            (
                "default fragment glob printf dashdash cannot assign",
                format!("{base}printf -- ${{z:-}}[-]v pkgrel 2\n"),
            ),
            (
                "test ordinary string comparison cannot assign",
                format!("{base}test $x = y\n"),
            ),
            (
                "test default fragment comparison cannot assign",
                format!("{base}test x ${{z:-}}= x\n"),
            ),
            (
                "test trailing literal word cannot assign",
                format!("{base}test $''-v a[pkgrel=2] foo\n"),
            ),
            (
                "carried brace read prompt residual",
                format!("{base}read -p {{prompt,pkgrel}}$x <<<2\n"),
            ),
            (
                "carried glob read prompt residual",
                format!("{base}touch a pkgrel\nread -p $x[a-z]* y <<<2\n"),
            ),
            (
                "glob jobs option supply cannot match command",
                format!("{base}touch -- -x\njobs [-x] printf -v pkgrel 2\n"),
            ),
            (
                "glob mapfile callback shift cannot match callback",
                format!(
                    "{base}export LC_ALL=C\ntouch -- '!' -C\nmapfile -c 1 -d [!a-zA-Z_.I]* -t <<<x\n"
                ),
            ),
            (
                "glob printf format cannot match",
                format!("{base}touch a b\nprintf [a-c]* x\n"),
            ),
            (
                "glob wait jobspec cannot match",
                format!("{base}touch a b\nwait [a-c]*\n"),
            ),
            (
                "glob jobs jobspec cannot match",
                format!("{base}touch a b\njobs [a-c]* printf -v pkgrel 2\n"),
            ),
            (
                "glob negated same case cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[!l] 2\n"),
            ),
            (
                "glob negated both cases cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[!lL] 2\n"),
            ),
            (
                "glob negated equivalence same case cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[![=l=]] 2\n"),
            ),
            (
                "glob negated lower posix cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[![:lower:]] 2\n"),
            ),
            (
                "glob negated alpha posix cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[![:alpha:]] 2\n"),
            ),
            (
                "glob negated lower range cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[!a-z] 2\n"),
            ),
            (
                "glob folded literal negated other case cannot match",
                format!("{base}touch pkgrel\nprintf -v PKGRE[!L] 2\n"),
            ),
            (
                "glob mixed literal negated same case cannot match",
                format!("{base}touch pkgrel\nprintf -v PKGRe[!l] 2\n"),
            ),
            (
                "glob bracket collating cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[.].]] 2\n"),
            ),
            (
                "glob bracket equivalence cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[=]=]] 2\n"),
            ),
            (
                "glob bracket-open collating cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[.[.]] 2\n"),
            ),
            (
                "glob bracket-open equivalence cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[=[=]] 2\n"),
            ),
            (
                "glob class bracket-open cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[] 2\n"),
            ),
            (
                "glob class bracket first cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[]] 2\n"),
            ),
            (
                "glob class bracket first extra cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[]x] 2\n"),
            ),
            (
                "glob class open extra cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[x] 2\n"),
            ),
            (
                "glob class extra open cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[x[] 2\n"),
            ),
            (
                "glob upper posix cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[:upper:]] 2\n"),
            ),
            (
                "glob digit posix cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[:digit:]] 2\n"),
            ),
            (
                "glob punct posix cannot match",
                format!("{base}touch pkgrel\nprintf -v pkgre[[:punct:]] 2\n"),
            ),
            (
                "glob quoted bracket collating cannot match",
                format!("{base}touch pkgrel\nprintf -v 'pkgre[[.].]]' 2\n"),
            ),
            (
                "glob unset bracket collating cannot match",
                format!("{base}touch pkgrel\nunset pkgre[[.].]]\n"),
            ),
            (
                "glob read bracket collating cannot match",
                format!("{base}touch pkgrel\nread -r pkgre[[.].]] <<<2\n"),
            ),
            (
                "glob mapfile bracket collating cannot match",
                format!("{base}touch pkgrel\nmapfile -t pkgre[[.].]] <<<2\n"),
            ),
            (
                "glob getopts bracket collating cannot match",
                format!("{base}touch pkgrel\ngetopts a pkgre[[.].]] -a\n"),
            ),
            (
                "glob wait bracket collating cannot match",
                format!("{base}touch pkgrel\nwait -p pkgre[[.].]]\n"),
            ),
            (
                "nameref bracket collating cannot match",
                format!("{base}declare -n r=pkgre[[.].]]\nr=2\n"),
            ),
            (
                "glob malformed equivalence cannot match",
                format!("{base}printf -v pkgre[[=l]] 2\n"),
            ),
            (
                "glob malformed equivalence negation cannot match",
                format!("{base}printf -v pkgre[![=l]] 2\n"),
            ),
            (
                "glob unknown posix negation cannot match",
                format!("{base}printf -v pkgre[![:foo:]l] 2\n"),
            ),
            (
                "glob nocase equivalence cannot match",
                format!("{base}shopt -s nocaseglob\nprintf -v PKGRE[[=X=]] 2\n"),
            ),
            (
                "partially quoted equivalence glob target",
                format!("{base}printf -v pkgre'[[=l=]]' 2\n"),
            ),
            (
                "nameref equivalence element target",
                format!("{base}declare -n r=pkgre[[=l=]]\nr=2\n"),
            ),
            (
                "declaration assignment glob spelling",
                format!("{base}declare pkgre[l]=2\n"),
            ),
            (
                "nameref element target",
                format!("{base}declare -n r=pkgre[l]\nr=2\n"),
            ),
            (
                "prompt plain",
                format!("{base}PS4='+ '\nset -x\n:\nset +x\n"),
            ),
            ("xtrace alone", format!("{base}set -x\n:\nset +x\n")),
            (
                "prompt literal text",
                format!("{base}PS4='pkgrel=2 '\nset -x\n:\n"),
            ),
            (
                "prompt line read",
                format!("{base}PS4='+ $LINENO '\nset -x\n:\n"),
            ),
            (
                "prompt command substitution",
                format!("{base}PS4='$(pkgrel=2) '\nset -x\n:\n"),
            ),
            (
                "prompt carried value",
                format!("{base}x='$((pkgrel=2)) '\nPS4=$x\nset -x\n:\n"),
            ),
            (
                "prompt pattern literal",
                format!("{base}PS4='${{x/pkgrel=2/z}} '\nset -x\n:\n"),
            ),
            (
                "prompt indirect read",
                format!("{base}r=pkgrel\nPS4='${{!r}} '\nset -x\n:\n"),
            ),
            (
                "interactive prompts",
                format!(
                    "{base}PS0='$((pkgrel=2)) '\nPS1='$((pkgrel=2)) '\nPS2='$((pkgrel=2)) '\nPS3='$((pkgrel=2)) '\nPROMPT_COMMAND='pkgrel=2'\n"
                ),
            ),
            (
                "time format",
                format!("{base}TIMEFORMAT='$((pkgrel=2))'\ntime :\n"),
            ),
            (
                "startup file names",
                format!("{base}BASH_ENV='pkgrel=2'\nENV='pkgrel=2'\n"),
            ),
            (
                "read prompt",
                format!("{base}read -p '$((pkgrel=2)) ' x <<<hi\n"),
            ),
            (
                "integer seed",
                format!("{base}RANDOM=1\nSRANDOM=1\nHISTCMD=1\nOPTIND=1\n"),
            ),
            (
                "other specials",
                format!(
                    "{base}SECONDS='pkgrel=2'\nLINENO='pkgrel=2'\nCOLUMNS='pkgrel=2'\nLINES='pkgrel=2'\nHISTSIZE='pkgrel=2'\nHISTFILESIZE='pkgrel=2'\nMAILCHECK='pkgrel=2'\nTMOUT='pkgrel=2'\nOPTERR='pkgrel=2'\nSHLVL='pkgrel=2'\nCOMP_CWORD='pkgrel=2'\n"
                ),
            ),
            (
                "integer carried value",
                format!("{base}x='pkgrel=2'\nRANDOM=$x\n"),
            ),
            (
                "integer encoded command output",
                format!("{base}RANDOM=$(printf 'pkgrel\\x3d2')\n"),
            ),
            ("unset judged specials", format!("{base}unset PS4 RANDOM\n")),
            (
                "declare judged specials",
                format!("{base}declare PS4 RANDOM\nexport RANDOM\n"),
            ),
        ] {
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.artifact_specs()
                    .iter()
                    .any(|spec| spec.pattern().contains("6.1")),
                "{name}"
            );
        }
    }

    #[test]
    fn release_stamp_models_arithmetic_reads_and_header_word_forms() {
        // Ordinary reads in the same positions stay
        // modelled: a numeric or reading offset, a `-v`
        // read of `pkgrel` or an element, a quoted
        // declaration element, a string literal naming no
        // assignment, and ANSI-C, translated, and indirect
        // forms in header value and argument position. The
        // arithmetic value-evaluation residual is modelled
        // by the stated bound: a value carried in a
        // variable and arithmetic-evaluated is not judged,
        // and the exact artifact names backstop it.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\nx=abcdef\na=(10 20 30)\n";
        for (name, pkgbuild) in [
            ("expansion offset read", format!("{base}echo ${{x:1:2}}\n")),
            (
                "expansion offset pkgrel read",
                format!("{base}echo ${{x:pkgrel+1:1}}\n"),
            ),
            (
                "expansion default word",
                format!("{base}echo ${{z:-pkgrel=2}}\n"),
            ),
            (
                "expansion assign other word",
                format!("{base}echo ${{z:=pkgrel=2}}\n"),
            ),
            ("test -v pkgrel read", format!("{base}[[ -v pkgrel ]]\n")),
            ("test -v element read", format!("{base}[[ -v a[0] ]]\n")),
            (
                "bracket -v element read",
                format!("{base}[ -v \"a[0]\" ]\n"),
            ),
            (
                "test builtin -v element read",
                format!("{base}test -v a[0]\n"),
            ),
            ("test builtin -v read", format!("{base}test -v pkgrel\n")),
            (
                "declare quoted element",
                format!("{base}declare 'a[0]=x'\n"),
            ),
            (
                "declare double-quoted element",
                format!("{base}declare \"a[0]=99\"\n"),
            ),
            ("arithmetic string read", format!("{base}((y=\"1+2\"))\n")),
            ("header ansi-c value", format!("{base}y=$'hello\\n'\n")),
            ("header translated value", format!("{base}y=$\"hello\"\n")),
            (
                "header indirect read",
                format!("{base}r=pkgrel\ny=${{!r}}\n"),
            ),
            (
                "header ansi-c argument",
                format!("{base}echo $'hello\\n'\n"),
            ),
            (
                "printf ansi-c format",
                format!("{base}printf $'%s\\n' hello\n"),
            ),
            (
                "bracket string comparison",
                format!("{base}[ \"$x\" = y ]\n"),
            ),
            ("bracket non-empty read", format!("{base}[ -n \"$x\" ]\n")),
            (
                "declare quoted element name only",
                format!("{base}declare \"a[pkgrel=2]\"\n"),
            ),
            (
                "test -v quoted pkgrel read",
                format!("{base}[[ -v \"pkgrel\" ]]\n"),
            ),
            (
                "printf translated format",
                format!("{base}printf $\"hello %s\\n\" x\n"),
            ),
            (
                "expansion pattern word",
                format!("{base}echo ${{x/pkgrel=2/y}}\n"),
            ),
            (
                "arithmetic value residual expansion",
                format!("{base}v='pkgrel=2'\necho $((v))\n"),
            ),
            (
                "arithmetic value residual let",
                format!("{base}v='pkgrel=2'\nlet v\n"),
            ),
            (
                "arithmetic value residual test",
                format!("{base}v='pkgrel=2'\n[[ v -eq 2 ]]\n"),
            ),
            (
                "arithmetic value residual offset",
                format!("{base}v='pkgrel=2'\necho ${{x:v:1}}\n"),
            ),
            (
                "arithmetic value residual subscript",
                format!("{base}v='pkgrel=2'\na[v]=99\n"),
            ),
            (
                "arithmetic value residual printf target",
                format!("{base}v='pkgrel=2'\nprintf -v 'a[v]' 99\n"),
            ),
            (
                "arithmetic value residual unset",
                format!("{base}v='pkgrel=2'\nunset 'a[v]'\n"),
            ),
            (
                "arithmetic value residual optind",
                format!("{base}v='pkgrel=2'\nOPTIND=$v\ngetopts a o\n"),
            ),
            (
                "arithmetic value residual",
                format!("{base}v='pkgrel=2'\n((v))\n"),
            ),
            (
                "assignment subscript quoted index read",
                format!("{base}a[\"0\"]=99\n"),
            ),
            (
                "test -v quoted element read",
                format!("{base}[[ -v a[\"0\"] ]]\n"),
            ),
            (
                "test -v quoted pkgrel subscript read",
                format!("{base}test -v 'a[\"pkgrel\"]'\n"),
            ),
            (
                "arithmetic quoted pkgrel comparison",
                format!("{base}((x=\"pkgrel\"==1))\n"),
            ),
            (
                "arithmetic pkgrel read assignment",
                format!("{base}((x=pkgrel))\n"),
            ),
            (
                "arithmetic pkgrel negation read",
                format!("{base}((x=-pkgrel))\n"),
            ),
            (
                "printf ansi-c -v no target",
                format!("{base}printf $'-v'\n"),
            ),
            (
                "printf merged ansi-c -v no target",
                format!("{base}printf $'-'v\n"),
            ),
            (
                "printf dashdash -v format",
                format!("{base}printf -- -v pkgrel\n"),
            ),
            // Ordinary nested subscript reads stay
            // modelled: matching the closing bracket by
            // depth judges the operator after the whole
            // subscript, and a read carries none. A
            // nested assignment text as a declaration
            // value or a name-only element evaluates no
            // subscript.
            (
                "declare nested subscript read",
                format!("{base}b=(0 0)\ndeclare 'a[b[0]]=x'\n"),
            ),
            (
                "declare nested subscript offset read",
                format!("{base}b=(0 0)\ndeclare 'a[b[0]+1]=x'\n"),
            ),
            (
                "declare quoted nested index read",
                format!("{base}b=(0 0)\ndeclare 'a[\"b[0]\"]=x'\n"),
            ),
            (
                "declare nested subscript value string",
                format!("{base}b=(0 0)\ndeclare 'q=a[pkgrel[b[0]]=2]'\n"),
            ),
            (
                "declare nested subscript name only",
                format!("{base}b=(0 0)\ndeclare 'a[pkgrel[b[0]]=2]'\n"),
            ),
            (
                "printf nested subscript read",
                format!("{base}b=(0 0)\nprintf -v 'a[b[0]]' 99\n"),
            ),
            (
                "test -v nested subscript read",
                format!("{base}b=(0 0)\ntest -v 'a[b[0]]'\n"),
            ),
            (
                "test command -v nested subscript read",
                format!("{base}b=(0 0)\n[[ -v a[b[0]] ]]\n"),
            ),
            (
                "bracket -v nested subscript read",
                format!("{base}b=(0 0)\n[ -v 'a[b[0]]' ]\n"),
            ),
            (
                "let nested subscript read",
                format!("{base}b=(0 0)\nlet 'x=a[b[0]]'\n"),
            ),
            (
                "let pkgrel nested subscript read",
                format!("{base}b=(0 0)\nlet 'x=pkgrel[b[0]]'\n"),
            ),
            (
                "let pkgrel nested subscript comparison",
                format!("{base}b=(0 0)\nlet 'x=pkgrel[b[0]]==1'\n"),
            ),
            (
                "let pkgrel nested subscript at-least",
                format!("{base}b=(0 0)\nlet 'x=pkgrel[b[0]]>=1'\n"),
            ),
            (
                "array element nested subscript read",
                format!("{base}b=(0 0)\nc=([b[0]]=x)\n"),
            ),
            (
                "unset nested subscript read",
                format!("{base}b=(0 0)\nunset 'a[b[0]]'\n"),
            ),
            (
                "read nested subscript read",
                format!("{base}b=(0 0)\nread 'a[b[0]]' <<<99\n"),
            ),
            (
                "nameref nested subscript read",
                format!("{base}b=(0 0)\ndeclare -n q='a[b[0]]'\n"),
            ),
            (
                "test arithmetic nested subscript read",
                format!("{base}b=(0 0)\n[[ a[b[0]] -eq 10 ]]\n"),
            ),
            (
                "time nested subscript assignment other",
                format!("{base}b=(0 0)\ntime a[b[0]]=1\n"),
            ),
            (
                "time environment prefix subscript",
                format!("{base}time a[pkgrel[0]=2]=99 true\n"),
            ),
            (
                "time other subscript read",
                format!("{base}b=(0 0)\ntime a[b[0]]=99\n"),
            ),
            (
                "time multiple assignment reads",
                format!("{base}b=(0 0)\ntime x=1 a[b[0]]=99\n"),
            ),
            (
                "time multiple environment prefix",
                format!("{base}time x=1 y=2 true\n"),
            ),
            (
                "time quoted assignment word command",
                format!("{base}time 'a[pkgrel=2]=99'\n"),
            ),
            (
                "time merged quoted assignment word command",
                format!("{base}time a'[pkgrel=2]=99'\n"),
            ),
            (
                "time redirect environment prefix subscript",
                format!("{base}time >/dev/null a[pkgrel[0]=2]=99 true\n"),
            ),
            (
                "time redirect quoted assignment word command",
                format!("{base}time >/dev/null 'a[pkgrel=2]=99'\n"),
            ),
            (
                "time redirect -p command word",
                format!("{base}b=(0 0)\ntime >/dev/null -p a[b[0]]=99\n"),
            ),
            (
                "time quoted name assignment word command",
                format!("{base}time 'pkgrel'=2\n"),
            ),
            (
                "time merged quoted name assignment word command",
                format!("{base}time pkg\"rel\"=2\n"),
            ),
            (
                "array element read after continuation",
                format!("{base}b=(0 0)\nc=(x \\\n[b[0]]=99)\n"),
            ),
            (
                "array escaped space value",
                format!("{base}c=(x\\ [pkgrel=2]=99)\n"),
            ),
            (
                "array ansi-c element read",
                format!("{base}b=(0 0)\nc=([$'b[0]']=99)\n"),
            ),
            (
                "array ansi-c hex element read",
                format!("{base}b=(0 0)\nc=([$'\\x62[0]']=99)\n"),
            ),
            (
                "quoted subscript continuation read",
                format!("{base}b=(0 0)\na[\"b\\\n[0]\"]=99\n"),
            ),
            (
                "declare redirect read",
                format!("{base}declare >/dev/null q=1\n"),
            ),
            (
                "printf redirect read",
                format!("{base}printf >/dev/null '%s\\n' hello\n"),
            ),
            // Computed command output is the named
            // residual beside carried values: a printf
            // format escape is decoded by printf, not by
            // the scan, and the exact artifact names
            // backstop it.
            (
                "encoded command output residual",
                format!("{base}a[$(printf 'pkgrel\\x5b0\\x5d=2')]=99\n"),
            ),
            (
                "carried command output residual",
                format!("{base}v='pkgrel=2'\na[$(echo $v)]=99\n"),
            ),
            (
                "command redirect external time read",
                format!("{base}b=(0 0)\ncommand >/dev/null time a[b[0]]=99\n"),
            ),
            (
                "array backquote element read",
                format!("{base}b=(0 0)\na=([b[`echo 0`]]=99)\n"),
            ),
            (
                "array spaced element read",
                format!("{base}b=(0 0)\na=([b[0] + 1]=99)\n"),
            ),
            (
                "array string element assignment text",
                format!("{base}a=('[pkgrel=2]=99')\n"),
            ),
            (
                "array double-quoted element assignment text",
                format!("{base}a=(\"[pkgrel=2]=99\")\n"),
            ),
            (
                "array value string assignment text",
                format!("{base}a=([0]='[pkgrel=2]=99')\n"),
            ),
            (
                "array comment assignment text",
                format!("{base}a=( # [pkgrel=2]=99\n [0]=99)\n"),
            ),
            (
                "array element without assignment tail",
                format!("{base}a=([pkgrel=2])\n"),
            ),
            (
                "array spaced element tail",
                format!("{base}a=([pkgrel=2] =99)\n"),
            ),
            (
                "array glob value assignment text",
                format!("{base}a=(x[pkgrel=2]=99)\n"),
            ),
            (
                "escaped bracket plain subscript read",
                format!("{base}a[b\\[0\\]]=99\n"),
            ),
            (
                "escaped bracket pattern literal",
                format!("{base}y=x\necho ${{y/pkgrel\\[0\\]=2/z}}\n"),
            ),
            (
                "escaped bracket pattern literal in subscript",
                format!("{base}y=x\na[${{y/pkgrel\\[0\\]=2/z}}]=99\n"),
            ),
            (
                "escaped bracket echo argument",
                format!("{base}echo a[pkgrel\\[0\\]=2]=99\n"),
            ),
            (
                "escaped bracket arithmetic string read",
                format!("{base}((x=\"pkgrel\\[0\\]\"))\n"),
            ),
            (
                "escaped bracket declare element read",
                format!("{base}declare 'a[b\\[0\\]]=99'\n"),
            ),
            (
                "escaped bracket test -v read",
                format!("{base}test -v 'a[b\\[0\\]]'\n"),
            ),
            (
                "escaped bracket array element read",
                format!("{base}a=([b\\[0\\]]=99)\n"),
            ),
            (
                "escaped bracket time element read",
                format!("{base}time a[b\\[0\\]]=99\n"),
            ),
            (
                "wait attached nested subscript read",
                format!("{base}b=(0 0)\nwait -p'a[b[0]]'\n"),
            ),
            // Ordinary expansion pattern reads stay
            // modelled: a pattern or trim bracket, and
            // pattern text naming an assignment, assign
            // nothing in the same positions.
            (
                "declare expansion pattern close read",
                format!("{base}y=x\ndeclare 'a[${{y/]/z}}]=x'\n"),
            ),
            (
                "declare expansion pattern open read",
                format!("{base}y=x\ndeclare 'a[${{y/[/z}}]=x'\n"),
            ),
            (
                "declare nested expansion pattern read",
                format!("{base}y=x\nb=(0 0)\ndeclare 'a[b[${{y/]/z}}]]=x'\n"),
            ),
            (
                "declare expansion pattern assignment text read",
                format!("{base}y=x\ndeclare 'a[${{y/pkgrel=2/z}}]=99'\n"),
            ),
            (
                "declare expansion trim assignment text read",
                format!("{base}y=x\ndeclare 'a[${{y#pkgrel=2}}]=99'\n"),
            ),
            (
                "declare expansion pattern value string",
                format!("{base}y=x\ndeclare 'q=a[pkgrel[${{y/]/z}}]=2]'\n"),
            ),
            (
                "declare expansion pattern name only",
                format!("{base}y=x\ndeclare 'a[pkgrel[${{y/]/z}}]=2]'\n"),
            ),
            (
                "declare command substitution bracket read",
                format!("{base}declare 'a[$(echo ] >&2; echo 0)]=99'\n"),
            ),
            (
                "let expansion pattern read",
                format!("{base}y=x\nlet 'x=pkgrel[${{y/]/z}}]'\n"),
            ),
            (
                "test -v expansion pattern read",
                format!("{base}y=x\ntest -v 'a[${{y/]/z}}]'\n"),
            ),
            (
                "test command -v expansion pattern read",
                format!("{base}y=x\n[[ -v 'a[${{y/[/z}}]' ]]\n"),
            ),
            (
                "expansion subscript pattern read",
                format!("{base}y=x\nz=${{a[${{y/[/z}}]}}\n"),
            ),
            (
                "printf expansion pattern target read",
                format!("{base}y=x\nprintf -v 'a[${{y/]/z}}]' 99\n"),
            ),
            (
                "unset expansion pattern target read",
                format!("{base}y=x\nunset 'a[${{y/]/z}}]'\n"),
            ),
            (
                "read expansion pattern target read",
                format!("{base}y=x\nread 'a[${{y/]/z}}]' <<<99\n"),
            ),
            (
                "nameref expansion pattern target read",
                format!("{base}y=x\ndeclare -n q='a[${{y/]/z}}]'\n"),
            ),
            (
                "wait expansion pattern target read",
                format!("{base}y=x\nwait -p 'a[${{y/]/z}}]'\n"),
            ),
            (
                "declare expansion pattern indirect read",
                format!("{base}y=x\nr=z\nz=]\ndeclare 'a[${{y/${{!r}}/z}}]=99'\n"),
            ),
            (
                "nameref expansion pattern equals target read",
                format!("{base}y=x\ndeclare -n q='a[${{y/]=/z}}]'\n"),
            ),
            (
                "declare expansion extglob pattern read",
                format!("{base}y=x\ndeclare 'a[${{y/+(])/z}}]=99'\n"),
            ),
            (
                "declare quote-split longer name read",
                format!("{base}declare 'a[x\"pkgrel\"=2]=99'\n"),
            ),
            (
                "printf expansion pattern open target read",
                format!("{base}y=x\nprintf -v 'a[${{y/[/z}}]' 99\n"),
            ),
            (
                "unset expansion pattern open target read",
                format!("{base}y=x\nunset 'a[${{y/[/z}}]'\n"),
            ),
            (
                "let expansion pattern open read",
                format!("{base}y=x\nlet 'x=a[${{y/[/z}}]'\n"),
            ),
            (
                "array element expansion pattern open read",
                format!("{base}y=x\nc=([${{y/[/z}}]=x)\n"),
            ),
            (
                "test arithmetic carried expansion read",
                format!("{base}v='pkgrel=2'\n[[ $v -eq 2 ]]\n"),
            ),
            (
                "test arithmetic expansion pattern operand read",
                format!("{base}y=x\n[[ ${{y/pkgrel=2/z}} -eq 2 ]]\n"),
            ),
            (
                "declare nested default in pattern read",
                format!("{base}y=x\ndeclare 'a[${{y/${{z:-pkgrel=2}}/w}}]=99'\n"),
            ),
            (
                "declare escaped multibyte subscript",
                format!("{base}declare 'a[\\é]=99'\n"),
            ),
            // Pattern, trim, and case-modification literal
            // text and a nested default or indirect read in
            // it assign nothing in a plain word either, and
            // a command substitution inside a pattern runs
            // in a subshell whose assignments do not persist.
            (
                "echo pattern assignment text read",
                format!("{base}echo ${{x/pkgrel=2/w}}\n"),
            ),
            (
                "echo trim assignment text read",
                format!("{base}echo ${{x#pkgrel=2}}\n"),
            ),
            (
                "echo case-mod assignment text read",
                format!("{base}echo ${{x^pkgrel=2}}\n"),
            ),
            (
                "echo nested default in pattern read",
                format!("{base}echo ${{x/${{q:-pkgrel=2}}/w}}\n"),
            ),
            (
                "echo pattern indirect read",
                format!("{base}r=z\nz=q\necho ${{x/${{!r}}/w}}\n"),
            ),
            (
                "echo pattern indirect prefix read",
                format!("{base}pre_a=1\necho ${{x/${{!pre*}}/w}}\n"),
            ),
            (
                "echo pattern indirect prefix at read",
                format!("{base}pre_a=1\necho ${{x/${{!pre@}}/w}}\n"),
            ),
            (
                "echo pattern indirect star read",
                format!("{base}echo ${{x/${{!*}}/w}}\n"),
            ),
            (
                "echo pattern indirect at read",
                format!("{base}echo ${{x/${{!@}}/w}}\n"),
            ),
            (
                "echo trim indirect prefix read",
                format!("{base}pre_a=1\necho ${{x#${{!pre*}}}}\n"),
            ),
            (
                "echo case-mod indirect prefix read",
                format!("{base}pre_a=1\necho ${{x^${{!pre*}}}}\n"),
            ),
            (
                "echo error indirect prefix read",
                format!("{base}pre_a=1\necho ${{q:?${{!pre*}}}}\n"),
            ),
            (
                "echo indirect prefix read",
                format!("{base}pre_a=1\necho ${{!pre*}}\n"),
            ),
            (
                "echo pattern indirect keys read",
                format!("{base}echo ${{x/${{!a[@]}}/w}}\n"),
            ),
            (
                "echo pattern indirect transformation read",
                format!("{base}r=z\nz=q\necho ${{x/${{!r@Q}}/w}}\n"),
            ),
            (
                "declare pattern indirect prefix read",
                format!("{base}y=x\npre_a=1\ndeclare 'a[${{y/${{!pre*}}/w}}]=99'\n"),
            ),
            (
                "echo pattern command substitution text read",
                format!("{base}echo ${{x/$(echo pkgrel=2)/w}}\n"),
            ),
            (
                "echo expansion operator read",
                format!("{base}echo ${{x@Q}}\n"),
            ),
            // A comment, case construct, or heredoc inside a
            // plain command substitution, and inside a
            // replacement or default word the parser
            // surfaces, is modelled: only judged arithmetic
            // text and expansion pattern text carry the span
            // lexer's bound.
            (
                "echo comment command substitution read",
                format!("{base}echo $(echo hi # comment\n)\n"),
            ),
            (
                "echo case command substitution read",
                format!("{base}echo $(case x in x) echo hi;; *) echo bye;; esac)\n"),
            ),
            (
                "echo heredoc command substitution read",
                format!("{base}echo $(cat <<EOF\nhi\nEOF\n)\n"),
            ),
            (
                "echo replacement case command substitution read",
                format!("{base}echo ${{x/x/$(case x in x) echo w;; esac)}}\n"),
            ),
            (
                "echo default case command substitution read",
                format!("{base}echo ${{q:-$(case x in x) echo w;; esac)}}\n"),
            ),
            (
                "echo pattern simple expansion read",
                format!("{base}echo ${{x/$pkgrel=2/w}}\n"),
            ),
            (
                "echo pattern single-quoted nested read",
                format!("{base}echo ${{x/'${{a[pkgrel=2]}}'/w}}\n"),
            ),
            ("regex literal read", format!("{base}[[ x =~ pkgrel=2 ]]\n")),
            (
                "regex indirect read",
                format!("{base}r=z\nz=x\n[[ x =~ ${{!r}} ]]\n"),
            ),
            // A hash inside a word, a length expansion, a
            // `case` argument, a herestring whatever word
            // follows it (a `#` word directly against the
            // operator included), and an arithmetic shift
            // inside an
            // arithmetic expansion or command inside a
            // command substitution in judged arithmetic text
            // are not the comment, case, or heredoc
            // constructs outside the span lexer's bound. A
            // heredoc in a plain command substitution is
            // the parser's node whatever delimiter spelling
            // it carries, and a plain assignment-subscript
            // or C-style `for` shift is judged by the parser
            // the same way.
            (
                "declare command substitution hash word read",
                format!("{base}declare 'a[$(echo a#b >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution length read",
                format!("{base}declare 'a[$(echo ${{#a[@]}} >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution case argument read",
                format!("{base}declare 'a[$(echo case >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution herestring read",
                format!("{base}declare 'a[$(cat <<<0)]=99'\n"),
            ),
            (
                "declare command substitution herestring word read",
                format!("{base}declare 'a[$(cat <<<x >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution herestring hash word read",
                format!("{base}declare 'a[$(cat <<<#x >&2; echo 0)]=99'\n"),
            ),
            (
                "assign command substitution herestring read",
                format!("{base}a[$(cat <<<x >&2; echo 0)]=99\n"),
            ),
            (
                "declare command substitution herestring spaced word read",
                format!("{base}declare 'a[$(cat <<< x >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution herestring quoted word read",
                format!("{base}declare 'a[$(cat <<<\"x\" >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution herestring single-quoted word read",
                format!("{base}declare 'a[$(cat <<<'\\''x'\\'' >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution herestring variable read",
                format!("{base}declare 'a[$(cat <<<$x >&2; echo 0)]=99'\n"),
            ),
            (
                "declare pattern herestring word read",
                format!("{base}y=x\ndeclare 'a[${{y/$(cat <<<x >&2; echo z)/w}}]=99'\n"),
            ),
            (
                "echo heredoc digit delimiter command substitution read",
                format!("{base}echo $(cat <<123\nhi\n123\n)\n"),
            ),
            (
                "heredoc digit delimiter body read",
                format!("{base}cat <<123\npkgrel=9\n123\n"),
            ),
            ("assign subscript shift read", format!("{base}b[1<<2]=9\n")),
            (
                "for arithmetic shift read",
                format!("{base}for ((i=1;i<<2<8;i++)); do echo $i; done\n"),
            ),
            (
                "declare command substitution shift read",
                format!("{base}declare 'a[$(echo $((1<<2)) >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution arithmetic command read",
                format!("{base}declare 'a[$( ((z=1<<2)); echo 0 )]=99'\n"),
            ),
            (
                "declare command substitution old arithmetic shift read",
                format!("{base}declare 'a[$(echo $[1<<2] >&2; echo 0)]=99'\n"),
            ),
            (
                "declare command substitution let shift read",
                format!("{base}declare 'a[$(let '\\''z=1<<2'\\''; echo 0)]=99'\n"),
            ),
            (
                "arithmetic expansion command substitution read",
                format!("{base}echo $(( $(echo 1) + pkgrel ))\n"),
            ),
            (
                "arithmetic command command substitution read",
                format!("{base}((z=$(echo 1) + pkgrel))\n"),
            ),
        ] {
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.config_files()[0].contents.contains("pkgrel=6.1"),
                "{name}: {}",
                plan.config_files()[0].contents
            );
        }
    }

    #[test]
    fn release_stamp_models_heredocs_multiline_and_argument_words() {
        // Heredoc bodies and multiline quoted strings carry
        // no assignments, and a `pkgrel=` word in argument
        // position assigns nothing: the modelled literal
        // still stamps. `printf --` stops option parsing,
        // and a trailing semicolon on the literal is
        // modelled.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n";
        for (name, pkgbuild) in [
            (
                "heredoc in package",
                format!(
                    "{base}package() {{\n  cat > \"$pkgdir/usr/bin/hello\" <<'EOF'\n#!/bin/sh\nsource /etc/hello.conf\npkgrel=9\nEOF\n}}\n"
                ),
            ),
            (
                "heredoc before literal",
                "pkgname=hello\ncat <<'EOF'\npkgrel=9\nEOF\npkgrel=1\narch=('x86_64')\n"
                    .to_owned(),
            ),
            (
                "multiline double-quoted string",
                "pkgname=hello\npkgdesc=\"first line\npkgrel=2\nlast line\"\npkgrel=1\narch=('x86_64')\n"
                    .to_owned(),
            ),
            (
                "multiline single-quoted string",
                "pkgname=hello\npkgdesc='first line\npkgrel=2\nlast line'\npkgrel=1\narch=('x86_64')\n"
                    .to_owned(),
            ),
            ("echo argument", format!("{base}echo pkgrel=2\n")),
            (
                "grep argument",
                format!("{base}grep -q pkgrel=1 PKGBUILD\n"),
            ),
            ("env argument", format!("{base}env pkgrel=2 true\n")),
            ("xargs argument", format!("{base}xargs echo pkgrel=2\n")),
            (
                "assignment prefix to a command",
                format!("{base}pkgrel=2 true\n"),
            ),
            (
                "array element word",
                "pkgname=hello\ndepends=(pkgrel=2)\npkgrel=1\narch=('x86_64')\n".to_owned(),
            ),
            (
                "multiline array element word",
                "pkgname=hello\ndepends=(\npkgrel=2\n)\npkgrel=1\narch=('x86_64')\n".to_owned(),
            ),
            (
                "case pattern word",
                format!("{base}case $CARCH in pkgrel=2) ;; *) ;; esac\n"),
            ),
            ("printf dash dash", format!("{base}printf -- -v pkgrel\n")),
            (
                "printf format word",
                format!("{base}printf 'pkgrel=2\\n'\n"),
            ),
            (
                "semicolon literal",
                "pkgname=hello\npkgrel=1;\narch=('x86_64')\n".to_owned(),
            ),
            (
                "semicolon comment literal",
                "pkgname=hello\npkgrel=1; # release\narch=('x86_64')\n".to_owned(),
            ),
            ("command lookup", format!("{base}command -v eval\n")),
            (
                "read prompt option",
                format!("{base}read -p prompt other\n"),
            ),
            (
                "ansi-c argument in package",
                format!("{base}package() {{\n  printf $'hello\\n'\n}}\n"),
            ),
            (
                "indirect read in package",
                format!("{base}package() {{\n  echo ${{!array[@]}}\n}}\n"),
            ),
            (
                "unquoted heredoc in package",
                format!("{base}package() {{\n  cat <<EOF\nhello $pkgname\nEOF\n}}\n"),
            ),
            (
                "quoted literal",
                "pkgname=hello\npkgrel='1'\narch=('x86_64')\n".to_owned(),
            ),
            (
                "ordinary header constructs",
                "pkgname=hello\npkgver=1.0\npkgrel=1\nepoch=1\npkgdesc=\"Hello ${pkgname}\"\narch=('x86_64')\nsource=(\"${pkgname}-${pkgver}.tar.gz\")\nsha256sums=('SKIP')\noptions=('!strip')\nif [[ $CARCH == x86_64 ]]; then\n  depends+=('glibc')\nfi\nfor _arch in x86_64; do\n  depends+=(\"lib-$_arch\")\ndone\n"
                    .to_owned(),
            ),
            (
                "ordinary package constructs",
                format!(
                    "{base}package() {{\n  cd \"$srcdir/hello\"\n  local -a files=(a b)\n  declare -A seen=()\n  mapfile -t lines < list.txt\n  while IFS= read -r line; do\n    install -Dm755 \"$line\" \"$pkgdir/usr/bin/$line\"\n  done < <(find . -type f)\n  case $CARCH in x86_64) ;; *) ;; esac\n  if [[ -d doc ]]; then\n    install -Dm644 doc/README \"$pkgdir/usr/share/doc/README\"\n  fi\n  return 0\n}}\n"
                ),
            ),
            (
                "tab-stripped heredoc in package",
                format!(
                    "{base}package() {{\n  cat > \"$pkgdir/etc/hello.conf\" <<-EOF\n\tpkgrel=9\n\tEOF\n}}\n"
                ),
            ),
            (
                "arithmetic and parameter reads",
                format!("{base}x=$((pkgrel + 1))\ny=${{pkgrel:-2}}\nz=${{#pkgrel}}\n"),
            ),
            (
                "subscript other assignment",
                format!("{base}a[other=1]=x\nb[mypkgrel=2]=y\n"),
            ),
            (
                "builtin and lookup in package",
                format!(
                    "{base}package() {{\n  builtin cd \"$srcdir\"\n  command -v make\n  time make\n}}\n"
                ),
            ),
            (
                "exit in package",
                format!("{base}package() {{\n  exit 1\n}}\n"),
            ),
            (
                "read other from pkgrel value",
                format!("{base}read -r other <<<\"$pkgrel\"\n"),
            ),
            (
                "declare other from pkgrel",
                format!("{base}declare other=$pkgrel\nexport other\nunset other\n"),
            ),
            ("getopts other", format!("{base}getopts a other\n")),
            ("printf other target", format!("{base}printf -v other 2\n")),
            ("shopt in header", format!("{base}shopt -s extglob\n")),
            (
                "env clean argument",
                format!("{base}env -i pkgrel=2 true\n"),
            ),
        ] {
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.config_files()[0].contents.contains("pkgrel=6.1"),
                "{name}: {}",
                plan.config_files()[0].contents
            );
        }
    }

    #[test]
    fn release_stamp_refuses_unmodelled_word_forms_and_builtins() {
        // Copy-and-mutate over the allowlist bound: a name
        // position carries an identifier-validated literal
        // or refuses, a builtin outside the modelled set or
        // a mode outside the modelled set refuses, and a
        // continuation splitting a word refuses anywhere.
        // Every form refuses naming pkgrel and the shape; no
        // shell is evaluated to decide.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n";
        for (name, pkgbuild, shape) in [
            (
                "brace read target",
                format!("{base}read pkgre{{l,}}\n"),
                "read",
            ),
            (
                "brace printf target",
                format!("{base}printf -v pkgre{{l,}} 2\n"),
                "printf",
            ),
            (
                "brace declare",
                format!("{base}declare pkgre{{l,}}=2\n"),
                "declare",
            ),
            (
                "brace export",
                format!("{base}export pkgre{{l,}}=2\n"),
                "export",
            ),
            ("brace let", format!("{base}let pkgre{{l,}}=2\n"), "let"),
            (
                "brace getopts target",
                format!("{base}getopts a pkgre{{l,}}\n"),
                "getopts",
            ),
            ("brace unset", format!("{base}unset pkgre{{l,}}\n"), "unset"),
            (
                "brace nameref target",
                format!("{base}declare -n r=pkgre{{,l}}\nr=2\n"),
                "nameref",
            ),
            (
                "brace command read target",
                format!("{base}command read pkgre{{l,}}\n"),
                "read",
            ),
            (
                "brace declare global in package",
                format!("{base}package() {{\n  declare -g pkgre{{l,}}=2\n}}\n"),
                "declare",
            ),
            ("glob read target", format!("{base}read pkgre?\n"), "read"),
            (
                "glob declare",
                format!("{base}declare pkgre?=2\n"),
                "declaration",
            ),
            (
                "glob printf target",
                format!("{base}printf -v pkgrel* 2\n"),
                "printf",
            ),
            (
                "continuation plain after function",
                format!("{base}package() {{\n  true\n}}\npkg\\\nrel=2\n"),
                "continuation",
            ),
            (
                "continuation declare in package",
                format!("{base}package() {{\n  declare pkg\\\nrel=2\n}}\n"),
                "continuation",
            ),
            (
                "continuation readonly",
                format!("{base}readonly pkg\\\nrel=2\n"),
                "continuation",
            ),
            (
                "continuation array assignment",
                format!("{base}pkg\\\nrel[0]=2\n"),
                "continuation",
            ),
            (
                "file descriptor allocation",
                format!("{base}true {{pkgrel}}>/tmp/x\n"),
                "file descriptor",
            ),
            (
                "file descriptor allocation in package",
                format!("{base}package() {{\n  cat {{pkgrel}}<list.txt\n}}\n"),
                "file descriptor",
            ),
            ("wait target", format!("{base}wait -p pkgrel\n"), "wait"),
            (
                "wait cluster target",
                format!("{base}wait -np pkgrel\n"),
                "wait",
            ),
            (
                "brace wait target",
                format!("{base}wait -p pkgre{{l,}}\n"),
                "wait",
            ),
            (
                "history and fc",
                format!("{base}history -s pkgrel=2\nfc -s\n"),
                "history",
            ),
            ("fc", format!("{base}fc -s\n"), "fc"),
            (
                "jobs execute",
                format!("{base}jobs -x eval \"pkgrel=2\"\n"),
                "jobs",
            ),
            (
                "posix mode",
                format!("{base}set -o posix\npkgrel=2 :\n"),
                "shell mode",
            ),
            (
                "posix mode through shopt",
                format!("{base}shopt -so posix\n"),
                "shell mode",
            ),
            ("keyword mode", format!("{base}set -k\n"), "shell mode"),
            (
                "alias expansion mode",
                format!("{base}shopt -s expand_aliases\n"),
                "shell mode",
            ),
            (
                "lastpipe mode",
                format!("{base}shopt -s lastpipe\n"),
                "shell mode",
            ),
            (
                "integer declaration",
                format!("{base}declare -i other\n"),
                "declaration attribute",
            ),
            (
                "integer declaration assignment",
                format!("{base}declare -i other=pkgrel=2\n"),
                "declaration attribute",
            ),
            (
                "special builtin prefix",
                format!("{base}pkgrel=2 :\n"),
                "special builtin",
            ),
            (
                "special builtin export prefix",
                format!("{base}pkgrel=2 export FOO=1\n"),
                "special builtin",
            ),
            ("bind", format!("{base}bind -x '\"x\": pkgrel=2'\n"), "bind"),
            ("compgen", format!("{base}compgen -F helper\n"), "compgen"),
            (
                "complete",
                format!("{base}complete -F helper hello\n"),
                "complete",
            ),
            ("caller", format!("{base}caller\n"), "caller"),
            ("suspend", format!("{base}suspend\n"), "suspend"),
            ("logout", format!("{base}logout\n"), "logout"),
            ("unalias", format!("{base}unalias hello\n"), "unalias"),
            (
                "test arithmetic assignment",
                format!("{base}[[ pkgrel=2 -eq 2 ]]\n"),
                "arithmetic",
            ),
            (
                "array subscript element assignment",
                format!("{base}other=([pkgrel++]=x)\n"),
                "arithmetic",
            ),
            (
                "printf expansion option",
                format!("{base}opts='-v pkgrel'\nprintf $opts 2\n"),
                "printf",
            ),
            (
                "wait expansion option",
                format!("{base}opts='-p pkgrel'\nwait $opts\n"),
                "wait",
            ),
            (
                "set expansion mode",
                format!("{base}opts='-o posix'\nset $opts\n"),
                "shell mode",
            ),
            (
                "brace command word",
                format!("{base}pkgre{{l,}}\n"),
                "command word",
            ),
            (
                "glob command word",
                format!("{base}pkgrel*\n"),
                "command word",
            ),
            (
                "wait element target",
                format!("{base}wait -p 'pkgrel[0]'\n"),
                "wait",
            ),
            (
                "jobs cluster execute",
                format!("{base}jobs -lx eval x\n"),
                "jobs",
            ),
            (
                "keyword mode by name",
                format!("{base}set -o keyword\n"),
                "shell mode",
            ),
            (
                "trace declaration",
                format!("{base}declare -t other\n"),
                "declaration attribute",
            ),
            (
                "printf expansion format",
                format!("{base}fmt=-v\nprintf \"$fmt\" pkgrel 2\n"),
                "printf",
            ),
            (
                "wait expansion before name",
                format!("{base}opts=-p\nwait \"$opts\" pkgrel\n"),
                "wait",
            ),
            (
                "jobs expansion before command",
                format!("{base}opts=-x\njobs \"$opts\" eval x\n"),
                "jobs",
            ),
            (
                "read unknown option",
                format!("{base}read -z other\n"),
                "read",
            ),
            (
                "mapfile unknown option",
                format!("{base}mapfile -z other <list.txt\n"),
                "mapfile",
            ),
            (
                "printf unknown option",
                format!("{base}printf -x hi\n"),
                "printf",
            ),
            (
                "unset unknown option",
                format!("{base}unset -z other\n"),
                "unset",
            ),
            (
                "declare unknown attribute",
                format!("{base}declare -z other\n"),
                "declaration attribute",
            ),
            (
                "getopts element target",
                format!("{base}getopts a 'pkgrel[0]'\n"),
                "getopts",
            ),
            ("let bracket glob", format!("{base}let pkgrel[=]2\n"), "let"),
            (
                "test arithmetic right operand",
                format!("{base}[[ $other -eq pkgrel=2 ]]\n"),
                "arithmetic",
            ),
            (
                "echo file descriptor allocation",
                format!("{base}echo {{pkgrel}}>/tmp/x\n"),
                "file descriptor",
            ),
            (
                "special builtin times prefix",
                format!("{base}pkgrel=2 times\n"),
                "special builtin",
            ),
            (
                "special builtin shift prefix",
                format!("{base}pkgrel=2 shift\n"),
                "special builtin",
            ),
            (
                "special builtin unset prefix",
                format!("{base}pkgrel=2 unset other\n"),
                "special builtin",
            ),
            (
                "command wait target",
                format!("{base}command wait -p pkgrel\n"),
                "wait",
            ),
            (
                "builtin jobs execute",
                format!("{base}builtin jobs -x eval x\n"),
                "jobs",
            ),
            (
                "time wait target",
                format!("{base}time wait -p pkgrel\n"),
                "wait",
            ),
            (
                "quoted nameref target",
                format!("{base}declare -n r='pkgrel'\n"),
                "nameref",
            ),
            (
                "nameref subscript assignment",
                format!("{base}declare -n r='other[pkgrel=2]'\n"),
                "nameref",
            ),
            (
                "local integer in package",
                format!("{base}package() {{\n  local -i other\n}}\n"),
                "declaration attribute",
            ),
            ("monitor mode", format!("{base}set -m\n"), "shell mode"),
            ("noexec mode", format!("{base}set -n\n"), "shell mode"),
            (
                "autocd mode",
                format!("{base}shopt -s autocd\n"),
                "shell mode",
            ),
            ("fc list", format!("{base}fc -l\n"), "fc"),
            (
                "compopt",
                format!("{base}compopt -o default hello\n"),
                "compopt",
            ),
            (
                "tilde command word",
                format!("{base}~/bin/tool\n"),
                "command word",
            ),
            (
                "brace assignment command word",
                format!("{base}pkgre{{l,}}=2\n"),
                "command word",
            ),
            (
                "arithmetic expansion increment",
                format!("{base}other=$((pkgrel++))\n"),
                "arithmetic",
            ),
            (
                "heredoc file descriptor allocation",
                format!("{base}cat {{pkgrel}}<<EOF\nhi\nEOF\n"),
                "file descriptor",
            ),
            (
                "continuation split command name",
                format!("{base}ev\\\nal \"pkgrel=2\"\n"),
                "continuation",
            ),
            (
                "continuation split option",
                format!("{base}printf -\\\nv pkgrel 2\n"),
                "continuation",
            ),
            (
                "exec file descriptor allocation",
                format!("{base}exec {{fd}}>/tmp/x\n"),
                "exec",
            ),
            (
                "indirect printf target",
                format!("{base}r=pkgrel\nprintf -v $r 2\n"),
                "indirect",
            ),
            (
                "indirect getopts target",
                format!("{base}r=pkgrel\ngetopts a $r\n"),
                "indirect",
            ),
            (
                "indirect wait target",
                format!("{base}r=pkgrel\nwait -p $r\n"),
                "indirect",
            ),
            (
                "command history",
                format!("{base}command history -s pkgrel=2\n"),
                "history",
            ),
            ("builtin fc", format!("{base}builtin fc -s\n"), "fc"),
        ] {
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
    }

    #[test]
    fn release_stamp_models_allowlisted_constructs() {
        // Ordinary recipe constructs inside the allowlist
        // shape still stamp: modelled builtins and modes,
        // external command words, brace and glob argument
        // words, a continuation between words, and a file
        // descriptor allocation to another name.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n";
        for (name, pkgbuild) in [
            (
                "modelled modes",
                format!(
                    "{base}package() {{\n  set -euo pipefail\n  set +e\n  set -- \"$@\"\n  shopt -s nullglob extglob\n  shopt -u nullglob\n}}\n"
                ),
            ),
            (
                "modelled target builtins",
                format!(
                    "{base}package() {{\n  wait \"$pid\"\n  jobs -l\n  printf -v other '%s' x\n  read -r other <list.txt\n}}\n"
                ),
            ),
            (
                "file descriptor allocation to another name",
                format!("{base}package() {{\n  read -r line {{fd}}<list.txt\n}}\n"),
            ),
            (
                "brace and glob arguments",
                format!(
                    "{base}package() {{\n  echo {{a,b}} *.txt\n  install -Dm755 a b \"$pkgdir/usr/share/\"\n}}\n"
                ),
            ),
            (
                "continuation between words",
                format!(
                    "{base}package() {{\n  install -Dm755 hello.txt \\\n    \"$pkgdir/usr/share/hello.txt\"\n}}\n"
                ),
            ),
            (
                "external command words",
                format!(
                    "{base}build() {{\n  ./configure --prefix=/usr\n  g++ -o hello hello.cc\n  python3.11 -m build\n  x86_64-pc-linux-gnu-strip hello\n  msg2 \"built\"\n}}\n"
                ),
            ),
            (
                "modelled builtins",
                format!(
                    "{base}package() {{\n  pushd \"$srcdir\"\n  dirs -v\n  popd\n  test -f hello.txt\n  [ -f hello.txt ]\n  type -P make\n  hash -r\n  ulimit -n 1024\n  umask 022\n  shift\n}}\n"
                ),
            ),
            (
                "arithmetic and test reads",
                format!(
                    "{base}package() {{\n  local total=$((pkgrel + 1))\n  if [[ $pkgrel -eq 1 ]]; then\n    echo \"$total\"\n  fi\n  for ((i = 0; i < 2; i++)); do\n    echo \"$i\"\n  done\n}}\n"
                ),
            ),
            (
                "declarations of other names",
                format!(
                    "{base}package() {{\n  declare -g other=1\n  local -a files=(a b)\n  declare -A seen=()\n  export other\n}}\n"
                ),
            ),
            (
                "array subscript elements",
                format!("{base}other=([0]=x [1]=y)\n"),
            ),
            (
                "helper function",
                format!(
                    "{base}_helper() {{\n  local value=1\n  echo \"$value\"\n}}\npackage() {{\n  _helper\n}}\n"
                ),
            ),
            (
                "disabling modes",
                format!(
                    "{base}package() {{\n  set +o posix\n  shopt -u expand_aliases\n  shopt -q nullglob\n  shopt nullglob\n  shopt -p\n}}\n"
                ),
            ),
            (
                "declaration forms of other names",
                format!(
                    "{base}package() {{\n  declare +i other\n  declare -p other\n  export -n other\n  readonly -a other\n  unset -n ref\n}}\n"
                ),
            ),
            (
                "printf expansion format one argument",
                format!("{base}package() {{\n  fmt='hi %s\\n'\n  printf \"$fmt\" x\n}}\n"),
            ),
            (
                "job specifications",
                format!(
                    "{base}package() {{\n  wait %1\n  wait -f \"$pid\"\n  jobs %1\n  jobs -r\n}}\n"
                ),
            ),
            (
                "nameref to an element",
                format!("{base}package() {{\n  declare -n ref=other[0]\n  echo \"$ref\"\n}}\n"),
            ),
            (
                "positional mode words",
                format!("{base}package() {{\n  set -- -o posix\n  set foo -o posix\n}}\n"),
            ),
            (
                "function declaration forms",
                format!(
                    "{base}_helper() {{\n  true\n}}\npackage() {{\n  export -f _helper\n  unset -f _helper\n}}\n"
                ),
            ),
            (
                "directory and test builtins",
                format!(
                    "{base}package() {{\n  cd -\n  pushd +1\n  dirs -c\n  test -v pkgrel\n  [[ -v pkgrel ]]\n}}\n"
                ),
            ),
            (
                "continuation after operator",
                format!("{base}package() {{\n  true &&\\\n    true\n}}\n"),
            ),
            (
                "brace values and extglob pattern",
                format!(
                    "{base}package() {{\n  for value in {{a,b}}; do\n    echo \"$value\"\n  done\n  case $value in +(a)) ;; *) ;; esac\n}}\n"
                ),
            ),
            (
                "arithmetic and parameter reads",
                format!(
                    "{base}package() {{\n  local total=$((pkgrel > 0 ? 1 : 2))\n  echo \"${{other:=2}} $total\"\n}}\n"
                ),
            ),
            (
                "array element reads",
                format!("{base}other=([pkgrel]=x [0]=pkgrel=2)\n"),
            ),
            (
                "brace argument and descriptor forms",
                format!(
                    "{base}package() {{\n  true {{other}}>/tmp/x\n  echo {{pkgrel}}\n  true >&{{pkgrel}}\n}}\n"
                ),
            ),
            (
                "assignment prefix to modelled commands",
                format!("{base}pkgrel=2 declare other=1\npkgrel=2 cd /tmp\n"),
            ),
            (
                "dashed helper and path command",
                format!(
                    "{base}foo-bar() {{\n  true\n}}\npackage() {{\n  foo-bar\n  /usr/bin/install -Dm755 a \"$pkgdir/a\"\n}}\n"
                ),
            ),
            (
                "element and array targets",
                format!("{base}package() {{\n  printf -v other[0] x\n  read -a other <<<x\n}}\n"),
            ),
        ] {
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.config_files()[0].contents.contains("pkgrel=6.1"),
                "{name}: {}",
                plan.config_files()[0].contents
            );
        }
    }

    #[test]
    fn release_stamp_refuses_literal_fragment_value_split_and_glob() {
        // Copy-and-mutate over the fragment-value bound:
        // brace expansion runs before parameter
        // expansion, but bash then word-splits the
        // concatenated result of every part of a word
        // on IFS and pathname-expands it, so a consumed
        // option-argument, `getopts` optstring, or
        // `test` word is judged on one joined skeleton
        // over all its literal fragments plus the
        // literal, quoted, ANSI-C, and translated parts
        // between and around them: unquoted IFS
        // whitespace or a glob metacharacter in a
        // fragment value, a glob metacharacter in
        // literal text joined to a fragment value, or
        // an assigning shape a non-default IFS could
        // isolate across a part boundary refuses, while
        // a quoted fragment, quoted or escaped text, a
        // literal separator outside a fragment value, a
        // plain multi-fragment word, a data position,
        // and a carried or computed value stay modelled.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n";
        for (name, suffix, shape) in [
            (
                "read consumed glob",
                "touch a pkgrel\nread -p ${z:-*} x <<<2\n",
                "read",
            ),
            (
                "read consumed class",
                "touch a pkgrel\nread -p ${z:-[a-z]*} x <<<2\n",
                "read",
            ),
            (
                "read consumed split",
                "read -p ${z:-prompt pkgrel} <<<2\n",
                "read",
            ),
            (
                "read consumed ansi prefix glob",
                "touch a pkgrel\nread -p $''${z:-*} x <<<2\n",
                "read",
            ),
            (
                "read consumed alternate glob",
                "z=1\ntouch a pkgrel\nread -p ${z:+*} x <<<2\n",
                "read",
            ),
            (
                "read consumed assign glob",
                "touch a pkgrel\nread -p ${z:=*} x <<<2\n",
                "read",
            ),
            (
                "read consumed dash glob",
                "touch a pkgrel\nread -p ${z-*} x <<<2\n",
                "read",
            ),
            (
                "read consumed nested glob",
                "touch a pkgrel\nread -p ${z:-${w:-*}} x <<<2\n",
                "read",
            ),
            (
                "read consumed glob suffix",
                "touch ax pkgrelx\nread -p ${z:-*}[a-z] x <<<2\n",
                "read",
            ),
            (
                "read consumed extglob",
                "shopt -s extglob\ntouch a pkgrel\nread -p ${z:-@(*)} x <<<2\n",
                "read",
            ),
            (
                "read consumed extglob alternative",
                "shopt -s extglob\ntouch a pkgrel\nread -p ${z:-@(a|pkgrel)} x <<<2\n",
                "read",
            ),
            (
                "read consumed extglob negation",
                "shopt -s extglob\ntouch a b pkgrel\nread -p ${z:-!(a)} x <<<2\n",
                "read",
            ),
            (
                "read delimiter glob",
                "touch a pkgrel\nread -d ${z:-*} x <<<2\n",
                "read",
            ),
            (
                "read delimiter split",
                "read -d ${z:-x pkgrel} <<<2\n",
                "read",
            ),
            (
                "read second consumed glob",
                "touch a pkgrel\nread -p prompt -d ${z:-*} y <<<2\n",
                "read",
            ),
            (
                "read split array form",
                "read -p ${z:-prompt -a pkgrel} <<<2\n",
                "read",
            ),
            (
                "read split newline",
                "read -p ${z:-prompt\npkgrel} <<<2\n",
                "read",
            ),
            (
                "read split tab",
                "read -p ${z:-prompt\tpkgrel} <<<2\n",
                "read",
            ),
            ("read count split", "read -n ${z:-1 pkgrel} <<<2\n", "read"),
            (
                "read timeout split",
                "read -t ${z:-1 pkgrel} <<<2\n",
                "read",
            ),
            ("read fd split", "read -u ${z:-0 pkgrel} <<<2\n", "read"),
            (
                "read initial split",
                "read -i ${z:-x pkgrel} <<<2\n",
                "read",
            ),
            (
                "read exact count split",
                "read -N ${z:-1 pkgrel} <<<2\n",
                "read",
            ),
            (
                "read prefix merged split",
                "read -p x${z:- y pkgrel} <<<2\n",
                "read",
            ),
            (
                "read suffix after split",
                "read -p ${z:-prompt }pkgrel <<<2\n",
                "read",
            ),
            (
                "read consumed in function",
                "package() {\n  read -p ${z:-prompt pkgrel} <<<2\n}\n",
                "read",
            ),
            (
                "read consumed in while",
                "while read -p ${z:-prompt pkgrel} <<<2; do :; done\n",
                "read",
            ),
            (
                "read IFS comma shape",
                "IFS=,\nread -p ${z:-a,pkgrel} <<<2\n",
                "read",
            ),
            (
                "read IFS letter shape",
                "IFS=x\nread -p ${z:-xpkgrel} <<<2\n",
                "read",
            ),
            (
                "read IFS quoted shape",
                "IFS=,\nread -p ${z:-a,'pkgrel'} <<<2\n",
                "read",
            ),
            (
                "read IFS special shape",
                "IFS=,\nread -p ${z:-a,PS4} <<<'${pkgrel=2}'\n",
                "read",
            ),
            (
                "mapfile consumed glob",
                "touch a pkgrel\nmapfile -d ${z:-*} x <<<2\n",
                "mapfile",
            ),
            (
                "mapfile consumed split",
                "mapfile -d ${z:-x pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "mapfile callback shift",
                "mapfile -c 1 -d ${z:-x -C} typeset <<<line\n",
                "mapfile",
            ),
            (
                "mapfile callback supplied",
                "mapfile -c 1 -d ${z:-x -C typeset} <<<line\n",
                "mapfile",
            ),
            (
                "mapfile quantum callback shift",
                "mapfile -c ${z:-1 -C} typeset <<<line\n",
                "mapfile",
            ),
            (
                "mapfile count callback supplied",
                "mapfile -n ${z:-1 -C typeset} <<<line\n",
                "mapfile",
            ),
            (
                "mapfile count split",
                "mapfile -n ${z:-1 pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "mapfile origin split",
                "mapfile -O ${z:-0 pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "mapfile skip split",
                "mapfile -s ${z:-0 pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "mapfile fd split",
                "mapfile -u ${z:-0 pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "mapfile IFS callback shape",
                "IFS=,\nmapfile -d ${z:-x,-C} typeset <<<line\n",
                "mapfile",
            ),
            (
                "readarray consumed split",
                "readarray -d ${z:-x pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "getopts optstring glob",
                "touch a pkgrel\ngetopts ${z:-*} x -a\n",
                "getopts",
            ),
            (
                "getopts optstring split",
                "getopts ${z:-a pkgrel} -a\n",
                "getopts",
            ),
            (
                "getopts optstring colon split",
                "getopts ${z:-a: pkgrel} -a x\n",
                "getopts",
            ),
            (
                "getopts optstring IFS shape",
                "IFS=,\ngetopts ${z:-a,pkgrel} -a\n",
                "getopts",
            ),
            (
                "test glob",
                "touch -- -a -v 'a[pkgrel=2]'\ntest ${z:-*}\n",
                "test",
            ),
            (
                "test glob after comparison",
                "touch -- -a -v 'a[pkgrel=2]'\ntest x = x ${z:-*}\n",
                "test",
            ),
            (
                "test split operator",
                "test ${z:- -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "test split conjunction",
                "test x = x ${z:- -a -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "test split rhs conjunction",
                "test x = ${z:-x -a -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "test split whole expression",
                "test ${z:-x = x -a -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "test split parenthesised",
                "test ${z:-( -v a[pkgrel=2] )}\n",
                "test",
            ),
            (
                "test IFS conjunction shape",
                "IFS=,\ntest ${z:-x=x,-a} -v a[pkgrel=2]\n",
                "test",
            ),
            (
                "test IFS disjunction shape",
                "IFS=,\ntest ${z:-x=y,-o} -v a[pkgrel=2]\n",
                "test",
            ),
            (
                "bracket split operator",
                "[ ${z:- -v a[pkgrel=2]} ]\n",
                "test",
            ),
            (
                "bracket split conjunction",
                "[ x = x -a ${z:- -v a[pkgrel=2]} ]\n",
                "test",
            ),
            (
                "command test split",
                "command test ${z:- -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "builtin test split",
                "builtin test ${z:- -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "negated test split",
                "! test ${z:- -v a[pkgrel=2]}\n",
                "test",
            ),
            (
                "printf fragment split",
                "printf ${z:- -v pkgrel} 2\n",
                "printf",
            ),
            ("wait fragment split", "wait ${z:- -p pkgrel}\n", "wait"),
            (
                "jobs fragment split",
                "jobs ${z:- -x printf -v pkgrel 2}\n",
                "jobs",
            ),
            ("set fragment split", "set ${z:- -o posix}\n", "shell mode"),
            (
                "shopt fragment split",
                "shopt ${z:- -s lastpipe}\n",
                "shell mode",
            ),
            (
                "declare fragment split",
                "declare ${z:-x pkgrel=2}\n",
                "declaration",
            ),
            (
                "unset fragment glob",
                "touch a pkgrel\nunset ${z:-*}\n",
                "unset",
            ),
            ("let fragment", "let ${z:-pkgrel=2}\n", "let"),
            (
                "command fragment split",
                "command ${z:-read pkgrel} <<<2\n",
                "command",
            ),
            ("read target fragment", "read ${z:-pkgrel} <<<2\n", "read"),
            (
                "printf target fragment",
                "printf -v ${z:-pkgrel} 2\n",
                "printf",
            ),
            (
                "attached read fragment glob",
                "touch a pkgrel\nread -p${z:-*} x <<<2\n",
                "read",
            ),
            (
                "read joined two fragments IFS shape",
                "IFS=,\nread -p ${z:-prompt,}${w:-pkgrel} <<<2\n",
                "read",
            ),
            (
                "getopts joined two fragments IFS shape",
                "IFS=,\ngetopts ${z:-a,}${w:-pkgrel} x -a\n",
                "getopts",
            ),
            (
                "mapfile callback joined two fragments",
                "IFS=,\nmapfile -c 1 -d ${z:-x,}${w:--C} typeset <<<pkgrel=2\n",
                "mapfile",
            ),
            (
                "read shape split across fragments",
                "IFS=,\nread -p ${z:-prompt,pkg}${w:-rel} <<<2\n",
                "read",
            ),
            (
                "mapfile callback split across fragments",
                "IFS=,\nmapfile -c 1 -d ${z:-x,-}${w:-C} typeset <<<pkgrel=2\n",
                "mapfile",
            ),
            (
                "read quoted shape second fragment",
                "IFS=,\nread -p ${z:-prompt,}${w:-'pkgrel'} <<<2\n",
                "read",
            ),
            (
                "read literal suffix shape",
                "IFS=,\nread -p ${z:-prompt,}pkgrel <<<2\n",
                "read",
            ),
            (
                "read ansi-c suffix shape",
                "IFS=,\nread -p ${z:-prompt,}$'pkgrel' <<<2\n",
                "read",
            ),
            (
                "read glob suffix shape",
                "IFS=,\ntouch pkgrel\nread -p ${z:-prompt,}pkgre[l] <<<2\n",
                "read",
            ),
            (
                "read double-quoted suffix shape",
                "IFS=,\nread -p ${z:-prompt,}\"pkgrel\" <<<2\n",
                "read",
            ),
            (
                "read single-quoted suffix shape",
                "IFS=,\nread -p ${z:-prompt,}'pkgrel' <<<2\n",
                "read",
            ),
            (
                "read translated suffix shape",
                "IFS=,\nread -p ${z:-prompt,}$\"pkgrel\" <<<2\n",
                "read",
            ),
            (
                "read double-quoted fragment suffix shape",
                "IFS=,\nread -p ${z:-prompt,}\"${w:-pkgrel}\" <<<2\n",
                "read",
            ),
            (
                "read three fragments shape",
                "IFS=,\nread -p ${z:-prompt,}${w:-pkg}${v:-rel} <<<2\n",
                "read",
            ),
            (
                "read nested second fragment shape",
                "IFS=,\nread -p ${z:-prompt,}${w:-${v:-pkgrel}} <<<2\n",
                "read",
            ),
            (
                "read delimiter joined target shape",
                "IFS=,\nread -d ${z:-x,}${w:-pkgrel} <<<2\n",
                "read",
            ),
            (
                "mapfile delimiter joined target shape",
                "IFS=,\nmapfile -d ${z:-x,}${w:-pkgrel} <<<2\n",
                "mapfile",
            ),
            (
                "test conjunction across fragments",
                "IFS=,\ntest x = ${z:-x,}${w:--a} ${v:--v} a[pkgrel=2]\n",
                "test",
            ),
            (
                "bracket conjunction across fragments",
                "IFS=,\n[ ${z:-x,}${w:--a} -v 'a[pkgrel=2]' ]\n",
                "test",
            ),
            (
                "test operator split across fragments",
                "IFS=,\ntest x = ${z:-x,-}${w:-v} a[pkgrel=2]\n",
                "test",
            ),
            (
                "brace consumed joined fragments",
                "IFS=,\nread -p {${z:-prompt,},x}${w:-pkgrel} <<<2\n",
                "read",
            ),
            (
                "brace bracket joined fragments",
                "IFS=,\n[ ${z:-x,}{-a,-o} -v 'a[pkgrel=2]' ]\n",
                "test",
            ),
            (
                "read glob star suffix",
                "IFS=,\nread -p ${z:-prompt,}* <<<2\n",
                "read",
            ),
            (
                "read glob question suffix",
                "IFS=,\nread -p ${z:-prompt,}pkgre? <<<2\n",
                "read",
            ),
            (
                "read glob class split across fragments",
                "IFS=,\ntouch pkgrel\nread -p ${z:-prompt,pkgre[}${w:-l]} <<<2\n",
                "read",
            ),
            (
                "read prefix glob separator fragment",
                "IFS=,\ntouch a pkgrel\nread -p [a-z]*${z:-,x} <<<2\n",
                "read",
            ),
            (
                "mapfile quantum callback joined fragments",
                "IFS=,\nmapfile -c ${z:-1,}${w:--C} typeset <<<pkgrel=2\n",
                "mapfile",
            ),
            (
                "read second consumed joined fragments",
                "IFS=,\nread -p prompt -d ${z:-x,}${w:-pkgrel} <<<2\n",
                "read",
            ),
            (
                "read special shape across boundary",
                "IFS=,\nread -p ${z:-prompt,}${w:-PS4} <<<'${pkgrel=2}'\n",
                "read",
            ),
            (
                "read alternate joined fragments",
                "z=1\nIFS=,\nread -p ${z:+prompt,}${w:-pkgrel} <<<2\n",
                "read",
            ),
            (
                "read assign joined fragments",
                "IFS=,\nread -p ${z:=prompt,}${w:-pkgrel} <<<2\n",
                "read",
            ),
            (
                "getopts shape split across fragments",
                "IFS=,\ngetopts ${z:-a,pkg}${w:-rel} x -a\n",
                "getopts",
            ),
            (
                "attached mapfile fragment split",
                "mapfile -d${z:-x pkgrel} <<<2\n",
                "mapfile",
            ),
        ] {
            let pkgbuild = format!("{base}{suffix}");
            let error = match plan_with(&pkgbuild, SRCINFO, Some("6.1")) {
                Ok(_) => panic!("{name}: stamped"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
        for (name, suffix) in [
            (
                "quoted fragment",
                "read -p \"${z:-prompt pkgrel}\" x <<<2\n",
            ),
            (
                "single-quoted inside value",
                "read -p ${z:-'prompt pkgrel'} x <<<2\n",
            ),
            (
                "double-quoted inside value",
                "read -p ${z:-\"prompt pkgrel\"} x <<<2\n",
            ),
            (
                "escaped inside value",
                "read -p ${z:-prompt\\ pkgrel} x <<<2\n",
            ),
            (
                "ansi-c inside value",
                "read -p ${z:-$'prompt pkgrel'} x <<<2\n",
            ),
            (
                "quoted glob inside value",
                "touch a pkgrel\nread -p ${z:-'*'} x <<<2\n",
            ),
            (
                "escaped glob inside value",
                "touch a pkgrel\nread -p ${z:-\\*} x <<<2\n",
            ),
            (
                "nested quoted inside value",
                "read -p ${z:-\"${w:-a b}\"} x <<<2\n",
            ),
            (
                "nested single-quoted inside value",
                "read -p ${z:-'${w:-a b}'} x <<<2\n",
            ),
            ("nested quoted value", "read -p ${z:-${w:-'a b'}} x <<<2\n"),
            ("plain fragment prompt", "read -p ${z:-prompt} x <<<2\n"),
            ("fragment bracket alone", "read -p ${z:-[} x <<<2\n"),
            ("fragment at alone", "read -p ${z:-@} x <<<2\n"),
            ("escaped dollar fragment", "read -p \\${z:-*} x <<<2\n"),
            ("single-quoted fragment", "read -p '${z:-*}' x <<<2\n"),
            (
                "attached read plain glob",
                "touch a pkgrel\nread -p[a-z]* x <<<2\n",
            ),
            (
                "attached mapfile plain glob",
                "touch a pkgrel\nmapfile -d[a-z]* x <<<2\n",
            ),
            ("echo fragment split", "echo ${z:-a pkgrel}\n"),
            ("echo fragment glob", "echo ${z:-*}\n"),
            ("printf dashdash fragment", "printf -- ${z:- -v pkgrel} 2\n"),
            ("printf format data fragment", "printf %s ${z:-*}\n"),
            ("assign fragment glob", "x=${z:-*}\n"),
            ("assign fragment split", "x=${z:-a b}\n"),
            ("declare assign fragment split", "declare x=${z:-a b}\n"),
            ("export assign fragment split", "export x=${z:-a pkgrel}\n"),
            ("array fragment split", "a=(${z:-x [pkgrel=2]=y})\n"),
            (
                "for list fragment",
                "for x in ${z:-a pkgrel}; do echo \"$x\"; done\n",
            ),
            (
                "select list fragment",
                "select x in ${z:-a pkgrel}; do break; done\n",
            ),
            ("case subject fragment", "case ${z:-*} in *) ;; esac\n"),
            (
                "double bracket pattern fragment",
                "[[ pkgrel == ${z:-*} ]]\n",
            ),
            ("bracket plain fragment", "[ ${z:-x} = x ]\n"),
            ("bracket quoted fragment", "[ x = \"${z:- -v}\" ]\n"),
            ("command lookup fragment", "command -v ${z:-*}\n"),
            ("type fragment", "type ${z:-*}\n"),
            ("cd fragment", "cd ${z:-*}\n"),
            ("hash fragment", "hash ${z:- -p /bin/true pkgrel}\n"),
            ("shift fragment", "package() {\n  shift ${z:-1 pkgrel}\n}\n"),
            ("set dashdash fragment", "set -- ${z:- -o posix}\n"),
            ("getopts extra fragment", "getopts a x ${z:-*}\n"),
            ("herestring fragment", "read x <<< ${z:-*}\n"),
            ("redirect fragment", "true > ${z:-*}\n"),
            (
                "error operator fragment",
                "z=prompt\nread -p ${z:?a b} x <<<2\n",
            ),
            ("test plain fragment comparison", "test ${z:-x} = x\n"),
            (
                "test quoted fragment comparison",
                "test x = x \"${z:- -a -v a[pkgrel=2]}\"\n",
            ),
            (
                "mapfile quoted callback value",
                "mapfile -d ${z:-'x -C'} typeset <<<line\n",
            ),
            (
                "residual brace carried consumed",
                "read -p {prompt,pkgrel}$x <<<2\n",
            ),
            (
                "residual glob carried consumed",
                "read -p $x[a-z]* x <<<2\n",
            ),
            ("residual carried consumed", "read -p $x y <<<2\n"),
            ("residual computed consumed", "read -p $(printf x) y <<<2\n"),
            (
                "plain two fragment read prompt",
                "read -p ${z:-pro}${w:-mpt} x <<<2\n",
            ),
            ("plain two fragment test", "test ${z:-x}${w:-y} = xy\n"),
            (
                "literal comma prefix fragment shape",
                "IFS=,\nread -p prompt,${w:-pkgrel} x <<<2\n",
            ),
            (
                "literal comma between fragments",
                "IFS=,\nread -p ${z:-prompt},${w:-pkgrel} x <<<2\n",
            ),
            (
                "quoted separator suffix shape",
                "IFS=,\nread -p ${z:-'prompt,'}pkgrel x <<<2\n",
            ),
            (
                "empty fragment shape prompt",
                "read -p ${z:-}${w:-pkgrel} x <<<2\n",
            ),
            (
                "literal prefix shape fragment",
                "read -p pkg${z:-rel} x <<<2\n",
            ),
            (
                "echo joined fragments",
                "IFS=,\necho ${z:-prompt,}${w:-pkgrel}\n",
            ),
            (
                "printf dashdash joined fragments",
                "IFS=,\nprintf -- ${z:-x,}${w:--v} pkgrel 2\n",
            ),
            (
                "bracket joined words plain",
                "[ ${z:-x,} = ${w:-pkgrel} ]\n",
            ),
            (
                "residual carried suffix separator",
                "IFS=,\nread -p ${z:-prompt,}$x y <<<2\n",
            ),
            (
                "residual computed suffix separator",
                "IFS=,\nread -p ${z:-prompt,}$(printf x) y <<<2\n",
            ),
            ("residual carried test", "test x = x $x\n"),
        ] {
            let pkgbuild = format!("{base}{suffix}");
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.config_files()[0].contents.contains("pkgrel=6.1"),
                "{name}: {}",
                plan.config_files()[0].contents
            );
        }
    }

    #[test]
    fn release_stamp_refuses_glob_conjunction_sequence() {
        // A glob pattern word pathname-expands before the
        // builtin parses its sequence, so a pattern that
        // can match a `test` conjunction puts the next
        // word in operator position in every operator
        // spelling, a pattern that can supply the
        // conjunction and `-v` judges the following
        // operand, and a conjunction or comparison
        // following an escape-quoted operator's operand
        // is recognised in any spelling. The same
        // sequence judgement keeps option parsing alive
        // after a modelled-cluster pattern in `wait`,
        // `jobs`, `set`, and `shopt`, in every spelling
        // the parser splits into adjacent argument nodes
        // (`set [\+]e -o posix`, `jobs [\-]xl printf -v
        // pkgrel 2`, `command [\-]p set -o posix`,
        // `read [\-]a pkgrel`) as in the whole-word
        // spelling, carries an enabling
        // or `-o` `shopt` pattern's state into the names
        // after it, and consumes a `set` `-o`/`+o` name
        // only where bash consumes it. Modelled reads, a
        // quoted or escaped pattern spelling, `echo` and
        // `printf --` sequences, and carried values stay
        // modelled.
        let base = "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\na=(10 20 30)\n";
        for (name, suffix, shape) in [
            (
                "fragment first operand glob conjunction",
                "IFS=,; test ${z:-x,} [-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob conjunction glob operator",
                "test x = x [-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob or conjunction",
                "test x = x [-]o [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob conjunction ansi-c operator",
                "test x = x [-]a $'-v' a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob conjunction translated operator",
                "test x = x [-]a $\"-v\" a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob conjunction fragment operator",
                "test x = x [-]a ${z:--v} a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob conjunction no comparison",
                "test x [-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "class conjunction class operator",
                "test x = x [-][a] [-][v] a[pkgrel=2]\n",
                "test",
            ),
            (
                "suffix class conjunction operator",
                "test x = x -[a] -[v] a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob conjunction star operator",
                "test x = x [-]a [-]* a[pkgrel=2]\n",
                "test",
            ),
            (
                "star conjunction glob operator",
                "test x = x [-]* [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "command glob conjunction",
                "command test x = x [-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "builtin glob conjunction",
                "builtin test x = x [-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "negated glob conjunction",
                "! test x = x [-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "paren glob conjunction",
                "test \\( x = x [-]a [-]v a[pkgrel=2] \\)\n",
                "test",
            ),
            (
                "function glob conjunction",
                "package() { test x = x [-]a [-]v a[pkgrel=2]; }\n",
                "test",
            ),
            (
                "if glob conjunction",
                "if test x = x [-]a [-]v a[pkgrel=2]; then true; fi\n",
                "test",
            ),
            (
                "redirect glob conjunction",
                "test x = x [-]a >/dev/null [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "quoted operand glob conjunction",
                "test x = x [-]a [-]v 'a[pkgrel=2]'\n",
                "test",
            ),
            (
                "append operand glob conjunction",
                "test x = x [-]a [-]v a[pkgrel+=2]\n",
                "test",
            ),
            (
                "question conjunction",
                "test x = x ?a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "negated class conjunction",
                "test x = x [!x]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "ansi-c merged glob conjunction",
                "test x = x $''[-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "fragment merged glob conjunction",
                "test x = x ${z:-}[-]a [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "ansi-c dash class conjunction",
                "test x = x $'-'[a] [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "glob quoted suffix conjunction",
                "test x = x [-]'a' [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "bang glob predecessor",
                "test [!a] [-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "ansi-c merged glob operator",
                "test x = x [-]a $''[-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "fragment merged glob operator",
                "test x = x [-]a ${z:-}[-]v a[pkgrel=2]\n",
                "test",
            ),
            (
                "supply conjunction operator pattern",
                "test x = x [-][av] a[pkgrel=2]\n",
                "test",
            ),
            (
                "following glob conjunction",
                "test $'-v' a[pkgrel=2] [-]a x = x\n",
                "test",
            ),
            (
                "following glob comparison",
                "test $'-v' a[pkgrel=2] [=] x\n",
                "test",
            ),
            (
                "following question comparison",
                "test $'-v' a[pkgrel=2] ? x\n",
                "test",
            ),
            ("wait glob sequence", "wait [-]n [-]p pkgrel\n", "wait"),
            (
                "wait glob modelled literal",
                "wait [-]n -p pkgrel\n",
                "wait",
            ),
            ("wait question modelled", "wait ?n [-]p pkgrel\n", "wait"),
            ("wait multi modelled", "wait [-][nf] [-]p pkgrel\n", "wait"),
            (
                "jobs glob sequence",
                "jobs [-]l [-]x printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs glob modelled literal",
                "jobs [-]l -x printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs multi modelled",
                "jobs [-][lr] [-]x printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "shopt glob sequence",
                "shopt [-]q [-]s lastpipe\n",
                "shell mode",
            ),
            (
                "shopt glob modelled literal",
                "shopt [-]q -s lastpipe\n",
                "shell mode",
            ),
            (
                "shopt glob enabling names",
                "shopt [-]s extglob lastpipe\n",
                "shell mode",
            ),
            (
                "shopt multi enabling names",
                "shopt [-][qs] extglob lastpipe\n",
                "shell mode",
            ),
            (
                "shopt glob set sequence",
                "shopt [-]o -s posix\n",
                "shell mode",
            ),
            (
                "shopt glob enabling set sequence",
                "shopt [-]s [-]o posix\n",
                "shell mode",
            ),
            (
                "set plus glob sequence",
                "touch -- +e\nset [+]e -o posix\n",
                "shell mode",
            ),
            ("set plus glob keyword", "set [+]e -k\n", "shell mode"),
            ("set plus glob nounset", "set [+]u -o posix\n", "shell mode"),
            (
                "set plus glob multi",
                "set [+][eu] -o posix\n",
                "shell mode",
            ),
            ("set plus glob xtrace", "set [+]x -k\n", "shell mode"),
            (
                "set plus o glob consumed name",
                "touch -- +o\nset [+]o posix -o posix\n",
                "shell mode",
            ),
            (
                "set plus o glob unconsumed option",
                "set [+]o -o posix\n",
                "shell mode",
            ),
            ("set plus o glob keyword", "set [+]o -k\n", "shell mode"),
            (
                "set plus glob following glob o",
                "set [+]e [-]o posix\n",
                "shell mode",
            ),
            (
                "set plus glob following glob keyword",
                "set [+]e [-]k\n",
                "shell mode",
            ),
            (
                "set plus glob following star o",
                "set [+]e *o posix\n",
                "shell mode",
            ),
            (
                "set plus glob following brace",
                "set [+]e {-o,posix}\n",
                "shell mode",
            ),
            (
                "set plus glob following ansi-c",
                "set [+]e $'-o' posix\n",
                "shell mode",
            ),
            (
                "set plus glob following fragment",
                "set [+]e ${z:--o} posix\n",
                "shell mode",
            ),
            (
                "command set plus glob sequence",
                "command set [+]e -o posix\n",
                "shell mode",
            ),
            (
                "builtin set plus glob sequence",
                "builtin set [+]e -o posix\n",
                "shell mode",
            ),
            (
                "if set plus glob sequence",
                "if set [+]e -o posix; then true; fi\n",
                "shell mode",
            ),
            (
                "function set plus glob sequence",
                "package() { set [+]e -o posix; }\n",
                "shell mode",
            ),
            (
                "redirect set plus glob sequence",
                "set [+]e >/dev/null -o posix\n",
                "shell mode",
            ),
            (
                "set minus glob nounset",
                "set [-]u -o posix\n",
                "shell mode",
            ),
            ("set minus glob allexport", "set [-]a -k\n", "shell mode"),
            (
                "set minus glob multi",
                "set [-][au] -o posix\n",
                "shell mode",
            ),
            (
                "set sign glob nounset",
                "set [+-]u -o posix\n",
                "shell mode",
            ),
            ("set question nounset", "set ?u -o posix\n", "shell mode"),
            (
                "set negated class allexport",
                "set [!x]a -o posix\n",
                "shell mode",
            ),
            (
                "set minus o modelled name sequence",
                "set [-]o pipefail -k\n",
                "shell mode",
            ),
            (
                "set question o modelled name sequence",
                "set ?o pipefail -k\n",
                "shell mode",
            ),
            (
                "set plus o glob name sequence",
                "set [+]o [p]osix -o posix\n",
                "shell mode",
            ),
            (
                "set plus o question name sequence",
                "set [+]o ?ipefail -k\n",
                "shell mode",
            ),
            (
                "set plus o star sequence",
                "set [+]o * posix\n",
                "shell mode",
            ),
            (
                "set plus multi o consumed name",
                "set [+][eo] posix -o posix\n",
                "shell mode",
            ),
            (
                "set plus multi o unconsumed option",
                "set [+][eo] -o posix\n",
                "shell mode",
            ),
            (
                "set plus cluster o name sequence",
                "set [+]eo posix -k\n",
                "shell mode",
            ),
            (
                "set minus cluster o name sequence",
                "set [-]eo pipefail -k\n",
                "shell mode",
            ),
            (
                "set plus o cluster name sequence",
                "set [+]of posix -k\n",
                "shell mode",
            ),
            (
                "set minus o cluster name sequence",
                "set [-]of pipefail -k\n",
                "shell mode",
            ),
            ("set minus o keyword cluster", "set [-]ok\n", "shell mode"),
            (
                "set minus o cluster unmodelled name",
                "set [-]ofoo posix\n",
                "shell mode",
            ),
            (
                "set minus modelled o cluster name",
                "set [-]foo posix\n",
                "shell mode",
            ),
            (
                "set minus o unknown cluster name",
                "set [-]oz posix\n",
                "shell mode",
            ),
            ("set question o keyword cluster", "set ?ok\n", "shell mode"),
            ("set plus alone sequence", "set + -o posix\n", "shell mode"),
            (
                "set plus glob alone sequence",
                "set [+] -o posix\n",
                "shell mode",
            ),
            (
                "set question alone sequence",
                "set ? -o posix\n",
                "shell mode",
            ),
            (
                "set sign glob alone sequence",
                "set [+-] -o posix\n",
                "shell mode",
            ),
            (
                "set brace plus sequence",
                "set {+,-o,posix}\n",
                "shell mode",
            ),
            (
                "set plus glob chain",
                "set [+]e [+]u [+]o posix -k\n",
                "shell mode",
            ),
            (
                "set ansi-c brace plus glob sequence",
                "set $''{[+]e,-o,posix}\n",
                "shell mode",
            ),
            (
                "set fragment brace plus glob sequence",
                "set ${z:-}{[+]e,-o,posix}\n",
                "shell mode",
            ),
            (
                "set plus glob question o sequence",
                "set [+]e ?o pipefail -k\n",
                "shell mode",
            ),
            (
                "set plus o following glob o",
                "set [+]o [-]o posix\n",
                "shell mode",
            ),
            (
                "set plus o following brace",
                "set [+]o {-o,posix}\n",
                "shell mode",
            ),
            (
                "set plus o following ansi-c",
                "set [+]o $'-o' posix\n",
                "shell mode",
            ),
            (
                "jobs modelled x cluster",
                "jobs [-]lx printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs x modelled cluster",
                "jobs [-]xl printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs question modelled x cluster",
                "jobs ?lx printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs modelled glob x cluster",
                "jobs [-]l[x] printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "declare glob flag sequence",
                "declare [-]x pkgrel\n",
                "declaration",
            ),
            ("unset glob flag sequence", "unset [-]v pkgrel\n", "unset"),
            ("read glob flag sequence", "read [-]r pkgrel\n", "read"),
            (
                "mapfile glob flag sequence",
                "mapfile [-]t pkgrel\n",
                "mapfile",
            ),
            (
                "getopts glob optstring sequence",
                "getopts [+]a pkgrel -a\n",
                "getopts",
            ),
            ("let glob terminator sequence", "let [-]- pkgrel=2\n", "let"),
            (
                "set extglob plus sequence",
                "set @(+e) -o posix\n",
                "syntax",
            ),
            (
                "set plus glob quoted suffix sequence",
                "set [+]e'' -o posix\n",
                "shell mode",
            ),
            (
                "set ansi-c merged plus glob sequence",
                "set $''[+]e -o posix\n",
                "shell mode",
            ),
            (
                "set fragment merged plus glob sequence",
                "set ${z:-}[+]e -o posix\n",
                "shell mode",
            ),
            (
                "set plus o ansi-c name sequence",
                "set [+]o $'posix' -k\n",
                "shell mode",
            ),
            (
                "set minus o question name sequence",
                "set [-]o ?ipefail -k\n",
                "shell mode",
            ),
            (
                "jobs extglob modelled x cluster",
                "jobs @(-lx) printf -v pkgrel 2\n",
                "syntax",
            ),
            (
                "wait ansi-c brace sequence",
                "wait $''{[-]n,-p,pkgrel}\n",
                "wait",
            ),
            (
                "shopt ansi-c brace sequence",
                "shopt $''{[-]s,lastpipe}\n",
                "shell mode",
            ),
            (
                "jobs ansi-c brace sequence",
                "jobs $''{[-]l,-x,printf,-v,pkgrel,2}\n",
                "jobs",
            ),
            (
                "set split plus glob sequence",
                "set [\\+]e -o posix\n",
                "shell mode",
            ),
            (
                "set split minus glob sequence",
                "set [\\-]e -o posix\n",
                "shell mode",
            ),
            (
                "set split plus o glob sequence",
                "set [\\+]o posix -k\n",
                "shell mode",
            ),
            (
                "set split minus o glob sequence",
                "set [\\-]o posix\n",
                "shell mode",
            ),
            (
                "set split plus keyword glob sequence",
                "set [\\+]k -o posix\n",
                "shell mode",
            ),
            (
                "set split plus alone sequence",
                "set [\\+] -o posix\n",
                "shell mode",
            ),
            (
                "set split class escape sequence",
                "set [\\-a]e -o posix\n",
                "shell mode",
            ),
            (
                "set split suffix escape sequence",
                "set [+]\\e -o posix\n",
                "shell mode",
            ),
            (
                "set split brace sequence",
                "set {[\\+]e,-o,posix}\n",
                "shell mode",
            ),
            (
                "set plus glob split following sequence",
                "set [+]e [\\-]o posix\n",
                "shell mode",
            ),
            (
                "set split minus o unknown cluster",
                "set [\\-]ofoo posix\n",
                "shell mode",
            ),
            (
                "jobs split x cluster sequence",
                "jobs [\\-]xl printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs split modelled x sequence",
                "jobs [\\-]l -x printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs modelled split x sequence",
                "jobs [-]l [\\-]x printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "jobs split x sequence",
                "jobs [\\-]x printf -v pkgrel 2\n",
                "jobs",
            ),
            (
                "wait split modelled sequence",
                "wait [\\-]n -p pkgrel\n",
                "wait",
            ),
            ("wait split p sequence", "wait [\\-]p pkgrel\n", "wait"),
            (
                "wait split brace sequence",
                "wait {[\\-]n,-p,pkgrel}\n",
                "wait",
            ),
            (
                "wait modelled split p sequence",
                "wait [-]n [\\-]p pkgrel\n",
                "wait",
            ),
            (
                "wait split attached p sequence",
                "wait [\\-]ppkgrel\n",
                "wait",
            ),
            (
                "shopt split enabling sequence",
                "shopt [\\-]s lastpipe\n",
                "shell mode",
            ),
            (
                "shopt split escaped enabling sequence",
                "shopt [\\-]\\s lastpipe\n",
                "shell mode",
            ),
            (
                "shopt split brace sequence",
                "shopt {[\\-]s,lastpipe}\n",
                "shell mode",
            ),
            (
                "shopt query split enabling sequence",
                "shopt [-]q [\\-]s lastpipe\n",
                "shell mode",
            ),
            (
                "shopt split enabling names sequence",
                "shopt [\\-]s extglob lastpipe\n",
                "shell mode",
            ),
            (
                "command set split plus glob sequence",
                "command set [\\+]e -o posix\n",
                "shell mode",
            ),
            (
                "command split prefix sequence",
                "command [\\-]p set -o posix\n",
                "shell mode",
            ),
            (
                "command glob prefix sequence",
                "command [-]p set -o posix\n",
                "shell mode",
            ),
            (
                "command ambiguous glob prefix sequence",
                "command [-][pv] set -o posix\n",
                "shell mode",
            ),
            (
                "builtin split terminator sequence",
                "builtin [\\-]- set -o posix\n",
                "shell mode",
            ),
            (
                "builtin glob terminator sequence",
                "builtin [-]- set -o posix\n",
                "shell mode",
            ),
            (
                "command split terminator sequence",
                "command [\\-][\\-] set -o posix\n",
                "shell mode",
            ),
            (
                "if set split plus glob sequence",
                "if set [\\+]e -o posix; then true; fi\n",
                "shell mode",
            ),
            (
                "command split command word sequence",
                "command [\\s]et -o posix\n",
                "command",
            ),
            (
                "builtin split command word sequence",
                "builtin [\\s]et -o posix\n",
                "command",
            ),
            (
                "time split command word sequence",
                "time [\\s]et -o posix\n",
                "command",
            ),
            (
                "command split prefix split command word",
                "command [\\-]p [\\s]et -o posix\n",
                "command",
            ),
            (
                "time split prefix sequence",
                "time [\\-]p set -o posix\n",
                "shell mode",
            ),
            (
                "time split assignment sequence",
                "time [\\a][pkgrel=2]=99\n",
                "command",
            ),
            (
                "read split array target sequence",
                "read [\\-]a pkgrel\n",
                "read",
            ),
            (
                "read split modelled target sequence",
                "read [\\-]r pkgrel\n",
                "read",
            ),
            (
                "read split prompt target sequence",
                "read [\\-]p prompt pkgrel\n",
                "read",
            ),
            (
                "read split brace target sequence",
                "read {[\\-]a,pkgrel}\n",
                "read",
            ),
            (
                "mapfile split modelled target sequence",
                "mapfile [\\-]t pkgrel\n",
                "mapfile",
            ),
            (
                "mapfile split callback sequence",
                "mapfile [\\-]C cb\n",
                "mapfile",
            ),
            (
                "mapfile consumed split callback sequence",
                "mapfile -d [\\-]C cb\n",
                "mapfile",
            ),
            (
                "mapfile split callback after consumed",
                "mapfile -d x [\\-]C cb\n",
                "mapfile",
            ),
            (
                "let split terminator sequence",
                "let [\\-]- pkgrel=2\n",
                "let",
            ),
        ] {
            let pkgbuild = format!("{base}{suffix}");
            let error = plan_with(&pkgbuild, SRCINFO, Some("6.1")).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{name}: {error}"
            );
            assert!(error.to_string().contains("pkgrel"), "{name}: {error}");
            assert!(error.to_string().contains(shape), "{name}: {error}");
        }
        for (name, suffix) in [
            ("glob conjunction read", "test x = x [-]a [-]v pkgrel\n"),
            ("glob conjunction file", "test x = x [-]a [-]f file\n"),
            ("supply pattern read", "test x = x [-][av] pkgrel\n"),
            (
                "quoted glob conjunction",
                "test x = x '[-]a' [-]v a[pkgrel=2]\n",
            ),
            (
                "escaped glob conjunction",
                "test x = x \\[-]a [-]v a[pkgrel=2]\n",
            ),
            ("echo sequence", "echo [-]a [-]v a[pkgrel=2]\n"),
            (
                "printf dashdash sequence",
                "printf -- [-]a [-]v a[pkgrel=2]\n",
            ),
            ("wait modelled pattern", "wait [-]n %1\n"),
            ("jobs modelled pattern", "jobs [-]l %1\n"),
            ("shopt query pattern", "shopt [-]q nullglob\n"),
            ("shopt enabling modelled", "shopt [-]s extglob\n"),
            ("shopt set query", "shopt [-]o posix\n"),
            (
                "residual carried conjunction",
                "test x = x $x [-]v a[pkgrel=2]\n",
            ),
            ("residual brace carried", "echo {prompt,pkgrel}$x\n"),
            ("residual glob carried", "echo $x[a-z]*\n"),
            ("set plus glob modelled", "set [+]e\n"),
            ("set plus glob modelled name", "set [+]e -o pipefail\n"),
            ("set plus o glob modelled name", "set [+]o posix\n"),
            (
                "set plus glob plus o modelled name",
                "set [+]e [+]o posix\n",
            ),
            ("set plus glob terminator", "set [+]e -- -o posix\n"),
            ("set plus o glob terminator", "set [+]o -- -o posix\n"),
            (
                "set plus glob glob terminator",
                "set [+]e [-]- [-]o posix\n",
            ),
            ("set glob terminator", "set [-]- -o posix\n"),
            ("set question terminator", "set ?- -o posix\n"),
            ("set plus glob positional", "set [+]e foo -o posix\n"),
            ("set plus glob invalid", "set [+]z -o posix\n"),
            ("set minus glob invalid cluster", "set [-]kz\n"),
            (
                "set minus o unknown modelled name",
                "set [-]oz pipefail -k\n",
            ),
            ("set plus o unknown modelled name", "set [+]oz posix -k\n"),
            ("set quoted plus glob", "set '[+]e' -o posix\n"),
            ("set escaped plus glob", "set \\[+]e -o posix\n"),
            ("set plus o unknown name", "set [+]o foo -k\n"),
            ("set plus multi o modelled name", "set [+][eo] pipefail\n"),
            (
                "set plus multi o modelled option",
                "set [+][eo] -o pipefail\n",
            ),
            ("jobs modelled x no command", "jobs [-]lx\n"),
            (
                "jobs plus glob invalid",
                "jobs [+]l -x printf -v pkgrel 2\n",
            ),
            ("jobs glob terminator", "jobs [-]- -x printf -v pkgrel 2\n"),
            ("wait plus glob invalid", "wait [+]n -p pkgrel\n"),
            ("shopt plus glob invalid", "shopt [+]s lastpipe\n"),
            (
                "test plus conjunction",
                "test x = x [+]a [-]v a[pkgrel=2]\n",
            ),
            ("printf plus glob format", "printf [+]v pkgrel 2\n"),
            ("printf glob terminator format", "printf [-]- -v pkgrel 2\n"),
            ("set plus o glob name alone", "set [+]o [a-z]*\n"),
            ("set minus o modelled name alone", "set [-]o pipefail\n"),
            ("wait ansi-c brace modelled", "wait $''{[-]n,%1}\n"),
            ("set split plus glob modelled", "set [\\+]e\n"),
            (
                "set split plus glob modelled name",
                "set [\\+]e -o pipefail\n",
            ),
            (
                "set split plus glob terminator",
                "set [\\\\+]e -- -o posix\n",
            ),
            ("jobs split x cluster no command", "jobs [\\-]xl\n"),
            ("wait split modelled pattern", "wait [\\-]n %1\n"),
            ("shopt split enabling modelled", "shopt [\\-]s extglob\n"),
            ("shopt split set query", "shopt [\\-]o posix\n"),
            (
                "command split prefix modelled name",
                "command [\\-]p set -o pipefail\n",
            ),
            (
                "command glob prefix modelled name",
                "command [-]p set -o pipefail\n",
            ),
            (
                "command split lookup sequence",
                "command [\\-]v set -o posix\n",
            ),
            (
                "command glob lookup sequence",
                "command [-]v set -o posix\n",
            ),
            (
                "command ambiguous glob prefix modelled",
                "command [-][pv] set -o pipefail\n",
            ),
            (
                "builtin split terminator modelled",
                "builtin [\\-]- set -o pipefail\n",
            ),
            (
                "time split prefix modelled name",
                "time [\\-]p set -o pipefail\n",
            ),
            ("read split modelled option", "read [\\-]r x\n"),
            ("read split array option", "read [\\-]a x\n"),
            ("read consumed split option", "read -p [\\-]a x\n"),
            ("mapfile split modelled option", "mapfile [\\-]t x\n"),
            ("echo split sequence", "echo [\\+]e -o posix\n"),
            (
                "printf dashdash split sequence",
                "printf -- [\\-]v pkgrel 2\n",
            ),
        ] {
            let pkgbuild = format!("{base}{suffix}");
            let plan = plan_with(&pkgbuild, SRCINFO, Some("6.1"))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                plan.config_files()[0].contents.contains("pkgrel=6.1"),
                "{name}: {}",
                plan.config_files()[0].contents
            );
        }
    }

    #[test]
    fn release_stamp_refuses_deeply_nested_recipe() {
        // Unmodelled nesting refuses instead of overflowing
        // the stack: the traversal is iterative and
        // depth-bounded, and a nested command substitution
        // in command position refuses as an indirect
        // command word before the bound.
        let nested = format!(
            "pkgname=hello\npkgrel=1\narch=('x86_64')\nx={}true{}\n",
            "$(".repeat(10_000),
            ")".repeat(10_000)
        );
        let error = plan_with(&nested, SRCINFO, Some("6.1")).unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        assert!(error.to_string().contains("pkgrel"), "{error}");
        let nested = format!(
            "pkgname=hello\npkgrel=1\narch=('x86_64')\npackage() {{\n{}true{}\n}}\n",
            "(".repeat(10_000),
            ")".repeat(10_000)
        );
        let error = plan_with(&nested, SRCINFO, Some("6.1")).unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        assert!(error.to_string().contains("pkgrel"), "{error}");
        assert!(error.to_string().contains("syntax"), "{error}");
    }

    #[test]
    fn release_stamp_declares_optional_debug_artifact() {
        // The debug package makepkg may write (recipe
        // `options=(debug)` or a root makepkg.conf enabling
        // it) is an exact optional spec beside the required
        // declared packages, with or without the option in
        // .SRCINFO; stamping never drops it from collection.
        for srcinfo in [
            SRCINFO,
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\toptions = debug\n\npkgname = hello\n",
            "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\toptions = !debug\n\npkgname = hello\n",
        ] {
            let plan = plan_with(
                "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
                srcinfo,
                Some("6.1"),
            )
            .unwrap();
            let specs: Vec<(&str, bool)> = plan
                .artifact_specs()
                .iter()
                .map(|spec| (spec.pattern(), spec.required()))
                .collect();
            assert_eq!(
                specs,
                [
                    ("ARCHPKGS/hello-1.0-6.1-x86_64.pkg.tar.zst", true),
                    ("ARCHPKGS/hello-debug-1.0-6.1-x86_64.pkg.tar.zst", false),
                ]
            );
        }
    }

    #[test]
    fn release_stamp_refuses_stamped_name_collision() {
        let (dir, request) = fixture(true);
        std::fs::write(dir.join(STAMPED_RECIPE), "pkgrel=9\n").unwrap();
        let request = request.with_release("6.1").unwrap();
        let error = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains(STAMPED_RECIPE), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn declare_without_srcinfo_reads_literal_pkgbuild() {
        // OBS rejects dotfile source names, so the OBS
        // surface declares from literal PKGBUILD assignments.
        let (dir, request) = fixture(false);
        let declaration = ArchBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        assert_eq!(declaration.outputs[0].name, "hello");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn brace_sequence_extreme_endpoints_do_not_overflow() {
        // Endpoints and steps at the i64 extremes judge
        // mathematically: an over-bound sequence supplies
        // no judged name, an in-bound one supplies its
        // exact values, and neither panics nor wraps.
        assert_eq!(
            brace_sequence("-9223372036854775808..9223372036854775807"),
            None
        );
        assert_eq!(
            brace_sequence("0..9223372036854775807..4611686018427387904"),
            Some(vec!["0".to_owned(), "4611686018427387904".to_owned()])
        );
        assert_eq!(
            brace_sequence("9223372036854775807..-9223372036854775808..9223372036854775807"),
            Some(vec![
                "9223372036854775807".to_owned(),
                "0".to_owned(),
                "-9223372036854775807".to_owned(),
            ])
        );
        assert_eq!(
            brace_sequence("0..10..-9223372036854775808"),
            Some(vec!["0".to_owned()])
        );
        assert_eq!(
            brace_sequence("a..z..-9223372036854775808"),
            Some(vec!["a".to_owned()])
        );
    }

    #[test]
    fn ansi_c_control_escapes_decode_the_named_character() {
        // Bash `\cX` is the control character X names:
        // `\cp` is U+0010, `\c[` is ESC, `\c?` is DEL,
        // `\c@` is NUL. A missing or non-ASCII X names no
        // character and decodes to the replacement, which
        // spells no name or operator.
        assert_eq!(decode_ansi_c(r"\cp"), "\u{10}");
        assert_eq!(decode_ansi_c(r"\c["), "\u{1b}");
        assert_eq!(decode_ansi_c(r"\c?"), "\u{7f}");
        assert_eq!(decode_ansi_c(r"\c@"), "\u{0}");
        assert_eq!(decode_ansi_c(r"\cA"), "\u{1}");
        assert_eq!(decode_ansi_c(r"\ca"), "\u{1}");
        assert_eq!(decode_ansi_c(r"\c"), "\u{fffd}");
        assert_eq!(decode_ansi_c("\\c\u{e9}"), "\u{fffd}");
        // The unit judgement consumes X with the escape:
        // `$'\c-v'` is a control character and `v`, never
        // a `-` unit that could spell an option.
        assert_eq!(ansi_c_units(r"\c-v"), vec![Some('\0'), Some('v')]);
    }

    #[test]
    fn literal_declaration_refuses_expansion_and_conditionals() {
        for recipe in [
            "pkgname=hello\npkgver=$_ver\npkgrel=1\narch=('x86_64')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n\
             if [[ $CARCH == x86_64 ]]; then\ndepends=(glibc)\nfi\n",
            "pkgname=hello\npkgver=1.0\npkgver=2.0\npkgrel=1\n\
             arch=('x86_64')\n",
        ] {
            let (dir, request) = fixture(false);
            std::fs::write(dir.join("PKGBUILD"), recipe).unwrap();
            let error = ArchBackend::new().declare(&request).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{recipe}: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn literal_declaration_reads_split_packages() {
        let (dir, request) = fixture(false);
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgbase=hello\npkgname=(hello hello-data)\npkgver=1.0\n\
             pkgrel=1\narch=('any')\nsource=('hello.txt')\n\
             package_hello() {\n  depends=(glibc)\n}\n\
             package_hello-data() {\n  :\n}\n",
        )
        .unwrap();
        let declaration = ArchBackend::new().declare(&request).unwrap();
        let names: Vec<&str> = declaration
            .outputs
            .iter()
            .map(|output| output.name.as_str())
            .collect();
        assert_eq!(names, ["hello", "hello-data"]);
        assert!(
            declaration
                .dependencies
                .iter()
                .any(|dep| dep.name == "glibc")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn literal_declaration_refuses_top_level_mutation() {
        for recipe in [
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=(glibc)\nunset depends\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\neval 'depends=(cmake)'\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\nsource ./common.sh\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\nlet pkgver=2\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n((pkgrel++))\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\nif false; then\npackage() { depends=(cmake); }\nfi\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() ( depends=(cmake) )\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=(glibc{,-32})\n",
            "pkgname='../evil*'\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
            "pkgname=hello\npkgver=''\npkgrel=1\narch=('x86_64')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\nepoch=abc\narch=('x86_64')\n",
            "pkgname=(hello hello)\npkgver=1.0\npkgrel=1\narch=('x86_64')\n",
            // Side effects in an unrelated top-level
            // assignment mutate the declared value bash
            // evaluates: arithmetic expansion, an
            // arithmetic subscript, and a parameter
            // assign-default.
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n_x=$(( pkgrel++ ))\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\na[pkgrel++]=1\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\na[pkgrel=2]=1\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n_x=${pkgrel:=2}\n",
        ] {
            let (dir, request) = fixture(false);
            std::fs::write(dir.join("PKGBUILD"), recipe).unwrap();
            let error = ArchBackend::new().declare(&request).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{recipe}: {error}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn literal_package_override_keeps_arch_depends() {
        let (dir, request) = fixture(false);
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n\
             depends=(glibc)\ndepends_x86_64=(cmake)\n\
             package() {\n  depends=(zlib)\n}\n",
        )
        .unwrap();
        let declaration = ArchBackend::new().declare(&request).unwrap();
        let names: Vec<&str> = declaration
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert!(names.contains(&"zlib"), "{names:?}");
        assert!(names.contains(&"cmake"), "{names:?}");
        assert!(!names.contains(&"glibc"), "{names:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn literal_array_comment_and_quoted_backslash() {
        let (dir, request) = fixture(false);
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n\
             depends=(glibc # runtime\n cmake)\n\
             ",
        )
        .unwrap();
        let declaration = ArchBackend::new().declare(&request).unwrap();
        let names: Vec<&str> = declaration
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert!(
            names.contains(&"glibc") && names.contains(&"cmake"),
            "{names:?}"
        );
        // A double-quoted backslash stays literal in bash;
        // the declared source name carries it and the bare
        // filename validation refuses it, never a silently
        // unescaped name.
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n\
             source=(\"hello\\n.txt\")\n",
        )
        .unwrap();
        assert!(ArchBackend::new().declare(&request).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn literal_package_body_mutation_and_append_override() {
        for recipe in [
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=(glibc)\npackage() { unset depends; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { (( pkgrel++ )); }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { echo $((pkgrel++)); }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { \\eval 'depends=(cmake)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { builtin eval 'depends=(cmake)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('../evil')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=([0]=cmake)\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=(glibc)\npackage() { unset depends_x86_64; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { unset source_x86_64; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { printf -v depends_x86_64 zlib; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { read depends_x86_64 <<< zlib; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { mapfile -t depends_x86_64 <<< zlib; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { for depends; do :; done; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { for\tdepends in cmake; do :; done; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc=>1.0')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc==1.0')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc<=>1.0')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc>= 1.0')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc>=1.0=2')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc>=:')\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\ndepends=('glibc>=../evil')\n",
            // An arithmetic subscript on an unrelated
            // array, and dynamic writes behind a command
            // prefix assignment or wrapper options.
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { a[pkgrel++]=1; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { FOO=1 eval 'depends=(zlib)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { command -p eval 'depends=(zlib)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { command -- eval 'depends=(zlib)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { FOO=1 unset depends; }\n",
            // Expansion side effects outside an assignment,
            // the time wrapper, and getopts assign the same
            // way in the parent shell.
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { : ${depends:=zlib}; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { echo \"${depends:=zlib}\"; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { echo ${a[pkgrel++]}; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { for x in ${depends:=zlib}; do :; done; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { time eval 'depends=(zlib)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { time -p eval 'depends=(zlib)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { getopts \"a\" depends; }\n",
            // Wrapper assignment prefixes, assigning
            // constructs, trap handlers, and expansion
            // arithmetic segments assign the same way.
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { time FOO=1 eval 'depends=(zlib)'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { time -p FOO=1 unset depends; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { time depends=zlib; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { select depends in a b; do break; done; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { sleep 0 & wait -p depends $!; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { compgen -V depends -A function; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { local -i _i; _i=pkgrel++; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { trap 'depends=(zlib)' RETURN; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { echo ${foo:(pkgrel++)}; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { _r=depends; echo ${!_r:=zlib}; }\n",
            // Arithmetic nested in an expansion segment,
            // [[ ]] arithmetic operands, and integer-
            // attribute RHS forms assign the same way.
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { echo ${foo:-$((pkgrel++))}; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { echo ${foo/$((pkgrel++))/x}; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { [[ pkgrel++ -eq 1 ]]; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { local -i _i; _i='pkgrel++'; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { local -i _i; _i=pkgrel=2; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { local -i _i; _i=pkgrel+=1; }\n",
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() { declare -ai _a; _a=(pkgrel++); }\n",
        ] {
            let (dir, request) = fixture(false);
            std::fs::write(dir.join("PKGBUILD"), recipe).unwrap();
            assert!(ArchBackend::new().declare(&request).is_err(), "{recipe}");
            let _ = std::fs::remove_dir_all(dir);
        }
        let (dir, request) = fixture(false);
        std::fs::write(
            dir.join("PKGBUILD"),
            "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\n\
             depends=(glibc)\npackage() { depends+=(cmake); }\n",
        )
        .unwrap();
        let declaration = ArchBackend::new().declare(&request).unwrap();
        let names: Vec<&str> = declaration
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert!(
            names.contains(&"glibc") && names.contains(&"cmake"),
            "{names:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn literal_package_body_plausible_constructs_declare_clean() {
        // Tests, counters, quoted literals, and comments
        // that merely mention declared variables assign
        // nothing; only the expansion's own span is judged.
        for body in [
            "[ \"$pkgname\" = hello ] && echo hi",
            "[[ $pkgver == 1.* ]] && echo hi",
            "[[ $pkgver == [0-9]* ]] && echo hi",
            "echo \"$pkgver\" $((1 + 1))",
            "for i in 1 2; do echo \"$pkgname $((i + 1))\"; done",
            "echo '${depends:=zlib}'",
            "if true; then # ${depends:=zlib}\n echo hi; fi",
            "echo \"${depends[@]}\" \"${pkgver//./-}\"",
            "case \"$pkgver\" in [0-9]*) echo hi;; esac",
            "trap 'rm -rf \"$pkgdir\"' EXIT",
            "getopts \"a\" opt",
            "select opt in a b; do break; done",
            "[[ $pkgname = hello ]] && echo hi",
            "[[ $pkgrel -eq 1 ]] && echo hi",
            "_i='pkgrel+1'; echo $_i",
        ] {
            let (dir, request) = fixture(false);
            std::fs::write(
                dir.join("PKGBUILD"),
                format!(
                    "pkgname=hello\npkgver=1.0\npkgrel=1\narch=('x86_64')\npackage() {{ {body}; }}\n"
                ),
            )
            .unwrap();
            assert!(ArchBackend::new().declare(&request).is_ok(), "{body}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
