//! Internal baselibs (`--baselibs-internal`), fail-closed.
//!
//! Stock obs-build runs `mkbaselibs` from inside the build root
//! after the build; when the root carries no `mkbaselibs`, the
//! internal form warns and skips. Generation produces packages
//! only for a built package a `baselibs.conf` names (its
//! `-debuginfo`/`-debugsource` variants included), and only
//! when the package's architecture has a baselibs target: the
//! global config maps a fixed set of source architectures to
//! targets, and the local config can add targets of its own.
//! Stock reads the config at the sources root
//! (`$TOPDIR/SOURCES/baselibs.conf`); the recipe directory is
//! checked as well, so a naming config in either place refuses
//! instead of being silently dropped for a subdirectory
//! recipe. Each location is judged independently: a `block!`
//! or target declaration in one never cancels or arms naming
//! in the other. A naming line can be narrowed by `arch`,
//! `targettype`, and `targetarch` prefixes, stripped once each
//! in that order with one exact value each, as `mkbaselibs`
//! strips them, and the name may be
//! bare behind those prefixes exactly as it may stand alone;
//! a `block!` line in a package's section suppresses that
//! package (for the targets its own prefixes match), as in
//! stock. That generation is not honoured yet: a naming config
//! that would produce packages refuses at init naming the file
//! and package, instead of silently building without the
//! baselibs packages. Where stock generation creates nothing
//! — no naming config, a blocked package, or no target for
//! any architecture the package can build for — the request
//! is accepted as the no-op it is. A config line outside the
//! modelled grammar refuses naming it when naming could
//! apply, instead of being guessed at: the modelled grammar
//! is the narrow logical core, not a reimplementation of
//! every `mkbaselibs` directive.

use std::path::Path;

use buildcrab_core::backend::BackendError;

use super::spec::{SpecSummary, parse_spec};

/// Baselibs targets the stock global config declares, as
/// `(source arch, target arch, target type)`, unioned over the
/// shipped global config versions so an architecture any of
/// them maps is treated as generation-triggering.
const GLOBAL_TARGETS: &[(&str, &str, &str)] = &[
    ("i586", "x86_64", "32bit"),
    // The SLE11/SLE12 global configs also map i586/i686 to
    // ia64:x86; the union keeps it, so a config narrowed to
    // that target still refuses instead of reading as a no-op.
    ("i586", "ia64", "x86"),
    ("i686", "x86_64", "32bit"),
    ("i686", "ia64", "x86"),
    ("s390", "s390x", "32bit"),
    ("ppc", "ppc64", "32bit"),
    ("ppc64", "ppc", "64bit"),
    ("x86_64_v2", "x86_64", "x86-64-v2"),
    ("x86_64_v3", "x86_64", "x86-64-v3"),
    ("x86_64_v4", "x86_64", "x86-64-v4"),
    ("sparc", "sparc64", "32bit"),
    ("sparcv8", "sparc64", "32bit"),
    ("sparcv9", "sparc64", "32bit"),
    ("sparcv9v", "sparc64v", "32bit"),
    ("sparc64", "sparcv9", "64bit"),
    ("sparc64v", "sparcv9v", "64bit"),
    ("aarch64", "aarch64_ilp32", "64bit"),
    ("aarch64_ilp32", "aarch64", "32bit"),
];

/// One package a `baselibs.conf` names, with the prefixes that
/// narrow when the naming applies.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Named {
    name: String,
    arch: Option<String>,
    targettype: Option<String>,
    targetarch: Option<String>,
}

/// The package section a `block!` line sits in.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockedSection {
    /// Before any package line: stock blocks every package.
    All,
    /// A literal package section: blocks that package.
    Named(String),
    /// A regex package section: which literal packages it
    /// matches is not modelled, so the block suppresses
    /// nothing here and a literal naming still refuses.
    Regex,
    /// A package section stock never collects (a dotted rpm
    /// name): generation is never invoked for it, so its
    /// section suppresses nothing and lines inside it are
    /// inert for the no-op proof.
    Inert,
}

/// One `block!` line: its package section and the prefixes
/// narrowing the targets it blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Blocked {
    name: BlockedSection,
    arch: Option<String>,
    targettype: Option<String>,
    targetarch: Option<String>,
}

/// The parsed `baselibs.conf`: named packages, `block!`
/// lines, locally declared targets as
/// `(source arch, target arch, target type)` with `None` for a
/// bare `targets` line that applies to every architecture,
/// and lines outside the modelled grammar.
#[derive(Debug, Default)]
struct BaselibsConf {
    named: Vec<Named>,
    blocked: Vec<Blocked>,
    targets: Vec<(Option<String>, String, String)>,
    /// Lines outside the modelled grammar with the package
    /// section they sit in: stock dies on such a line only
    /// when the section matches a built package (or before
    /// any package line), so the section decides relevance.
    unrecognised: Vec<(BlockedSection, String)>,
}

impl BaselibsConf {
    /// Targets generation would use for a package built for
    /// `arch`: the global mapping plus local declarations.
    fn targets_for(&self, arch: &str) -> Vec<(&str, &str)> {
        let mut targets: Vec<(&str, &str)> = GLOBAL_TARGETS
            .iter()
            .filter(|(source, _, _)| *source == arch)
            .map(|(_, targetarch, targettype)| (*targetarch, *targettype))
            .collect();
        for (source, targetarch, targettype) in &self.targets {
            if source.as_deref().is_none_or(|source| source == arch) {
                targets.push((targetarch, targettype));
            }
        }
        targets
    }

    /// Named packages generation would produce for a package
    /// built for `arch`: a target exists for the architecture,
    /// every prefix on the naming line matches that one target,
    /// and no `block!` for the package (or for every package)
    /// matches the same target. Judged per target, as stock
    /// evaluates one target at a time: a block narrowed to one
    /// target type does not suppress generation for another.
    fn naming_for(&self, arch: &str) -> Vec<&Named> {
        let targets = self.targets_for(arch);
        if targets.is_empty() {
            return Vec::new();
        }
        let prefix_matches = |arch_prefix: &Option<String>,
                              targettype: &Option<String>,
                              targetarch: &Option<String>,
                              target: &(&str, &str)| {
            arch_prefix.as_deref().is_none_or(|prefix| prefix == arch)
                && targettype
                    .as_deref()
                    .is_none_or(|prefix| prefix == target.1)
                && targetarch
                    .as_deref()
                    .is_none_or(|prefix| prefix == target.0)
        };
        self.named
            .iter()
            .filter(|named| {
                targets.iter().any(|target| {
                    prefix_matches(&named.arch, &named.targettype, &named.targetarch, target)
                        && !self.blocked.iter().any(|blocked| {
                            (matches!(&blocked.name, BlockedSection::All)
                                || matches!(&blocked.name, BlockedSection::Named(name) if name == &named.name))
                                && prefix_matches(
                                    &blocked.arch,
                                    &blocked.targettype,
                                    &blocked.targetarch,
                                    target,
                                )
                        })
                })
            })
            .collect()
    }
}

/// Refuse an internal-baselibs request whose `baselibs.conf`
/// names a package the summary builds for `arch`, where
/// generation would produce baselibs packages. `sources` is
/// the host source tree and `recipe` the source-tree-relative
/// recipe path.
pub fn validate_baselibs_internal(
    sources: &Path,
    recipe: &Path,
    summary: &SpecSummary,
    arch: &str,
) -> Result<(), BackendError> {
    for conf in read_confs(sources, recipe)? {
        validate_conf(&conf, summary, arch)?;
    }
    Ok(())
}

fn validate_conf(
    conf: &BaselibsConf,
    summary: &SpecSummary,
    arch: &str,
) -> Result<(), BackendError> {
    // A macro-bearing package name cannot be compared with the
    // literal names the config carries; when a naming line
    // applies to this architecture the overlap is unverifiable,
    // so it refuses instead of assuming none.
    if (!conf.named.is_empty() || !conf.unrecognised.is_empty()) && summary.include_present {
        return Err(BackendError::Unsupported(
            "baselibs.conf names packages and the spec carries %include; \
             included package declarations cannot be verified as a no-op \
             and generation is not supported; refusing"
                .into(),
        ));
    }
    let packages = package_arches(summary, arch);
    let naming: Vec<&Named> = packages
        .iter()
        .flat_map(|(_, package_arches)| {
            package_arches
                .iter()
                .flat_map(|package_arch| conf.naming_for(package_arch))
                .collect::<Vec<_>>()
        })
        .collect();
    // A line outside the modelled grammar is only inert when
    // nothing could be generated anyway or its package
    // section names no built package (stock dies on such a
    // line only when the section matches); where a target
    // exists for an architecture a built package can carry
    // and the section could match one, the line could be a
    // naming or blocking form this model does not read, so
    // it refuses naming the construct instead of assuming
    // the no-op — even when the modelled lines name only
    // other packages.
    let section_relevant = |section: &BlockedSection| match section {
        BlockedSection::All | BlockedSection::Regex => true,
        BlockedSection::Inert => false,
        BlockedSection::Named(name) => summary.package_names().any(|package| {
            name == package
                || *name == format!("{package}-debuginfo")
                || *name == format!("{package}-debugsource")
                || package.contains('%')
        }),
    };
    if let Some((_, line)) = conf
        .unrecognised
        .iter()
        .find(|(section, _)| section_relevant(section))
        && packages.iter().any(|(_, package_arches)| {
            package_arches
                .iter()
                .any(|package_arch| !conf.targets_for(package_arch).is_empty())
        })
    {
        return Err(BackendError::Unsupported(format!(
            "baselibs.conf carries a line outside the modelled grammar \
             ({line:?}); baselibs generation cannot be verified as a \
             no-op and is not supported; refusing"
        )));
    }
    if naming.is_empty() {
        return Ok(());
    }
    if summary.package_names().any(|name| name.contains('%')) {
        return Err(BackendError::Unsupported(format!(
            "baselibs.conf names {} and the spec package names carry macros; \
             baselibs generation cannot be verified as a no-op and is not \
             supported; refusing",
            naming
                .iter()
                .map(|named| named.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    // Each built package carries its generated debuginfo and
    // debugsource variants; naming one of those triggers
    // generation for that variant exactly as naming the package
    // itself does. Naming is judged per package architecture:
    // a package built `noarch` triggers generation when the
    // config declares a target for noarch, whatever the
    // requested architecture is.
    let mut overlap: Vec<String> = Vec::new();
    for (package, package_arches) in &packages {
        let naming: Vec<&Named> = package_arches
            .iter()
            .flat_map(|package_arch| conf.naming_for(package_arch))
            .collect();
        for named in naming {
            let generated = format!("{package}-debuginfo");
            let debugsource = format!("{package}-debugsource");
            if (named.name == *package || named.name == generated || named.name == debugsource)
                && !overlap.contains(&named.name)
            {
                overlap.push(named.name.clone());
            }
        }
    }
    if overlap.is_empty() {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "baselibs.conf names {}; baselibs generation is not supported; refusing",
        overlap.join(", ")
    )))
}

/// Built packages with every architecture each can build for.
/// The summary unions conditional branches, so a conditional
/// `BuildArch:` value is a possibility beside the architecture
/// the package carries without that branch — judging the
/// literal value alone would call a conditional `noarch`
/// package noarch under an i586 request while the built
/// package is i586 and generation would produce. A macro
/// value can expand to any architecture, so the request arch
/// and `noarch` are both possibilities beside the literals.
/// An unconditional literal list is the architecture set
/// itself; no list inherits the main package's possibilities.
fn package_arches<'a>(summary: &'a SpecSummary, arch: &str) -> Vec<(&'a str, Vec<String>)> {
    fn possibilities(
        build_arch: &[String],
        conditional: bool,
        inherited: &[String],
        arch: &str,
    ) -> Vec<String> {
        if build_arch.is_empty() {
            return inherited.to_vec();
        }
        let mut possible: Vec<String> = Vec::new();
        let mut push = |value: &str| {
            if !possible.iter().any(|seen| seen == value) {
                possible.push(value.to_owned());
            }
        };
        for value in build_arch {
            if value.contains('%') {
                push(arch);
                push("noarch");
            } else {
                push(value);
            }
        }
        if conditional {
            for value in inherited {
                push(value);
            }
        }
        possible
    }
    let main = possibilities(
        &summary.build_arch,
        summary.build_arch_conditional,
        &[arch.to_owned()],
        arch,
    );
    let mut packages = vec![(summary.name.as_str(), main.clone())];
    for package in &summary.packages {
        let package_arches = possibilities(
            &package.build_arch,
            package.build_arch_conditional,
            &main,
            arch,
        );
        packages.push((package.name.as_str(), package_arches));
    }
    packages
}

/// [`validate_baselibs_internal`] for callers that have not
/// parsed the spec yet. The spec is read whenever the config
/// names anything or carries a line outside the modelled
/// grammar: the architectures a built package can carry are
/// only known from the spec (a conditional `BuildArch:` can
/// move a package onto an architecture with a target under
/// any request), so judging the requested architecture alone
/// would let init accept a request planning then refuses,
/// after the root has been adopted. A config naming nothing
/// is the no-op without reading the spec.
pub fn validate_baselibs_internal_recipe(
    sources: &Path,
    recipe: &Path,
    arch: &str,
) -> Result<(), BackendError> {
    let confs = read_confs(sources, recipe)?;
    if confs
        .iter()
        .all(|conf| conf.named.is_empty() && conf.unrecognised.is_empty())
    {
        return Ok(());
    }
    let naming: Vec<&Named> = confs.iter().flat_map(|conf| conf.named.iter()).collect();
    let path = sources.join(recipe);
    // An unreadable or unparsable spec cannot prove the named
    // packages are not built; the overlap is unverifiable and
    // refuses naming the config, like macro package names.
    let unverifiable = |detail: String| {
        let subject = if naming.is_empty() {
            "baselibs.conf carries a line outside the modelled grammar".to_owned()
        } else {
            format!(
                "baselibs.conf names {}",
                naming
                    .iter()
                    .map(|named| named.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        BackendError::Unsupported(format!(
            "{subject} and the spec cannot be verified against it ({detail}); \
             baselibs generation is not supported; refusing"
        ))
    };
    let source = std::fs::read_to_string(&path).map_err(|error| unverifiable(error.to_string()))?;
    let summary = parse_spec(&source).map_err(|error| unverifiable(error.to_string()))?;
    validate_baselibs_internal(sources, recipe, &summary, arch)
}

/// The `baselibs.conf` stock reads at the sources root, plus
/// one beside the recipe when the recipe sits in a
/// subdirectory, as separate configs: a naming config in
/// either place is acted on, never silently dropped because
/// the other location was checked, and neither location's
/// `block!` lines or target declarations leak into the other.
/// Empty when neither exists. A config that exists but is not
/// a readable regular UTF-8 file refuses naming it.
fn read_confs(sources: &Path, recipe: &Path) -> Result<Vec<BaselibsConf>, BackendError> {
    let mut dirs = vec![sources.to_owned()];
    if let Some(parent) = recipe.parent()
        && !parent.as_os_str().is_empty()
    {
        dirs.push(sources.join(parent));
    }
    let mut confs = Vec::new();
    for dir in dirs {
        let conf = dir.join("baselibs.conf");
        match std::fs::symlink_metadata(&conf) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(BackendError::Unsupported(
                    "baselibs.conf is not a regular file; refusing".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(BackendError::Unsupported(format!(
                    "cannot stat baselibs.conf: {error}; refusing"
                )));
            }
        }
        let text = std::fs::read_to_string(&conf).map_err(|error| {
            BackendError::Unsupported(format!(
                "cannot read baselibs.conf as UTF-8 text: {error}; refusing"
            ))
        })?;
        confs.push(parse_conf(&text));
    }
    Ok(confs)
}

/// Directives that shape the generated package (filters,
/// metadata, scriptlets) but never decide whether generation
/// happens for a named package: inert for the no-op proof.
/// Anything else outside the naming grammar is unrecognised
/// and refuses where naming could apply, rather than being
/// read as inert by guesswork.
const INERT_DIRECTIVES: &[&str] = &[
    "extension",
    "prefix",
    "configdir",
    "targetname",
    "legacyversion",
    "provides",
    "requires",
    "recommends",
    "supplements",
    "suggests",
    "prereq",
    "obsoletes",
    "conflicts",
    "baselib",
    "config",
    "pre",
    "prein",
    "post",
    "postin",
    "preun",
    "postun",
    "autoreqprov",
];

fn parse_conf(text: &str) -> BaselibsConf {
    let mut conf = BaselibsConf::default();
    // The package section a `block!` line sits in: the last
    // naming line seen, as stock tracks the current package.
    let mut section = BlockedSection::All;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_package_name(line) {
            section = BlockedSection::Named(line.to_owned());
            conf.named.push(Named {
                name: line.to_owned(),
                arch: None,
                targettype: None,
                targetarch: None,
            });
            continue;
        }
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        // Local target declarations: `arch <arch> targets
        // <targetarch>[:<targettype>] ...`, or a bare `targets`
        // line applying to every architecture.
        let targets_at = if tokens.first() == Some(&"targets") {
            Some((None, 1))
        } else if tokens.len() > 2 && tokens[0] == "arch" && tokens[2] == "targets" {
            Some((Some(tokens[1].to_owned()), 3))
        } else {
            None
        };
        if let Some((source, start)) = targets_at {
            if start == tokens.len() || source.as_deref().is_some_and(|arch| arch.contains('<')) {
                conf.unrecognised.push((section.clone(), line.to_owned()));
                continue;
            }
            // Stock splits the target list on whitespace only;
            // a comma stays part of the one target token.
            for target in &tokens[start..] {
                let target = *target;
                let (targetarch, targettype) = match target.split_once(':') {
                    Some((targetarch, targettype)) => (targetarch, targettype),
                    None => (target, ""),
                };
                conf.targets
                    .push((source.clone(), targetarch.to_owned(), targettype.to_owned()));
            }
            continue;
        }
        // Prefixes as mkbaselibs strips them: `arch` once,
        // then `targettype` once, then `targetarch` once, each
        // one exact value. A repeated or out-of-order prefix
        // stays in the line and makes it unrecognised below
        // instead of narrowing by a grammar stock does not
        // have. A substitution value (`<targettype>`) is
        // likewise unmodelled. A line of prefixes alone names
        // nothing.
        let mut arch = None;
        let mut targettype = None;
        let mut targetarch = None;
        let mut unmodelled_prefix = false;
        for kind in ["arch", "targettype", "targetarch"] {
            if tokens.len() >= 2 && tokens[0] == kind {
                if tokens[1].contains('<') {
                    unmodelled_prefix = true;
                    break;
                }
                let value = Some(tokens[1].to_owned());
                match kind {
                    "arch" => arch = value,
                    "targettype" => targettype = value,
                    _ => targetarch = value,
                }
                tokens.drain(..2);
            }
        }
        if unmodelled_prefix {
            conf.unrecognised.push((section.clone(), line.to_owned()));
            continue;
        }
        if tokens.is_empty() {
            continue;
        }
        // Naming: `package <name>`, or the bare name stock
        // rewrites to that form after stripping prefixes.
        let name = if tokens.len() == 2 && tokens[0] == "package" && is_package_name(tokens[1]) {
            Some(tokens[1])
        } else if tokens.len() == 1 && is_package_name(tokens[0]) {
            Some(tokens[0])
        } else {
            None
        };
        if let Some(name) = name {
            section = BlockedSection::Named(name.to_owned());
            let named = Named {
                name: name.to_owned(),
                arch,
                targettype,
                targetarch,
            };
            if !conf.named.contains(&named) {
                conf.named.push(named);
            }
            continue;
        }
        if tokens == ["block!"] {
            conf.blocked.push(Blocked {
                name: section.clone(),
                arch,
                targettype,
                targetarch,
            });
            continue;
        }
        // A dotted package name is outside the charset stock
        // collects rpm names in (the dot form is the deb
        // variant), so naming it generates nothing in either
        // the `package <name>` or the bare form stock rewrites
        // to it; its section is inert.
        if (tokens.len() == 2 && tokens[0] == "package" && is_dotted_package_name(tokens[1]))
            || (tokens.len() == 1 && is_dotted_package_name(tokens[0]))
        {
            section = BlockedSection::Inert;
            continue;
        }
        // A regex package section (`package /.../`) names no
        // package by itself in stock — the named-package gate
        // collects literal names only — so it is inert here;
        // a literal naming elsewhere still refuses on its own.
        if tokens.len() == 2
            && tokens[0] == "package"
            && tokens[1].starts_with('/')
            && tokens[1].ends_with('/')
            && tokens[1].len() > 2
        {
            section = BlockedSection::Regex;
            continue;
        }
        // Filter rules and generation-shaping directives are
        // inert for the no-op proof (see `INERT_DIRECTIVES`).
        if tokens.first().is_some_and(|first| {
            first.starts_with(['+', '-', '"'])
                || (tokens.len() >= 2 && INERT_DIRECTIVES.contains(first))
        }) {
            continue;
        }
        conf.unrecognised.push((section.clone(), line.to_owned()));
    }
    conf
}

/// The package-name charset `mkbaselibs` collects rpm names
/// in (`get_pkgnames`): `[-+_a-zA-Z0-9]+`, no dot and no
/// first-character restriction — the dotted charset is the
/// deb variant (`get_debpkgnames`).
fn is_package_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_'))
}

/// A dotted name in the deb charset
/// (`[-+_a-zA-Z0-9.]+` carrying a dot): a real package name
/// stock's rpm collection never picks up.
fn is_dotted_package_name(value: &str) -> bool {
    value.contains('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(spec: &str, conf: Option<&str>) -> (Fixture, SpecSummary) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-baselibs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("demo.spec"), spec).unwrap();
        if let Some(conf) = conf {
            std::fs::write(dir.join("baselibs.conf"), conf).unwrap();
        }
        (Fixture(dir), parse_spec(spec).unwrap())
    }

    const SPEC: &str = "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\n";

    #[test]
    fn no_conf_and_unnaming_conf_are_noops() {
        for conf in [
            None,
            Some(""),
            Some("# no packages named\n"),
            Some("targettype 32bit extension 32\n+.*/lib64/.*\\.so$\n"),
            Some("package /demo.*/\n"),
            Some("other\npackage other-devel\narch i586 package other-libs\n"),
            // A blocked package generates nothing in stock.
            Some("package demo\nblock!\n"),
            Some("demo\nblock!\n"),
            Some("block!\npackage demo\n"),
            Some("package demo\ntargettype 32bit block!\ntargettype x86 block!\n"),
            Some("package demo\narch i586 block!\n"),
            // A block in another package's section does not
            // suppress this package, and a block narrowed to a
            // target that does not apply suppresses nothing;
            // both still refuse below, not here.
            Some("package demo\nblock!\npackage other\n"),
            // Prefixes alone name nothing; an unknown line in
            // another package's section is inert, as stock dies
            // only when the section matches. An arch prefix is
            // one exact value: a comma list never equals the
            // build arch, so stock skips the line.
            Some("arch i586\ntargettype 32bit\n"),
            Some("arch ppc,i586 package demo\n"),
            Some("package other\nfoo bar\npackage other extra\n"),
            Some("arch ppc,i586 package other\n"),
        ] {
            let (dir, summary) = fixture(SPEC, conf);
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn naming_conf_refuses_naming_the_package() {
        for conf in [
            "demo\n",
            "package demo-devel\n",
            "package demo-debuginfo\n",
            "package demo-devel-debuginfo\n",
            "package demo-debugsource\n",
            "arch i586 package demo\n",
            "targettype 32bit package demo-devel\n",
            "targetarch x86_64 package demo\n",
            "arch i586 targettype 32bit targetarch x86_64 package demo\n",
            // Bare names behind prefixes name exactly as the
            // `package` form does.
            "arch i586 demo\n",
            "targettype 32bit demo\n",
            "targetarch x86_64 demo\n",
            "arch i586 targettype 32bit demo-devel\n",
            // The SLE11 global target ia64:x86 is in the union.
            "targettype x86 package demo\n",
            "targetarch ia64 package demo\n",
            // A block in another section, or narrowed away
            // from the applicable target, suppresses nothing.
            "package other\nblock!\npackage demo\n",
            "package demo\ntargettype 64bit block!\n",
            "package demo\narch ppc block!\n",
            // Lines outside the modelled grammar refuse where
            // naming could apply instead of reading as inert.
            "foo package demo\n",
            "targettype 32bit arch i586 package demo\n",
            "  demo  \n",
            "package  demo\n",
            "arch i586  package\tdemo-devel\n",
            // Prefixes strip once each in stock order (arch,
            // targettype, targetarch): a repeated or out-of-order
            // prefix is a line outside the modelled grammar, not
            // a last-value-wins narrowing. A narrowed global
            // block does not suppress a target it does not match.
            "targetarch x86_64 arch i586 package demo\n",
            "arch i586 arch ppc package demo\n",
            "arch ppc arch i586 package demo\n",
            "targettype 32bit targettype 64bit package demo\n",
            "package demo\narch ppc arch i586 block!\n",
            "targettype <targettype> package demo\n",
            "targetarch <targetarch> package demo\n",
            "package demo\nextension\n",
            "arch ppc block!\npackage demo\n",
            "package demo extra\n",
            "package demo\nfoo bar\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error =
                validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                    .unwrap_err();
            assert!(
                error.to_string().contains("baselibs.conf"),
                "{conf:?}: {error}"
            );
            assert!(
                validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586")
                    .is_err(),
                "{conf:?}"
            );
        }
    }

    #[test]
    fn naming_without_a_target_for_the_arch_is_a_noop() {
        // x86_64 and noarch have no global baselibs target, and
        // a prefix naming another arch, target type, or target
        // arch does not apply to an i586 build: stock generation
        // creates nothing for any of these.
        for (arch, conf) in [
            ("x86_64", "demo\n"),
            ("x86_64", "package demo-debuginfo\n"),
            ("noarch", "demo\n"),
            ("aarch64_ilp32", "arch i586 package demo\n"),
            ("i586", "arch ppc package demo\n"),
            ("i586", "targettype 64bit package demo\n"),
            ("i586", "targetarch ppc64 package demo\n"),
            ("x86_64", "arch i586 targets x86_64:32bit\ndemo\n"),
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, arch)
                .unwrap_or_else(|error| panic!("{arch} {conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), arch)
                .unwrap_or_else(|error| panic!("{arch} {conf:?}: {error}"));
        }
        // A local targets declaration for the architecture makes
        // the same naming line generation-triggering again.
        let (dir, summary) = fixture(SPEC, Some("arch x86_64 targets x86_64:x86-64-v3\ndemo\n"));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        // A noarch package with no local target declared for
        // noarch has no target even on a source arch.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586").unwrap();
    }

    #[test]
    fn macro_package_names_refuse_as_unverifiable() {
        let spec = "Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(error.to_string().contains("macros"), "{error}");
        // Without a target for the architecture there is nothing
        // to verify, macro names notwithstanding.
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64").unwrap();
    }

    #[test]
    fn prefixes_must_match_one_target() {
        // i586 targets x86_64:32bit globally; a local target adds
        // ppc:64bit. A line narrowed to targettype 64bit and
        // targetarch x86_64 matches no single target.
        let (dir, summary) = fixture(
            SPEC,
            Some(
                "arch i586 targets ppc:64bit\n                 targettype 64bit targetarch x86_64 package demo\n",
            ),
        );
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586").unwrap();
        let (dir, summary) = fixture(
            SPEC,
            Some(
                "arch i586 targets ppc:64bit\n                 targettype 64bit targetarch ppc package demo\n",
            ),
        );
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .is_err()
        );
    }

    #[test]
    fn recipe_check_follows_buildarch_before_the_noop_shortcut() {
        // The recipe-level check runs at init, before the root
        // is adopted; the summary-level check runs at planning.
        // They must agree: a package built `noarch` under an
        // x86_64 request still triggers generation when the
        // config declares a target for noarch and names it, so
        // the init shortcut must not judge the requested
        // architecture alone.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let conf = "arch noarch targets i586:32bit\ndemo\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64")
                .is_err()
        );
        // The same through a subpackage built noarch.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: noarch\n";
        let conf = "arch noarch targets i586:32bit\npackage demo-devel\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64")
                .is_err()
        );
        // Agreement the other way: the target is declared for
        // the requested architecture only and the package
        // builds noarch, so generation creates nothing and
        // both checks accept.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let conf = "arch x86_64 targets i586:32bit\ndemo\n";
        let (dir, summary) = fixture(spec, Some(conf));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64").unwrap();
        validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64").unwrap();
    }

    #[test]
    fn conditional_buildarch_keeps_the_request_arch_possible() {
        // The summary unions branches: a conditional noarch
        // package under an i586 request can still build i586,
        // where the naming config generates.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\
                    %ifarch x86_64\nBuildArch: noarch\n%endif\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586").is_err()
        );
        // Init and planning agree the other way too: a
        // conditional i586 package under an x86_64 request can
        // build i586, so init must not shortcut on x86_64.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\
                    %if 0%{?suse_version}\nBuildArch: i586\n%endif\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64")
                .is_err()
        );
        // Unconditional noarch stays the no-op it is.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586").unwrap();
    }

    #[test]
    fn sources_root_conf_names_for_a_subdirectory_recipe() {
        // Stock reads $TOPDIR/SOURCES/baselibs.conf: the
        // sources root, not the recipe directory.
        let (dir, summary) = fixture(SPEC, Some("demo\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        let recipe = Path::new("sub/demo.spec");
        assert!(validate_baselibs_internal(dir.path(), recipe, &summary, "i586").is_err());
        assert!(validate_baselibs_internal_recipe(dir.path(), recipe, "i586").is_err());
        // A config beside a subdirectory recipe is acted on
        // too, never dropped for the sources-root location.
        let (dir, summary) = fixture(SPEC, None);
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(dir.path().join("sub/baselibs.conf"), "demo\n").unwrap();
        assert!(validate_baselibs_internal(dir.path(), recipe, &summary, "i586").is_err());
        assert!(validate_baselibs_internal_recipe(dir.path(), recipe, "i586").is_err());
        // Each location is judged independently: a block! beside
        // the recipe does not suppress naming at the sources
        // root stock reads, and a target declared in one
        // location does not arm naming in the other.
        let (dir, summary) = fixture(SPEC, Some("package demo\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(
            dir.path().join("sub/baselibs.conf"),
            "package demo\nblock!\n",
        )
        .unwrap();
        assert!(validate_baselibs_internal(dir.path(), recipe, &summary, "i586").is_err());
        assert!(validate_baselibs_internal_recipe(dir.path(), recipe, "i586").is_err());
        let (dir, summary) = fixture(SPEC, Some("arch x86_64 targets i586:32bit\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(dir.path().join("sub/baselibs.conf"), "demo\n").unwrap();
        validate_baselibs_internal(dir.path(), recipe, &summary, "x86_64").unwrap();
        validate_baselibs_internal_recipe(dir.path(), recipe, "x86_64").unwrap();
    }

    #[test]
    fn dotted_package_name_is_not_collected_by_stock() {
        // Stock get_pkgnames collects rpm names without a dot
        // (the dot charset is the deb variant), so naming a
        // dotted built package generates nothing.
        let spec = "Name: demo.foo\nVersion: 1\nRelease: 1\n";
        for conf in [
            "package demo.foo\n",
            "arch i586 package demo.foo\n",
            // The bare and prefixed-bare dotted forms collect
            // nothing in stock either.
            "demo.foo\n",
            "arch i586 demo.foo\n",
            "targettype 32bit demo.foo\n",
            ".demo\n",
            "package .demo\n",
        ] {
            let (dir, summary) = fixture(spec, Some(conf));
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn stock_name_charset_is_collected_exactly() {
        // Stock get_pkgnames collects [-+_a-zA-Z0-9]+ with no
        // first-character restriction: naming an unbuilt
        // package in that charset is a no-op, naming a built
        // one generates and refuses.
        for conf in [
            "_other\n",
            "package _other\n",
            "+other\n",
            "package +other\n",
            "-other\n",
            "package -other\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
        let spec = "Name: _demo\nVersion: 1\nRelease: 1\n";
        for conf in ["_demo\n", "package _demo\n", "arch i586 _demo\n"] {
            let (dir, summary) = fixture(spec, Some(conf));
            assert!(
                validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                    .is_err(),
                "{conf:?}"
            );
        }
    }

    #[test]
    fn unreadable_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::create_dir(dir.path().join("baselibs.conf")).unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("baselibs.conf is not a regular file"),
            "{error}"
        );
    }

    #[test]
    fn include_and_generated_package_blindness_refuses() {
        // A baselibs.conf naming a package an include or a
        // spliced header declares cannot be verified as a
        // no-op: the include flag and the generated-package
        // refusal come from the shared whole-file scan.
        let conf = "targettype 32bit extension 32\npackage demo-sub\n";
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n\
                    %include other.specpart\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586").is_err()
        );
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\
                    \n%description\ndemo\n%pack%{nil}age sub\nSummary: sub\n";
        let (dir, _summary) = (
            {
                let dir = std::env::temp_dir()
                    .join(format!("buildcrab-baselibs-spliced-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("demo.spec"), spec).unwrap();
                std::fs::write(dir.join("baselibs.conf"), conf).unwrap();
                Fixture(dir)
            },
            (),
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586").is_err()
        );
    }

    #[test]
    fn include_with_only_unrecognised_lines_refuses() {
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n\
                    %include other.specpart\n";
        let (dir, summary) = fixture(spec, Some("foo bar\n"));
        // x86_64 has no baselibs target, so only the include gate
        // can refuse this config.
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .unwrap_err();
        assert!(error.to_string().contains("%include"), "{error}");
    }

    #[test]
    fn unrecognised_line_in_built_or_macro_section_refuses_as_unrecognised() {
        for conf in [
            "package demo\nfoo bar\n",
            "package demo-debuginfo\nfoo bar\n",
            "package demo-debugsource\nfoo bar\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error =
                validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                    .unwrap_err();
            assert!(
                error.to_string().contains("outside the modelled grammar"),
                "{conf:?}: {error}"
            );
        }
        let spec = "Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n";
        let (dir, summary) = fixture(spec, Some("package other\nfoo bar\n"));
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(
            error.to_string().contains("outside the modelled grammar"),
            "{error}"
        );
    }

    // On Windows statting under a regular file reports
    // ERROR_PATH_NOT_FOUND, which maps to NotFound, so the
    // config is skipped there instead of refusing.
    #[cfg(unix)]
    #[test]
    fn unstattable_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        // The sources path is a regular file, so statting the
        // config under it fails with a kind other than NotFound.
        let error = validate_baselibs_internal(
            &dir.path().join("demo.spec"),
            Path::new("demo.spec"),
            &summary,
            "i586",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("cannot stat baselibs.conf"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_conf_refuses_as_not_regular() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::write(dir.path().join("real.conf"), "demo\n").unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("real.conf"),
            dir.path().join("baselibs.conf"),
        )
        .unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(
            error.to_string().contains("is not a regular file"),
            "{error}"
        );
    }

    #[test]
    fn malformed_targets_and_section_forms_are_unrecognised() {
        for conf in [
            "arch i586 targets\n",
            "arch <arch> targets x86_64:32bit\n",
            "foo demo.foo\n",
            "package demo.foo extra\n",
            "demo.foo extra\n",
            "package //\n",
            "package x/\n",
            "package /x\n",
            "package foo!\n",
            "foo!\n",
            "package demo.foo!\n",
            "demo.foo!\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error =
                validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                    .unwrap_err();
            assert!(
                error.to_string().contains("outside the modelled grammar"),
                "{conf:?}: {error}"
            );
        }
        // A regex section with a body between the slashes is inert.
        let (dir, summary) = fixture(SPEC, Some("package /x/\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586").unwrap();
    }

    #[test]
    fn invalid_utf8_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::write(dir.path().join("baselibs.conf"), [0xff, 0xfe, b'\n']).unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot read baselibs.conf as UTF-8 text"),
            "{error}"
        );
    }
}
