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
//! checked as well, so a naming config in either place is
//! acted on instead of being silently dropped for a
//! subdirectory recipe. Each location is judged independently:
//! a `block!` or target declaration in one never cancels or
//! arms naming in the other. A naming line can be narrowed by
//! `arch`, `targettype`, and `targetarch` prefixes, stripped
//! once each in that order with one exact value each, as
//! `mkbaselibs` strips them, and the name may be bare behind
//! those prefixes exactly as it may stand alone; a `block!`
//! line in a package's section suppresses that package (for
//! the targets its own prefixes match), as in stock. A
//! `block!` in a regex package section (`package /.../`)
//! could match a named package in stock; which literal
//! packages a regex matches is not modelled, so such a
//! block refuses where its prefixes match a generation
//! target instead of generating past it.
//!
//! The modelled generation is the narrow logical core: a
//! named built package (not a debuginfo/debugsource variant,
//! not noarch, not a conditional or macro architecture) for
//! a `32bit` or `64bit` target narrowed to exactly one
//! target (unnarrowed naming matching several targets --
//! global, locally declared, or both -- refuses instead of
//! generating for every match). Dependency directives
//! (`provides`/`requires`/`prereq`/`recommends`/
//! `supplements`/`suggests`/`obsoletes`/`conflicts`,
//! quoted literal or `-regex` removal against the
//! accumulated list), scriptlet directives
//! (`pre`/`post`/`preun`/`postun`, quoted), `autoreqprov`,
//! and `baselib`/`config` filter rules in the package's
//! section shape the generated package as stock shapes
//! it after the global config, placement directives
//! (`prefix`/`extension`/`configdir`/`legacyversion`)
//! set state wherever they sit, and `targetname` applies
//! before any section or in the matching section, each
//! narrowed by its own `arch`/`targettype`/`targetarch`
//! prefixes. `<name>`/`<targettype>`/`<targetarch>` and
//! the placement placeholders substitute at planning in
//! file order and `<version>`/`<release>`/`<evr>`
//! substitute from the built package at generation.
//! Three stock silent drops are deliberate divergences,
//! like file lang: a `suggests` directive carries (stock
//! collects it and never prints it), a `postun` directive
//! lands in `%postun` (stock pushes it onto the preun
//! list), and a dependency, scriptlet, or `autoreqprov`
//! directive before any package section carries to every
//! generated package (stock reads the global config first
//! and resets package matching at its end, so a local
//! pre-section directive is silently dropped; applying
//! it is the divergence, not parity). A shaping line in a
//! regex package
//! section that could apply, a `<match1>` substitution
//! after a regex section, a macro (`%`) or otherwise
//! unmodelled value, a filter regex outside the
//! fail-closed bound, and a program-form (`-p`) `post`/
//! `postun` that cannot combine with the ldconfig pair
//! refuse naming the line. Naming behind prefixes in the bare form
//! (`targettype 32bit demo`) generates here even though
//! stock `mkbaselibs` silently drops it: its package
//! collection only picks up bare, `package`, and
//! prefixed-`package` naming, so a narrowed bare naming
//! creates nothing in stock. That silent drop is a stock
//! bug, not parity to replicate; generation is the
//! deliberate divergence. The generated package carries
//! the source package's library payload as the stock
//! global filter (`+.*/lib(64|ilp32)?/.*\.(so\..*|so|o|a|la|pc)$`,
//! then the target type's exclusion) carries it, at the
//! same paths (under the `prefix` when one is set, with
//! local filter rules adding, removing, moving, and
//! symlinking payload as stock's rules do), and relocates
//! `*bin*-config` scripts (kde-config and ghosts
//! excluded) to the configdir
//! (`/usr/lib/baselibs-<targettype>/bin` by default) as
//! the stock global config rule does, refusing a
//! generated-path collision instead of stock's silent
//! overwrite; a
//! `*-config` stock neither carries nor relocates drops
//! under the filter as stock drops it. Parent
//! directories are stock-shaped (`%dir` 0755 root, except
//! directories the root filesystem package owns; without a
//! filesystem package to judge by, parents stay owned where
//! stock refuses to generate at all). Payload
//! fidelity is the point: a `%ghost` symlink (the
//! update-alternatives shape) stays a ghost symlink with
//! its recorded target, never the 0-byte regular file
//! stock `mkbaselibs` creates, carried payload keeps its
//! file-flag and verify metadata exactly (`%config`
//! variants, `%doc`, `%license`, `%readme`, `%verify` in
//! positive and not-bit-inverted form, caps included --
//! stock renders either of missingok/noreplace as both
//! and drops the caps bit, silent metadata changes this
//! generation deliberately does not replicate; flag or
//! verify bits with no exact directive rendering refuse
//! naming the path instead of dropping as stock does),
//! carried payload keeps its owner and group exactly as
//! stock renders them and hardlinked payload stays one
//! hardlink group, and file lang metadata carries where
//! stock drops FILELANGS silently -- a deliberate
//! divergence from that silent drop, like file
//! capabilities; an owner or lang value carrying spec
//! syntax and a hardlink group carrying a %ghost member
//! refuse naming the shape, and pkgconfig `.pc` files
//! under the library directories are carried. Anything outside
//! the modelled core refuses at init naming it, instead of
//! silently building without the baselibs packages stock
//! would create. Where stock generation creates nothing —
//! no naming config, a blocked package, or no target for
//! any architecture the package can build for — the request
//! is accepted as the no-op it is.

use std::path::{Path, PathBuf};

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

/// Whether `(source, target)` is a modelled baselibs
/// generation pairing: a stock global target whose type
/// generation supports (`32bit`/`64bit`). Pairings whose
/// target type generation refuses (`ia64:x86`, the
/// `x86-64-v*` levels) produce no artifact of the target
/// arch, so they are not modelled pairings however the
/// global config spells them.
pub(crate) fn modelled_baselibs_target(source: &str, target: &str) -> bool {
    GLOBAL_TARGETS.iter().any(|(from, to, kind)| {
        *from == source && *to == target && matches!(*kind, "32bit" | "64bit")
    })
}

/// The `arch`/`targettype`/`targetarch` prefixes narrowing
/// one config line, stripped once each in that order with
/// one exact value each, as `mkbaselibs` strips them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Prefixes {
    arch: Option<String>,
    targettype: Option<String>,
    targetarch: Option<String>,
}

impl Prefixes {
    /// Whether every present prefix matches one target
    /// `(target arch, target type)` for a package built for
    /// `arch`.
    fn matches(&self, arch: &str, target: &(&str, &str)) -> bool {
        self.arch.as_deref().is_none_or(|prefix| prefix == arch)
            && self
                .targettype
                .as_deref()
                .is_none_or(|prefix| prefix == target.1)
            && self
                .targetarch
                .as_deref()
                .is_none_or(|prefix| prefix == target.0)
    }

    /// Prefix words on the line, for locating the value
    /// after them in the original line text.
    fn words(&self) -> usize {
        2 * [
            self.arch.is_some(),
            self.targettype.is_some(),
            self.targetarch.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
    }
}

/// One package a `baselibs.conf` names, with the prefixes that
/// narrow when the naming applies.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Named {
    name: String,
    prefixes: Prefixes,
}

/// The package section a `block!` line sits in.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockedSection {
    /// Before any package line: stock blocks every package.
    All,
    /// A literal package section: blocks that package.
    Named(String),
    /// A regex package section, carrying the pattern: which
    /// literal packages it matches is not modelled, so a
    /// `block!` here refuses where it could block
    /// generation instead of suppressing nothing.
    Regex(String),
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
    prefixes: Prefixes,
}

/// One filter rule or placement directive, with the
/// section it sits in, the prefixes narrowing both the
/// section and the line, and its file order: inert where
/// generation creates nothing or the prefixes narrow it
/// away from the generation target, applied (or refused,
/// outside the modelled bound) where it would shape a
/// produced package. `kind` is the directive word
/// (`baselib` for a bare filter rule) and `value` the raw
/// remainder after it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShapingLine {
    section: BlockedSection,
    section_prefixes: Prefixes,
    prefixes: Prefixes,
    kind: String,
    value: String,
    line: String,
    order: usize,
    /// A regex package section precedes this line, so a
    /// `<match1>` substitution could carry its capture.
    regex_seen: bool,
}

/// One dependency, scriptlet, or `autoreqprov` directive,
/// with the section it sits in and the prefixes narrowing
/// both the section and the line. `value` is the raw
/// remainder after the directive word, substitutions
/// unapplied.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Directive {
    section: BlockedSection,
    section_prefixes: Prefixes,
    prefixes: Prefixes,
    kind: String,
    value: String,
    line: String,
    order: usize,
    /// A regex package section precedes this line, so a
    /// `<match1>` substitution could carry its capture.
    regex_seen: bool,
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
    /// Filter rules and placement directives in file
    /// order.
    shaping: Vec<ShapingLine>,
    /// Dependency, scriptlet, and `autoreqprov` directives
    /// in file order, applied per generated package.
    directives: Vec<Directive>,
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
        self.named
            .iter()
            .filter(|named| {
                targets
                    .iter()
                    .any(|target| self.generates_for(named, arch, target))
            })
            .collect()
    }

    /// Whether generation produces `named` for one target:
    /// every prefix on the naming line matches that target,
    /// and no `block!` for the package (or for every
    /// package) matches the same target. The one per-target
    /// predicate both `naming_for` and `targets_matching`
    /// judge by, so the naming decision and the generated
    /// target list cannot diverge.
    fn generates_for(&self, named: &Named, arch: &str, target: &(&str, &str)) -> bool {
        named.prefixes.matches(arch, target)
            && !self.blocked.iter().any(|blocked| {
                (matches!(&blocked.name, BlockedSection::All)
                    || matches!(&blocked.name, BlockedSection::Named(name) if name == &named.name))
                    && blocked.prefixes.matches(arch, target)
            })
    }

    /// Targets generation would produce `named` for, judged
    /// per target exactly as `naming_for` judges naming.
    fn targets_matching(&self, named: &Named, arch: &str) -> Vec<(&str, &str)> {
        self.targets_for(arch)
            .into_iter()
            .filter(|target| self.generates_for(named, arch, target))
            .fold(Vec::new(), |mut unique, target| {
                if !unique.contains(&target) {
                    unique.push(target);
                }
                unique
            })
    }
}

/// One baselibs package generation produces: the built
/// package it derives from, the generated package name, and
/// the target it is built for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsPackage {
    pub source: String,
    pub generated: String,
    pub target_arch: String,
    pub target_type: String,
    /// `autoreqprov` for the generated package: stock's
    /// default `on`, or the local directive's value.
    pub autoreqprov: bool,
    /// Dependency spec lines for the generated package
    /// (`Provides: ...`, `Requires: ...`, ...), in stock
    /// directive order, `<version>`/`<release>`/`<evr>`
    /// placeholders still to substitute from the built
    /// package at generation.
    pub dependencies: Vec<String>,
    /// Scriptlet spec fragment lines for the generated
    /// package (`%post -n <generated> ...` and bodies),
    /// the ldconfig pair merged with any local scriptlet
    /// directives, placeholders as in `dependencies`.
    pub scriptlets: Vec<String>,
    /// Payload prefix (`prefix` directive), empty for
    /// none.
    pub prefix: String,
    /// Relocated-config directory (`configdir` directive,
    /// the stock global default when unset).
    pub configdir: String,
    /// Legacy version (`legacyversion` directive), empty
    /// for the source package's version.
    pub legacy_version: String,
    /// Filter rules in stock phase order (every `baselib`
    /// rule, then every `config` rule), encoded for the
    /// generation script.
    pub rules: Vec<String>,
}

/// Validate an internal-baselibs request: the modelled
/// generation plan for it, or a refusal naming what is
/// outside the modelled core. `sources` is the host source
/// tree, `recipe` the source-tree-relative recipe path, and
/// `debuginfo` whether the request asks for debuginfo
/// generation, which naming refuses exactly as planning
/// refuses it.
pub fn validate_baselibs_internal(
    sources: &Path,
    recipe: &Path,
    summary: &SpecSummary,
    arch: &str,
    debuginfo: bool,
) -> Result<(), BackendError> {
    baselibs_generation(sources, recipe, summary, arch, debuginfo).map(|_| ())
}

/// One baselibs derivation: the packages generation
/// produces and every local config file it consumed to
/// derive them (source-tree-relative), so the declaration
/// can declare the configs its outputs depend on. A config
/// naming nothing is still consumed: retargeting it
/// changes the generated outputs without touching the spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BaselibsDerivation {
    pub packages: Vec<BaselibsPackage>,
    pub configs: Vec<PathBuf>,
}

/// The baselibs derivation for a request: empty when the
/// request does not ask for internal baselibs, the modelled
/// generation otherwise. The one request-aware derivation
/// planning, declaration, and artifact discovery share, so
/// the debuginfo capability is judged the same way on every
/// surface.
pub(crate) fn baselibs_generation_for_request(
    request: &buildcrab_core::contract::BuildRequest,
    summary: &SpecSummary,
) -> Result<BaselibsDerivation, BackendError> {
    if !request.baselibs_internal() {
        return Ok(BaselibsDerivation::default());
    }
    baselibs_derivation(
        request.sources(),
        request.recipe(),
        summary,
        request.arch(),
        request
            .required_capabilities()
            .iter()
            .any(|capability| capability == "debuginfo"),
    )
}

/// Generation derives from built binary packages, so a
/// stage producing none refuses when naming applies. The
/// one refusal planning, declaration, and artifact
/// derivation share.
pub(crate) fn refuse_generated_without_binary_stage(
    generated: &[BaselibsPackage],
    produces_binary: bool,
) -> Result<(), BackendError> {
    if !generated.is_empty() && !produces_binary {
        return Err(BackendError::Unsupported(
            "baselibs.conf names a built package but the build stage produces no binary packages; refusing"
                .into(),
        ));
    }
    Ok(())
}

/// The baselibs packages generation produces for a request,
/// empty when stock generation creates nothing. A naming
/// config outside the modelled core (module docs) refuses
/// naming it instead of building without the packages.
pub fn baselibs_generation(
    sources: &Path,
    recipe: &Path,
    summary: &SpecSummary,
    arch: &str,
    debuginfo: bool,
) -> Result<Vec<BaselibsPackage>, BackendError> {
    baselibs_derivation(sources, recipe, summary, arch, debuginfo)
        .map(|derivation| derivation.packages)
}

/// [`baselibs_generation`] plus the consumed config files.
fn baselibs_derivation(
    sources: &Path,
    recipe: &Path,
    summary: &SpecSummary,
    arch: &str,
    debuginfo: bool,
) -> Result<BaselibsDerivation, BackendError> {
    let mut generated: Vec<BaselibsPackage> = Vec::new();
    let mut configs: Vec<PathBuf> = Vec::new();
    for (path, conf) in read_confs(sources, recipe)? {
        configs.push(path);
        for package in conf_generation(&conf, summary, arch, debuginfo)? {
            if !generated.contains(&package) {
                generated.push(package);
            }
        }
    }
    // Entries narrowed to different target architectures of
    // one target type generate the same package name for
    // different targets; the declaration would repeat that
    // output. Exact duplicates generate once above; a
    // generated name claimed by two different entries, in
    // one config or across both, refuses here, where every
    // entry and config is in view.
    for (index, package) in generated.iter().enumerate() {
        if let Some(other) = generated[..index]
            .iter()
            .find(|other| other.generated == package.generated)
        {
            return Err(BackendError::Unsupported(format!(
                "baselibs.conf generates {} for both {}:{} and {}:{}; \
                 conflicting generated names are not supported; refusing",
                package.generated,
                other.target_arch,
                other.target_type,
                package.target_arch,
                package.target_type
            )));
        }
    }
    Ok(BaselibsDerivation {
        packages: generated,
        configs,
    })
}

fn conf_generation(
    conf: &BaselibsConf,
    summary: &SpecSummary,
    arch: &str,
    debuginfo: bool,
) -> Result<Vec<BaselibsPackage>, BackendError> {
    // A macro-bearing package name cannot be compared with the
    // literal names the config carries; when a naming line
    // applies to this architecture the overlap is unverifiable,
    // so it refuses instead of assuming none.
    if (!conf.named.is_empty() || !conf.unrecognised.is_empty()) && summary.include_present {
        return Err(BackendError::Unsupported(
            "baselibs.conf names packages and the spec carries %include; \
             included package declarations cannot be verified and \
             generation is not supported for them; refusing"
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
        BlockedSection::All | BlockedSection::Regex(_) => true,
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
             ({line:?}); baselibs generation cannot be verified and \
             is not supported for it; refusing"
        )));
    }
    if naming.is_empty() {
        return Ok(Vec::new());
    }
    if summary.package_names().any(|name| name.contains('%')) {
        return Err(BackendError::Unsupported(format!(
            "baselibs.conf names {} and the spec package names carry macros; \
             baselibs generation cannot be verified and is not \
             supported for them; refusing",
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
    let mut generated: Vec<BaselibsPackage> = Vec::new();
    for (package, package_arches) in &packages {
        for package_arch in package_arches {
            for named in conf.naming_for(package_arch) {
                let debuginfo_variant = format!("{package}-debuginfo");
                let debugsource = format!("{package}-debugsource");
                if named.name != *package
                    && named.name != debuginfo_variant
                    && named.name != debugsource
                {
                    continue;
                }
                // The modelled core generates from the built
                // package itself, for the requested
                // architecture only: a debuginfo/debugsource
                // variant, a noarch package, or a package whose
                // architecture is a conditional/macro
                // possibility beside the request arch is
                // outside it and refuses naming the package.
                let conditional = summary
                    .packages
                    .iter()
                    .any(|sub| sub.name == *package && sub.conditional);
                if named.name != *package
                    || package_arches.len() != 1
                    || package_arch != arch
                    || arch == "noarch"
                    || conditional
                {
                    return Err(BackendError::Unsupported(format!(
                        "baselibs.conf names {}; baselibs generation for it is \
                         outside the modelled core (built package, requested \
                         architecture, not noarch); refusing",
                        named.name
                    )));
                }
                let targets = conf.targets_matching(named, package_arch);
                // A `block!` in a regex package section could
                // match this package in stock and suppress
                // generation for a target its prefixes match;
                // regex matching is not modelled, so it
                // refuses naming the section instead of
                // generating past a possible block. A regex
                // block narrowed away from every generation
                // target suppresses nothing and stays inert.
                if let Some(pattern) = conf.blocked.iter().find_map(|blocked| match &blocked.name {
                    BlockedSection::Regex(pattern)
                        if targets
                            .iter()
                            .any(|target| blocked.prefixes.matches(package_arch, target)) =>
                    {
                        Some(pattern)
                    }
                    _ => None,
                }) {
                    return Err(BackendError::Unsupported(format!(
                        "baselibs.conf carries a block! in regex package section {pattern:?} that could block {package}; regex block matching is not modelled and baselibs generation is not supported for it; refusing"
                    )));
                }
                if targets.len() > 1 {
                    return Err(BackendError::Unsupported(format!(
                        "baselibs.conf names {package} without narrowing to one target, and the matching targets for {package} on {arch} are {}; baselibs generation is not supported unnarrowed; refusing",
                        targets
                            .iter()
                            .map(|(target_arch, target_type)| {
                                format!("{target_arch}:{target_type}")
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
                if debuginfo && !targets.is_empty() {
                    return Err(BackendError::Unsupported(format!(
                        "baselibs.conf names {package} and debuginfo generation is requested; baselibs debuginfo packages are outside the modelled core; refusing"
                    )));
                }
                for (target_arch, target_type) in targets {
                    if !target_arch
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric())
                        || target_arch.contains("..")
                        || target_arch.ends_with('.')
                        || !target_arch
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    {
                        return Err(BackendError::Unsupported(format!(
                            "baselibs.conf names {package} for target architecture {target_arch:?}; baselibs generation is not supported for it; refusing"
                        )));
                    }
                    if !matches!(target_type, "32bit" | "64bit") {
                        return Err(BackendError::Unsupported(format!(
                            "baselibs.conf names {package} for target type \
                             {target_type:?}; baselibs generation is not \
                             supported for that target type; refusing"
                        )));
                    }
                    let evaluated =
                        evaluate_shaping(conf, package, package_arch, target_arch, target_type)?;
                    let generated_name = evaluated.generated.clone();
                    if summary.package_names().any(|built| built == generated_name) {
                        return Err(BackendError::Unsupported(format!(
                            "baselibs.conf names {package} but the spec already builds {generated_name}; refusing to overwrite it"
                        )));
                    }
                    let applicable: Vec<&Directive> = evaluated.directives.iter().collect();
                    let (autoreqprov, dependencies, scriptlets) = resolve_directives(
                        &applicable,
                        summary,
                        package,
                        &generated_name,
                        target_arch,
                        target_type,
                        &evaluated.prefix,
                    )?;
                    let entry = BaselibsPackage {
                        source: (*package).to_owned(),
                        generated: generated_name,
                        target_arch: target_arch.to_owned(),
                        target_type: target_type.to_owned(),
                        autoreqprov,
                        dependencies,
                        scriptlets,
                        prefix: evaluated.prefix,
                        configdir: evaluated.configdir,
                        legacy_version: evaluated.legacy_version,
                        rules: evaluated.rules,
                    };
                    if !generated.contains(&entry) {
                        generated.push(entry);
                    }
                }
            }
        }
    }
    Ok(generated)
}

/// The in-root generation step script: for each package
/// after the topdir argument -- `source-rpm generated-name
/// target-arch target-type autoreqprov dependency-count
/// dependency-lines... scriptlet-count
/// scriptlet-lines... prefix configdir legacy-version
/// rule-count rule-lines...`, the lines planning resolved
/// from the local config directives -- derive the baselibs
/// package from the built source package. Dependency,
/// scriptlet, and rule lines carry
/// `<version>`/`<release>`/`<evr>` placeholders the script
/// substitutes from the built package; a line carrying
/// `%` or a newline, an unknown dependency tag or rule,
/// or a malformed count refuses. Library payload paths
/// are carried at the same paths as stock's global filter
/// carries them (under the prefix when one is set, with
/// local `baselib` rules adding, removing, moving, and
/// symlinking payload and local `config` rules selecting
/// relocated config payload in stock phase order),
/// `*bin*-config` scripts relocate to the configdir,
/// parent directories are `%dir` 0755 root minus
/// filesystem-owned ones and minus the prefix and its
/// ancestors; a
/// `%ghost`
/// symlink is recreated as a symlink with its recorded
/// target (never a 0-byte regular file); carried payload
/// keeps its file-flag and verify metadata exactly
/// (`%config` variants, `%doc`, `%license`, `%readme`,
/// `%verify` positive and not-bit-inverted, caps
/// included), and flag or verify bits with no exact
/// directive rendering, an owner or lang value carrying
/// spec syntax, a hardlink group carrying a %ghost
/// member, and paths carrying whitespace or `%`
/// refuse naming the path, and a pipe or newline in any
/// file-list field or a noncanonical path component
/// (dot, parent, or empty) refuses naming the record
/// before extraction or selection can silently skip,
/// misread, or escape with the payload. Extraction checks
/// the archive producer and the extractor independently.
/// The generated spec carries the source preamble stock
/// `mkbaselibs` carries (distribution, vendor, packager,
/// and the disturl stamp as a macro define) and disables
/// install-post processing as stock's generated spec
/// does, so root brp scripts do not reprocess the
/// already-built payload. Every `Prefixes` entry carries
/// exactly (stock carries the first only, silently
/// dropping the rest), a GIF/XPM icon carries exactly
/// (stock queries only the legacy ICON tag, which it
/// emits as spec text, and drops the GIF/XPM tags
/// rpmbuild writes; a legacy ICON tag or two icon tags
/// at once refuse), and file capabilities carry on the
/// payload file (stock never queries FILECAPS, silently
/// dropping them; capabilities on a `%ghost` payload
/// refuse). A relative, trailing-slash, or otherwise
/// unmodelled prefix and a non-hex icon payload refuse
/// naming the shape. Carried payload keeps its
/// owner and group exactly as stock renders them and
/// hardlinked payload stays one hardlink group; file
/// lang metadata carries where stock drops FILELANGS
/// silently, a deliberate divergence from that silent
/// drop. Absent optional metadata (epoch,
/// group, url, distribution, vendor, packager, disturl)
/// omits,
/// absent required metadata (name, version, release,
/// license, summary) refuses naming the tag instead of
/// generating literal `(none)`, and an absent description
/// is an empty `%description` body. Interpolated lines print
/// through `printf`, never `echo`: POSIX echo backslash
/// handling is unspecified, and a dash `sh` would expand a
/// literal `\n` in a tag into an injected spec line.
/// The source changelog is carried into the generated
/// package, as stock `mkbaselibs` copies it, with each
/// entry dated by the UTC date of its recorded time:
/// rpm stores changelog dates at noon UTC, so a
/// noon-UTC entry time round-trips exactly and any
/// other time re-stores as noon UTC on the same UTC
/// date, where stock's localtime rendering shifts the
/// date a day east of UTC. An unmodelled changelog
/// record (unparsable date, control or separator
/// characters in a field, a text line that would
/// reparse as a new entry) refuses naming it instead
/// of dropping or mangling the entry. Tools are
/// the root's own `rpm`, `rpm2cpio`, `cpio`, `awk`, and
/// `rpmbuild`.
pub const BASELIBS_GENERATION_SCRIPT: &str = r#"set -e
topdir=$1; shift
while [ $# -gt 0 ]; do
  src=$1; gen=$2; tarch=$3; ttype=$4; autoreqprov=$5; ndep=$6; shift 6
  work=$(mktemp -d) || exit 1
  trap 'rm -rf "$work"' EXIT
  case "$autoreqprov" in on|off) ;; *) printf '%s\n' "baselibs: autoreqprov is not modelled: $autoreqprov" >&2; exit 1 ;; esac
  case "$ndep" in ''|*[!0-9]*) printf '%s\n' "baselibs: dependency count is not modelled: $ndep" >&2; exit 1 ;; esac
  if [ "$#" -lt "$ndep" ]; then printf '%s\n' "baselibs: dependency lines missing; refusing" >&2; exit 1; fi
  : > "$work/deps"; : > "$work/scriptlets"
  i=0
  while [ "$i" -lt "$ndep" ]; do
    case "$1" in
      *%*|*"
"*) printf '%s\n' "baselibs: dependency line is not modelled: $1" >&2; exit 1 ;;
      Provides:*|Prereq:*|Requires:*|Recommends:*|Supplements:*|Suggests:*|Obsoletes:*|Conflicts:*) ;;
      *) printf '%s\n' "baselibs: dependency line is not modelled: $1" >&2; exit 1 ;;
    esac
    printf '%s\n' "$1" >> "$work/deps"; shift; i=$((i + 1))
  done
  nscript=$1; shift
  case "$nscript" in ''|*[!0-9]*) printf '%s\n' "baselibs: scriptlet count is not modelled: $nscript" >&2; exit 1 ;; esac
  if [ "$#" -lt "$nscript" ]; then printf '%s\n' "baselibs: scriptlet lines missing; refusing" >&2; exit 1; fi
  i=0
  while [ "$i" -lt "$nscript" ]; do
    case "$1" in
      ''|*"
"*) printf '%s\n' "baselibs: scriptlet line is not modelled: $1" >&2; exit 1 ;;
    esac
    printf '%s\n' "$1" >> "$work/scriptlets"; shift; i=$((i + 1))
  done
  blprefix=$1; blconfigdir=$2; legacyversion=$3; nrules=$4; shift 4
  case "$blprefix" in
    '') ;;
    /*) case "$blprefix" in */|*//*|*/./*|*/../*|*/.|*/..|*[!A-Za-z0-9/._+~-]*)
      printf '%s\n' "baselibs: prefix is not modelled: $blprefix" >&2; exit 1 ;; esac ;;
    *) printf '%s\n' "baselibs: prefix is not modelled: $blprefix" >&2; exit 1 ;;
  esac
  case "$blconfigdir" in
    /*) case "$blconfigdir" in */|*//*|*/./*|*/../*|*/.|*/..|*[!A-Za-z0-9/._+~-]*)
      printf '%s\n' "baselibs: configdir is not modelled: $blconfigdir" >&2; exit 1 ;; esac ;;
    *) printf '%s\n' "baselibs: configdir is not modelled: $blconfigdir" >&2; exit 1 ;;
  esac
  case "$legacyversion" in *[!A-Za-z0-9._+~-]*)
    printf '%s\n' "baselibs: legacyversion is not modelled: $legacyversion" >&2; exit 1 ;;
  esac
  case "$nrules" in ''|*[!0-9]*) printf '%s\n' "baselibs: rule count is not modelled: $nrules" >&2; exit 1 ;; esac
  if [ "$#" -lt "$nrules" ]; then printf '%s\n' "baselibs: rule lines missing; refusing" >&2; exit 1; fi
  : > "$work/rules.raw"
  i=0
  while [ "$i" -lt "$nrules" ]; do
    case "$1" in
      *"
"*) printf '%s\n' "baselibs: rule line is not modelled: $1" >&2; exit 1 ;;
      rule-baselib-add"$(printf '\t')"*|rule-baselib-remove"$(printf '\t')"*|rule-baselib-move"$(printf '\t')"*|rule-baselib-move-literal"$(printf '\t')"*|rule-baselib-symlink"$(printf '\t')"*|rule-config-add"$(printf '\t')"*|rule-config-remove"$(printf '\t')"*) ;;
      *) printf '%s\n' "baselibs: rule line is not modelled: $1" >&2; exit 1 ;;
    esac
    printf '%s\n' "$1" >> "$work/rules.raw"; shift; i=$((i + 1))
  done
  # Work dir and topdir interpolate into the generated spec
  # (unquoted in %install, as _topdir/_buildrootdir macro
  # bodies), so both must be expansion-safe -- the same
  # domain planning validates the topdir against: no
  # whitespace or control, no quote/dollar/backtick/backslash,
  # glob, shell or macro syntax, and no leading or
  # colon-leading ~ (a ~ elsewhere, as in /~top, is a plain
  # name character).
  for p in "$work" "$topdir"; do
    case "$p" in
      ~*|*:~*|*[[:space:]]*|*[[:cntrl:]]*|*'"'*|*"'"*|*'$'*|*'`'*|*'\'*|*'*'*|*'?'*|*'['*|*']'*|*'{'*|*'}'*|*';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'('*|*')'*|*'#'*|*'%'*)
        printf '%s\n' "baselibs: path is not modelled: $p" >&2; exit 1 ;;
    esac
  done
  mkdir -p "$work/stage" "$work/buildroot" "$work/sources" "$topdir/RPMS/$tarch" || exit 1
  q() { rpm -qp --queryformat "%{$1}" "$src"; }
  name=$(q NAME) || exit 1; version=$(q VERSION) || exit 1; release=$(q RELEASE) || exit 1
  epoch=$(q EPOCH) || exit 1
  for tag in name version release; do
    eval "value=\$$tag"
    case "$value" in ''|"(none)"|*"
"*) printf '%s\n' "baselibs: source package carries no $tag; refusing" >&2; exit 1 ;; esac
  done
  case "$epoch" in ''|"(none)") epoch= ;; *[!0-9]*) printf '%s\n' "baselibs: epoch is not modelled: $epoch" >&2; exit 1 ;; esac
  if [ -n "$epoch" ]; then evr="$epoch:$version-$release"; else evr="$version-$release"; fi
  # Placeholder substitution with a separator delimiter no
  # modelled line carries, so a boolean dependency or a
  # rule alternation cannot break the substitution.
  fs=$(printf '\037')
  sed_repl() { printf '%s' "$1" | sed "s/[&\\$fs]/\\&/g"; }
  evr_esc=$(sed_repl "$evr") || exit 1
  version_esc=$(sed_repl "$version") || exit 1
  release_esc=$(sed_repl "$release") || exit 1
  subst_placeholders() {
    sed "s$fs<evr>$fs$evr_esc${fs}g; s$fs<version>$fs$version_esc${fs}g; s$fs<release>$fs$release_esc${fs}g" "$1"
  }
  subst_placeholders "$work/rules.raw" > "$work/rules" || exit 1
  awk -F'\t' '$1 ~ /^rule-baselib-/' "$work/rules" > "$work/rules-baselib" || exit 1
  awk -F'\t' '$1 ~ /^rule-config-/' "$work/rules" > "$work/rules-config" || exit 1
  rpm -qp --queryformat '[%{FILENAMES}|%{FILEMODES}|%{FILELINKTOS}|%{FILEFLAGS}|%{FILEUSERNAME}|%{FILEGROUPNAME}|%{FILEVERIFYFLAGS}\n]' "$src" > "$work/files" || exit 1
  rpm -qp --queryformat '[%{FILEMODES}\n]' "$src" > "$work/modes" || exit 1
  # File capabilities join to the file records by position
  # from their own query: stock never queries FILECAPS and
  # silently drops them, so carrying them is a deliberate
  # divergence from that silent drop. A capability count
  # that does not join to the file list (a newline inside
  # a capability value forges records) refuses; the tag
  # is absent altogether when no file carries a
  # capability, which joins as all-empty.
  rpm -qp --queryformat '[%{FILECAPS}\n]' "$src" > "$work/caps" || exit 1
  caps_expected=$(awk 'END { print NR }' "$work/caps") || exit 1
  modes_expected=$(awk 'END { print NR }' "$work/modes") || exit 1
  if [ "$caps_expected" -ne 0 ] && [ "$caps_expected" -ne "$modes_expected" ]; then
    printf '%s\n' "baselibs: capability list carries $caps_expected records for $modes_expected files; refusing" >&2; exit 1
  fi
  # File lang metadata and hardlink identity join to the
  # file records by position from their own queries, like
  # capabilities: stock never queries FILELANGS and
  # silently drops it, so carrying it is a deliberate
  # divergence from that silent drop; the inode/device
  # pair is the hardlink grouping stock preserves through
  # cpio extraction. A count that does not join to the
  # file list (a newline inside a value forges records)
  # refuses; an absent tag joins as all-empty (lang) or
  # all-zero (inode/device, which groups nothing).
  rpm -qp --queryformat '[%{FILELANGS}\n]' "$src" > "$work/langs" || exit 1
  langs_expected=$(awk 'END { print NR }' "$work/langs") || exit 1
  if [ "$langs_expected" -ne 0 ] && [ "$langs_expected" -ne "$modes_expected" ]; then
    printf '%s\n' "baselibs: lang list carries $langs_expected records for $modes_expected files; refusing" >&2; exit 1
  fi
  if [ "$langs_expected" -eq 0 ]; then
    awk -v n="$modes_expected" 'BEGIN { for (i = 0; i < n; i++) print "" }' > "$work/langs" || exit 1
  fi
  rpm -qp --queryformat '[%{FILEINODES}|%{FILEDEVICES}\n]' "$src" > "$work/inodes" || exit 1
  inodes_expected=$(awk 'END { print NR }' "$work/inodes") || exit 1
  if [ "$inodes_expected" -ne 0 ] && [ "$inodes_expected" -ne "$modes_expected" ]; then
    printf '%s\n' "baselibs: inode list carries $inodes_expected records for $modes_expected files; refusing" >&2; exit 1
  fi
  if [ "$inodes_expected" -eq 0 ]; then
    awk -v n="$modes_expected" 'BEGIN { for (i = 0; i < n; i++) print "0|0" }' > "$work/inodes" || exit 1
  fi
  paste -d'|' "$work/files" "$work/caps" "$work/langs" "$work/inodes" > "$work/files.joined" || exit 1
  mv "$work/files.joined" "$work/files" || exit 1
  # A pipe or newline inside a path, link target, or owner
  # breaks the record shape (extra field, fragment line, or
  # more lines than files) and selection would silently skip
  # or misread the payload; a dot, parent, or empty path
  # component concatenated into stage/buildroot paths
  # escapes them. Validate every record, files and
  # directories alike, before extraction or selection and
  # refuse naming it.
  expected=$(awk 'END { print NR }' "$work/modes") || exit 1
  awk -F'|' -v expected="$expected" '
    NR <= expected && (NF != 11 || $1 !~ /^\// || $2 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ || $7 !~ /^[0-9]+$/ || $10 !~ /^[0-9]+$/ || $11 !~ /^[0-9]+$/ || $4 > 4294967295 || $7 > 4294967295 || $10 > 4294967295 || $11 > 4294967295 || $1 ~ /\/\// || $1 ~ /\/\.\// || $1 ~ /\/\.\.\// || $1 ~ /\/\.$/ || $1 ~ /\/\.\.$/ || ($1 != "/" && $1 ~ /\/$/) || $8 !~ /^[A-Za-z0-9_,=+ -]*$/ || $8 ~ /^ / || $8 ~ / $/ || ($8 != "" && $8 !~ /[=+]/)) {
      print "baselibs: file record is not modelled: " $0 > "/dev/stderr"; bad = 1; exit
    }
    END {
      if (!bad && NR != expected) {
        print "baselibs: file list carries " NR " records for " expected " files; refusing" > "/dev/stderr"; bad = 1
      }
      exit bad
    }' "$work/files" || exit 1
  # A pipeline reports only its last status, so a producer
  # failing after a complete archive would pass; write the
  # checked archive first, then extract it checked.
  rpm2cpio "$src" > "$work/payload.cpio" || exit 1
  (cd "$work/stage" && cpio -idm --quiet < "$work/payload.cpio") || exit 1
  # Selection in stock phase order over every payload
  # record (directories included, as stock's rules match
  # them): the global baselib filter, local baselib
  # rules, the global config relocation, local config
  # rules. A record carries its destination and kind
  # (plain, move, config) plus the pre-config destination
  # a config removal restores.
  matches() {
    # Capture the grep status directly: after an
    # unsuccessful if with no else, $? is zero, so an
    # invalid range like [z-a] would silently act as a
    # non-match instead of refusing.
    printf '%s\n' "$1" | grep -Eq -- "$2"
    rc=$?
    case "$rc" in
      0) return 0 ;;
      1) return 1 ;;
      *)
        printf '%s\n' "baselibs: filter rule is not modelled: $2; refusing" >&2; exit 1 ;;
    esac
  }
  canonical_dest() {
    case "$1" in
      /*) ;;
      *) printf '%s\n' "baselibs: generated path is not modelled: $1; refusing" >&2; exit 1 ;;
    esac
    case "$1" in
      /|*/|*//*|*/./*|*/../*|*/.|*/..|*[!A-Za-z0-9/._+~-]*)
        printf '%s\n' "baselibs: generated path is not modelled: $1; refusing" >&2; exit 1 ;;
    esac
  }
  awk '{ print $0 "||||" }' "$work/files" > "$work/records" || exit 1
  : > "$work/symlinks"
  # Global baselib filter: library payload under any
  # lib/lib64/libilp32 directory, minus the target type's
  # exclusion, at the same paths under the prefix.
  : > "$work/records.new"
  while IFS='|' read -r path mode link flags user group verify caps lang inode device dest kind predest prekind; do
    carry=0
    case "$path" in */lib/*|*/libilp32/*|*/lib64/*) carry=1 ;; esac
    if [ "$ttype" = 32bit ]; then
      case "$path" in */lib64/*) carry=0 ;; esac
    else
      case "$path" in /lib/lib*|/usr/lib/lib*|/libilp32/lib*|/usr/libilp32/lib*) carry=0 ;; esac
    fi
    if [ "$carry" -eq 1 ]; then
      case "$path" in *.so|*.so.*|*.o|*.a|*.la|*.pc) ;; *) carry=0 ;; esac
    fi
    if [ "$carry" -eq 1 ]; then dest="$blprefix$path"; kind=plain; fi
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$path" "$mode" "$link" "$flags" "$user" "$group" "$verify" "$caps" "$lang" "$inode" "$device" "$dest" "$kind" "$predest" "$prekind" >> "$work/records.new"
  done < "$work/records"
  mv "$work/records.new" "$work/records" || exit 1
  # Local baselib rules.
  while IFS="$(printf '\t')" read -r rkind rvalue rdest; do
    case "$rkind" in
      rule-baselib-symlink)
        canonical_dest "$rvalue"
        awk -F'|' -v linkpath="$rvalue" '$1 != linkpath' "$work/symlinks" > "$work/symlinks.new" || exit 1
        mv "$work/symlinks.new" "$work/symlinks" || exit 1
        printf '%s|%s\n' "$rvalue" "$rdest" >> "$work/symlinks"
        continue ;;
    esac
    : > "$work/records.new"
    while IFS='|' read -r path mode link flags user group verify caps lang inode device dest kind predest prekind; do
      case "$rkind" in
        rule-baselib-add)
          if matches "$path" "$rvalue"; then dest="$blprefix$path"; kind=plain; predest=; prekind=; fi ;;
        rule-baselib-remove)
          if [ -n "$dest" ] && matches "$path" "$rvalue"; then dest=; kind=; predest=; prekind=; fi ;;
        rule-baselib-move)
          if matches "$path" "$rvalue"; then
            delim=
            for candidate in '|' '#' '@' '%' '^' '~' '!'; do
              case "$rvalue$rdest" in *"$candidate"*) ;; *) delim=$candidate; break ;; esac
            done
            if [ -z "$delim" ]; then
              printf '%s\n' "baselibs: move rule is not modelled: $rvalue; refusing" >&2; exit 1
            fi
            dest=$(printf '%s\n' "$path" | sed -E "s$delim$rvalue$delim$rdest$delim") || exit 1
            canonical_dest "$dest"
            kind=move; predest=; prekind=
          fi ;;
        rule-baselib-move-literal)
          if [ "$path" = "$rvalue" ]; then dest=$rdest; kind=move; predest=; prekind=; fi ;;
        *) printf '%s\n' "baselibs: rule line is not modelled: $rkind; refusing" >&2; exit 1 ;;
      esac
      printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$path" "$mode" "$link" "$flags" "$user" "$group" "$verify" "$caps" "$lang" "$inode" "$device" "$dest" "$kind" "$predest" "$prekind" >> "$work/records.new"
    done < "$work/records"
    mv "$work/records.new" "$work/records" || exit 1
  done < "$work/rules-baselib"
  # Global config relocation: a *bin*-config script
  # (kde-config excluded, ghosts excluded) relocates to
  # the configdir, whatever tree it sits in. A directory
  # matching a config rule and payload both moved and
  # config-relocated refuse instead of stock's silent
  # overwrite or failed move.
  : > "$work/records.new"
  while IFS='|' read -r path mode link flags user group verify caps lang inode device dest kind predest prekind; do
    case "$path" in
      */kde-config) ;;
      *bin*-config)
        if [ $((flags & 64)) -eq 0 ]; then
          if [ "$mode" -ge 16384 ] && [ "$mode" -lt 24576 ]; then
            printf '%s\n' "baselibs: config rule matches a directory: $path; refusing" >&2; exit 1
          fi
          if [ "$kind" = move ]; then
            printf '%s\n' "baselibs: payload both moved and config-relocated: $path; refusing" >&2; exit 1
          fi
          predest=$dest; prekind=$kind
          dest="$blconfigdir/${path##*/}"; kind=config
        fi ;;
    esac
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$path" "$mode" "$link" "$flags" "$user" "$group" "$verify" "$caps" "$lang" "$inode" "$device" "$dest" "$kind" "$predest" "$prekind" >> "$work/records.new"
  done < "$work/records"
  mv "$work/records.new" "$work/records" || exit 1
  # Local config rules.
  while IFS="$(printf '\t')" read -r rkind rvalue rdest; do
    : > "$work/records.new"
    while IFS='|' read -r path mode link flags user group verify caps lang inode device dest kind predest prekind; do
      case "$rkind" in
        rule-config-add)
          if [ $((flags & 64)) -eq 0 ] && matches "$path" "$rvalue"; then
            if [ "$mode" -ge 16384 ] && [ "$mode" -lt 24576 ]; then
              printf '%s\n' "baselibs: config rule matches a directory: $path; refusing" >&2; exit 1
            fi
            if [ "$kind" = move ]; then
              printf '%s\n' "baselibs: payload both moved and config-relocated: $path; refusing" >&2; exit 1
            fi
            if [ "$kind" != config ]; then
              predest=$dest; prekind=$kind
              dest="$blconfigdir/${path##*/}"; kind=config
            fi
          fi ;;
        rule-config-remove)
          if [ "$kind" = config ] && matches "$path" "$rvalue"; then
            dest=$predest; kind=$prekind; predest=; prekind=
          fi ;;
        *) printf '%s\n' "baselibs: rule line is not modelled: $rkind; refusing" >&2; exit 1 ;;
      esac
      printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$path" "$mode" "$link" "$flags" "$user" "$group" "$verify" "$caps" "$lang" "$inode" "$device" "$dest" "$kind" "$predest" "$prekind" >> "$work/records.new"
    done < "$work/records"
    mv "$work/records.new" "$work/records" || exit 1
  done < "$work/rules-config"
  awk -F'|' '$12 != ""' "$work/records" > "$work/all" || exit 1
  while IFS='|' read -r linkpath target; do
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$linkpath" 41471 "$target" 0 root root 4294967295 "" "" 0 0 "$linkpath" symlink "" "" >> "$work/all"
  done < "$work/symlinks"
  if [ ! -s "$work/all" ]; then
    printf '%s\n' "baselibs: no library payload in $src; refusing" >&2; exit 1
  fi
  # Two payloads landing on one generated path (relocated
  # scripts sharing a basename, as stock silently
  # overwrites) refuse naming the path.
  dup=$(awk -F'|' '{ print $12 }' "$work/all" | sort | uniq -d | head -n 1)
  if [ -n "$dup" ]; then
    printf '%s\n' "baselibs: generated path collision: $dup; refusing" >&2; exit 1
  fi
  : > "$work/files.list"; : > "$work/dests"; : > "$work/hardlinks"
  while IFS='|' read -r path mode link flags user group verify caps lang inode device dest kind predest prekind; do
    case "$path" in *[[:space:]]*|*'%'*|*'|'*|*'*'*|*'?'*|*'['*|*']'*|*'{'*|*'}'*|*'\'*) printf '%s\n' "baselibs: path is not modelled: $path" >&2; exit 1 ;; esac
    case "$dest" in *[[:space:]]*|*'%'*|*'|'*|*'*'*|*'?'*|*'['*|*']'*|*'{'*|*'}'*|*'\'*) printf '%s\n' "baselibs: path is not modelled: $dest" >&2; exit 1 ;; esac
    case "$link" in *[[:space:]]*|*'%'*|*'|'*|*'*'*|*'?'*|*'['*|*']'*|*'{'*|*'}'*|*'\'*) printf '%s\n' "baselibs: link target is not modelled: $path" >&2; exit 1 ;; esac
    if [ "$mode" -lt 16384 ] || [ "$mode" -ge 49152 ] || { [ "$mode" -ge 24576 ] && [ "$mode" -lt 32768 ]; } || { [ "$mode" -ge 40960 ] && [ -z "$link" ]; }; then
      printf '%s\n' "baselibs: unsupported file type on $path; refusing" >&2; exit 1
    fi
    # Carried payload keeps its owner and group exactly
    # as stock renders them in %attr. A name carrying
    # spec syntax (a comma splits the %attr fields, a
    # parenthesis or space injects directives) refuses
    # naming the path and owner instead of mangling it.
    case "$user" in ''|[!A-Za-z0-9_]*|*[!A-Za-z0-9_.+@$-]*)
      printf '%s\n' "baselibs: owner is not modelled: $path ($user:$group); refusing" >&2; exit 1 ;;
    esac
    case "$group" in ''|[!A-Za-z0-9_]*|*[!A-Za-z0-9_.+@$-]*)
      printf '%s\n' "baselibs: owner is not modelled: $path ($user:$group); refusing" >&2; exit 1 ;;
    esac
    # File lang metadata carries as %lang where stock
    # drops FILELANGS silently. A value carrying spec
    # syntax or a malformed lang list (empty element,
    # leading or trailing separator) refuses naming the
    # path and value.
    case "$lang" in
      '') ;;
      *[!A-Za-z0-9_.:@-]*|[!A-Za-z0-9]*|*[!A-Za-z0-9]|*[.:@-][.:@-]*)
        printf '%s\n' "baselibs: lang is not modelled: $path ($lang); refusing" >&2; exit 1 ;;
    esac
    # Carried payload keeps its file-flag and verify
    # metadata exactly. Stock mkbaselibs renders either
    # of missingok/noreplace as both (silently adding the
    # other bit) and drops the verify caps bit; neither
    # silent change is replicated. Bits with no exact
    # directive rendering -- icon/specfile/pubkey/
    # artifact/unused flag bits, missingok or noreplace
    # without the config bit, verify bits outside the
    # nine named attributes in either the positive or
    # the not-bit-inverted form, and ghost verify values
    # rpmbuild's ghost adjustment (clearing md5, size,
    # link, and mtime) cannot produce -- refuse naming
    # the path and the value instead of dropping as
    # stock does.
    if [ $((flags & ~475)) -ne 0 ] || { [ $((flags & 24)) -ne 0 ] && [ $((flags & 1)) -eq 0 ]; }; then
      printf '%s\n' "baselibs: file flags are not modelled: $path (flags $flags); refusing" >&2; exit 1
    fi
    directives=
    if [ $((flags & 1)) -ne 0 ]; then
      if [ $((flags & 24)) -eq 24 ]; then directives="%config(missingok noreplace) "
      elif [ $((flags & 8)) -ne 0 ]; then directives="%config(missingok) "
      elif [ $((flags & 16)) -ne 0 ]; then directives="%config(noreplace) "
      else directives="%config "; fi
    fi
    if [ $((flags & 2)) -ne 0 ]; then directives="${directives}%doc "; fi
    if [ $((flags & 64)) -ne 0 ]; then directives="${directives}%ghost "; fi
    if [ $((flags & 128)) -ne 0 ]; then directives="${directives}%license "; fi
    if [ $((flags & 256)) -ne 0 ]; then directives="${directives}%readme "; fi
    if [ "$verify" -eq 4294967295 ] && [ $((flags & 64)) -eq 0 ]; then
      :
    elif [ "$verify" -le 511 ]; then
      if [ $((flags & 64)) -ne 0 ] && [ $((verify & 39)) -ne 0 ]; then
        printf '%s\n' "baselibs: file verify flags are not modelled: $path (verify $verify); refusing" >&2; exit 1
      fi
      names=
      for pair in 1:md5 2:size 4:link 8:user 16:group 32:mtime 64:mode 128:rdev 256:caps; do
        if [ $((verify & ${pair%%:*})) -ne 0 ]; then names="$names ${pair#*:}"; fi
      done
      directives="${directives}%verify(${names# }) "
    else
      inverted=$((verify ^ 4294967295))
      if [ $((inverted & ~511)) -ne 0 ] || { [ $((flags & 64)) -ne 0 ] && [ $((inverted & 39)) -ne 39 ]; }; then
        printf '%s\n' "baselibs: file verify flags are not modelled: $path (verify $verify); refusing" >&2; exit 1
      fi
      names=
      for pair in 1:md5 2:size 4:link 8:user 16:group 32:mtime 64:mode 128:rdev 256:caps; do
        if [ $((inverted & ${pair%%:*})) -ne 0 ]; then names="$names ${pair#*:}"; fi
      done
      directives="${directives}%verify(not${names}) "
    fi
    if [ -n "$caps" ]; then directives="${directives}%caps($caps) "; fi
    if [ -n "$lang" ]; then directives="${directives}%lang($lang) "; fi
    if [ "$mode" -ge 40960 ]; then perm=-; else perm=$(printf '%o' $((mode & 4095))); fi
    destfile="$work/buildroot$dest"
    mkdir -p "$(dirname "$destfile")" || exit 1
    if [ "$mode" -ge 16384 ] && [ "$mode" -lt 24576 ]; then
      if [ $((flags & 64)) -ne 0 ] || [ -n "$link" ]; then
        printf '%s\n' "baselibs: ghost directory payload is not modelled: $path; refusing" >&2; exit 1
      fi
      mkdir -p "$destfile" || exit 1; chmod "$perm" "$destfile" || exit 1
      printf '%s\n' "${directives}%dir %attr($perm,$user,$group) $dest" >> "$work/files.list"
      printf '%s|%s\n' "$dest" "$mode" >> "$work/dests"
      continue
    fi
    if [ "$kind" = symlink ]; then
      ln -s -- "$link" "$destfile" || exit 1
      printf '%s\n' "%attr(-,root,root) $dest" >> "$work/files.list"
      printf '%s|%s\n' "$dest" "$mode" >> "$work/dests"
      continue
    fi
    # Hardlinked payload stays one hardlink group, as
    # stock preserves it through cpio extraction: a
    # carried regular file whose inode/device pair an
    # earlier carried regular file already claimed links
    # to that destination instead of copying. A group
    # carrying a %ghost member cannot be recreated
    # exactly (the ghost content is not in the payload),
    # so it refuses naming the path, in either order.
    hardlink_first=
    if [ "$mode" -ge 32768 ] && [ "$mode" -lt 40960 ] && [ "$inode" -ne 0 ]; then
      hardlink_first=$(awk -F'|' -v key="$inode:$device" '$1 == key { print $2 "|" $3; exit }' "$work/hardlinks") || exit 1
      if [ -n "$hardlink_first" ]; then
        if [ $((flags & 64)) -ne 0 ] || [ "${hardlink_first##*|}" -ne 0 ]; then
          printf '%s\n' "baselibs: hardlink group carries ghost payload: $path; refusing" >&2; exit 1
        fi
        hardlink_first=${hardlink_first%|*}
      else
        ghost_member=0
        if [ $((flags & 64)) -ne 0 ]; then ghost_member=1; fi
        printf '%s|%s|%s\n' "$inode:$device" "$dest" "$ghost_member" >> "$work/hardlinks" || exit 1
      fi
    fi
    if [ $((flags & 64)) -ne 0 ]; then
      if [ -n "$caps" ]; then
        printf '%s\n' "baselibs: capabilities on ghost payload: $path; refusing" >&2; exit 1
      fi
      if [ -n "$link" ]; then ln -s -- "$link" "$destfile" || exit 1; else : > "$destfile"; chmod "$perm" "$destfile" || exit 1; fi
    elif [ -n "$hardlink_first" ]; then
      ln -- "$work/buildroot$hardlink_first" "$destfile" || exit 1
    else
      cp -a "$work/stage$path" "$destfile" || exit 1
    fi
    printf '%s\n' "${directives}%attr($perm,$user,$group) $dest" >> "$work/files.list"
    printf '%s|%s\n' "$dest" "$mode" >> "$work/dests"
  done < "$work/all"
  # Parent directories as stock shapes them: every parent
  # of a generated path, %dir 0755 root, except directories
  # the root filesystem package owns and the payload
  # prefix with its ancestors. Without a filesystem
  # package to judge by, parents stay owned rather than
  # silently unowned. An explicit carried directory owns
  # itself; a file destination as a parent refuses.
  rpm -ql filesystem > "$work/filesystem" 2>/dev/null || : > "$work/filesystem"
  awk -F'|' '{ p = $1; while (sub(/\/[^\/]+$/, "", p)) { if (p == "") p = "/"; print p; if (p == "/") break } }' "$work/dests" | sort -u > "$work/parents"
  while read -r dir; do
    if [ "$dir" = / ]; then continue; fi
    if [ -n "$blprefix" ]; then
      case "$blprefix" in "$dir"|"$dir"/*) continue ;; esac
    fi
    if grep -Fxq -- "$dir" "$work/filesystem"; then continue; fi
    destmode=$(awk -F'|' -v d="$dir" '$1 == d { print $2; exit }' "$work/dests") || exit 1
    if [ -n "$destmode" ]; then
      if [ "$destmode" -ge 16384 ] && [ "$destmode" -lt 24576 ]; then continue; fi
      printf '%s\n' "baselibs: generated path collision: $dir; refusing" >&2; exit 1
    fi
    mkdir -p "$work/buildroot$dir" || exit 1; chmod 755 "$work/buildroot$dir" || exit 1
    printf '%s\n' "%dir %attr(755,root,root) $dir" >> "$work/files.list"
  done < "$work/parents"
  license=$(q LICENSE) || exit 1; summary=$(q SUMMARY) || exit 1
  group=$(q GROUP) || exit 1; url=$(q URL) || exit 1; sourcerpm=$(q SOURCERPM) || exit 1
  distribution=$(q DISTRIBUTION) || exit 1; vendor=$(q VENDOR) || exit 1
  packager=$(q PACKAGER) || exit 1; disturl=$(q DISTURL) || exit 1
  q DESCRIPTION > "$work/description" || exit 1
  # Every Prefixes entry carries exactly: stock carries
  # the first only and silently drops the rest, so a
  # relocatable source with several prefixes would lose
  # relocatability shapes without a word. A prefix that
  # is not an absolute, canonical, spec-safe path (a
  # space would split into two prefixes in the generated
  # spec, a trailing slash rpmbuild rejects) refuses
  # naming it.
  rpm -qp --queryformat '[%{PREFIXES}\n]' "$src" > "$work/prefixes" || exit 1
  prefixes=
  while IFS= read -r prefix; do
    case "$prefix" in
      /*) ;;
      *) printf '%s\n' "baselibs: prefix is not modelled: $prefix" >&2; exit 1 ;;
    esac
    case "$prefix" in
      /) ;;
      */|*//*|*/./*|*/../*|*/.|*/..|*[!A-Za-z0-9/._+~%:-]*)
        printf '%s\n' "baselibs: prefix is not modelled: $prefix" >&2; exit 1 ;;
    esac
    prefixes="$prefixes $prefix"
  done < "$work/prefixes"
  prefixes=${prefixes# }
  # A GIF/XPM icon carries exactly: rpmbuild writes the
  # icon bytes to the GIF or XPM tag and the query renders
  # them hex, so decode back to the icon file the
  # generated spec names. Stock queries only the legacy
  # ICON tag and emits its binary value as spec text,
  # dropping the GIF/XPM icon silently; a legacy ICON tag
  # and two icon tags at once are unmodelled shapes and
  # refuse naming them.
  icon_gif=$(q GIF) || exit 1; icon_xpm=$(q XPM) || exit 1; icon_legacy=$(q ICON) || exit 1
  if [ "$icon_legacy" != "(none)" ]; then
    printf '%s\n' "baselibs: legacy ICON tag is not modelled; refusing" >&2; exit 1
  fi
  icon_hex=; icon_ext=
  if [ "$icon_gif" != "(none)" ]; then icon_hex=$icon_gif; icon_ext=gif; fi
  if [ "$icon_xpm" != "(none)" ]; then
    if [ -n "$icon_ext" ]; then
      printf '%s\n' "baselibs: multiple icon tags are not modelled; refusing" >&2; exit 1
    fi
    icon_hex=$icon_xpm; icon_ext=xpm
  fi
  if [ -n "$icon_ext" ]; then
    case "$icon_hex" in
      ''|*[!0-9a-fA-F]*)
        printf '%s\n' "baselibs: icon is not modelled; refusing" >&2; exit 1 ;;
    esac
    if [ $(( ${#icon_hex} % 2 )) -ne 0 ] || [ "${#icon_hex}" -gt 1048576 ]; then
      printf '%s\n' "baselibs: icon is not modelled; refusing" >&2; exit 1
    fi
    : > "$work/sources/baselibs-icon.$icon_ext" || exit 1
    rest=$icon_hex
    while [ -n "$rest" ]; do
      pair=$(printf '%.2s' "$rest") || exit 1
      rest=${rest#??}
      printf "\\$(printf '%03o' "0x$pair")" >> "$work/sources/baselibs-icon.$icon_ext" || exit 1
    done
    icon_size=$(wc -c < "$work/sources/baselibs-icon.$icon_ext") || exit 1
    if [ "$icon_size" -ne $(( ${#icon_hex} / 2 )) ]; then
      printf '%s\n' "baselibs: icon is not modelled; refusing" >&2; exit 1
    fi
  fi
  # Single-line tags are interpolated into the generated
  # spec; a newline in one would inject spec lines, and an
  # absent required tag (rpm renders it "(none)") would
  # generate literal "(none)" metadata.
  for tag in name version release epoch license summary group url sourcerpm distribution vendor packager disturl; do
    eval "value=\$$tag"
    case "$value" in *"
"*) printf '%s\n' "baselibs: $tag is not modelled: $value" >&2; exit 1 ;; esac
  done
  for tag in name version release license summary; do
    eval "value=\$$tag"
    if [ -z "$value" ] || [ "$value" = "(none)" ]; then
      printf '%s\n' "baselibs: source package carries no $tag; refusing" >&2; exit 1
    fi
  done
  case "$epoch" in ''|"(none)") epoch= ;; *[!0-9]*) printf '%s\n' "baselibs: epoch is not modelled: $epoch" >&2; exit 1 ;; esac
  # SOURCERPM provenance as stock shapes it: the main
  # package is the original source name/EVR and the
  # generated package is its subpackage, so the generated
  # rpm names the original source rpm. An absent or
  # malformed SOURCERPM refuses instead of inventing
  # provenance (stock dies on both shapes too).
  case "$sourcerpm" in
    *.nosrc.rpm) srcstem=${sourcerpm%.nosrc.rpm} ;;
    *.src.rpm) srcstem=${sourcerpm%.src.rpm} ;;
    *) printf '%s\n' "baselibs: SOURCERPM is not modelled: $sourcerpm" >&2; exit 1 ;;
  esac
  srcrelease=${srcstem##*-}; srcstem=${srcstem%-*}
  srcversion=${srcstem##*-}; srcname=${srcstem%-*}
  if [ -z "$srcname" ] || [ -z "$srcversion" ] || [ -z "$srcrelease" ] || [ "$srcname" = "$srcstem" ]; then
    printf '%s\n' "baselibs: SOURCERPM is not modelled: $sourcerpm" >&2; exit 1
  fi
  case "$srcname$srcversion$srcrelease" in *[!A-Za-z0-9._+~-]*)
    printf '%s\n' "baselibs: SOURCERPM is not modelled: $sourcerpm" >&2; exit 1 ;;
  esac
  if [ "$(cat "$work/description")" = "(none)" ]; then : > "$work/description"; fi
  # Carry the source changelog as stock mkbaselibs does.
  # Records are separator-delimited (0x1e between fields,
  # 0x1f between entries, interpolated literally because
  # rpm queryformat does not interpret octal escapes) so
  # multiline entry text survives the query. The entry
  # count is cross-checked against a separate time query,
  # so a separator inside a field refuses instead of
  # splitting or forging an entry, as does a control
  # character in a field or a text line starting with *
  # (it would reparse as a new entry). Dates render from
  # rpm's own date format under UTC -- no awk strftime,
  # which stock macOS awk lacks: rpm stores changelog
  # dates at noon UTC, so the recorded entry date
  # round-trips instead of shifting a day east of UTC as
  # stock's localtime rendering does.
  fs=$(printf '\036'); rs=$(printf '\037')
  # (fs here is the changelog field separator; the
  # placeholder delimiter above is restored below.)
  LC_ALL=C TZ=UTC rpm -qp --queryformat "[%{CHANGELOGTIME:date}$fs%{CHANGELOGNAME}$fs%{CHANGELOGTEXT}$rs]" "$src" > "$work/changelog.raw" || exit 1
  rpm -qp --queryformat '[%{CHANGELOGTIME}\n]' "$src" > "$work/changelog.times" || exit 1
  expected=$(awk 'END { print NR + 0 }' "$work/changelog.times") || exit 1
  LC_ALL=C awk -v expected="$expected" '
    BEGIN { RS = "\037"; FS = "\036" }
    NF != 3 || $2 == "" || $2 ~ /[[:cntrl:]]/ {
      print "baselibs: changelog record is not modelled" > "/dev/stderr"; bad = 1; exit
    }
    {
      count++
      if (split($1, d, " ") != 5 ||
          d[1] !~ /^(Sun|Mon|Tue|Wed|Thu|Fri|Sat)$/ ||
          d[2] !~ /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/ ||
          d[3] !~ /^[0-9][0-9]?$/ || d[3] < 1 || d[3] > 31 ||
          d[4] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ ||
          d[5] !~ /^[0-9][0-9][0-9][0-9]$/) {
        print "baselibs: changelog record is not modelled" > "/dev/stderr"; bad = 1; exit
      }
      text = $3
      stripped = text; gsub(/[\n\t]/, "", stripped)
      if (stripped ~ /[[:cntrl:]]/ || text ~ /(^|\n)\*/) {
        print "baselibs: changelog record is not modelled" > "/dev/stderr"; bad = 1; exit
      }
      if (!seen) { print ""; print "%changelog"; seen = 1 }
      name = $2; gsub(/%/, "%%", name); gsub(/%/, "%%", text)
      day = d[3]; if (length(day) == 1) day = "0" day
      printf "* %s %s %s %s %s\n", d[1], d[2], day, d[5], name
      if (text != "") print text
    }
    END {
      if (!bad && count + 0 != expected) {
        print "baselibs: changelog record is not modelled" > "/dev/stderr"; bad = 1
      }
      exit bad
    }
  ' "$work/changelog.raw" > "$work/changelog.spec" || exit 1
  esc() { printf '%s' "$1" > "$work/esc.in" && sed 's/%/%%/g' "$work/esc.in"; }
  summary=$(esc "$summary") || exit 1
  license=$(esc "$license") || exit 1
  group=$(esc "$group") || exit 1
  url=$(esc "$url") || exit 1
  distribution=$(esc "$distribution") || exit 1
  vendor=$(esc "$vendor") || exit 1
  packager=$(esc "$packager") || exit 1
  disturl=$(esc "$disturl") || exit 1
  prefixes=$(esc "$prefixes") || exit 1
  # A legacy version replaces the generated version and
  # stamps the release from the source build time, as
  # stock does; the stamp renders under UTC, like the
  # changelog dates, where stock's localtime rendering
  # shifts it east of UTC.
  genversion=$version; genrelease=$release
  if [ -n "$legacyversion" ]; then
    genversion=$legacyversion
    buildtime=$(LC_ALL=C TZ=UTC rpm -qp --queryformat '%{BUILDTIME:date}' "$src") || exit 1
    genrelease=$(printf '%s\n' "$buildtime" | awk '
      BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", names, " ");
              for (i in names) months[names[i]] = i }
      NF == 5 && $2 in months && $3 ~ /^[0-9][0-9]?$/ &&
      $4 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ && $5 ~ /^[0-9][0-9][0-9][0-9]$/ {
        split($4, t, ":"); printf "%04d%02d%02d%02d%02d", $5, months[$2], $3, t[1], t[2]; ok = 1 }
      END { exit !ok }') || exit 1
    case "$genrelease" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
      *) printf '%s\n' "baselibs: build time is not modelled: $buildtime; refusing" >&2; exit 1 ;; esac
  fi
  {
    printf '%s\n' "Name: $srcname"
    printf '%s\n' "Version: $srcversion"
    printf '%s\n' "Release: $srcrelease"
    printf '%s\n' "Summary: $summary"
    printf '%s\n' "License: $license"
    printf '%s\n' "BuildArch: $tarch"
    if [ -n "$disturl" ] && [ "$disturl" != "(none)" ]; then printf '%s\n' "%define disturl $disturl"; fi
    printf '%s\n' "%define __os_install_post %{nil}"
    printf '%s\n' "%description"
    printf '%s\n' "Unneeded main package. Ignore."
    printf '%s\n' "%package -n $gen"
    printf '%s\n' "Version: $genversion"
    printf '%s\n' "Release: $genrelease"
    if [ -n "$epoch" ]; then printf '%s\n' "Epoch: $epoch"; fi
    printf '%s\n' "Summary: $summary"
    printf '%s\n' "License: $license"
    if [ -n "$distribution" ] && [ "$distribution" != "(none)" ]; then printf '%s\n' "Distribution: $distribution"; fi
    if [ -n "$vendor" ] && [ "$vendor" != "(none)" ]; then printf '%s\n' "Vendor: $vendor"; fi
    if [ -n "$group" ] && [ "$group" != "(none)" ]; then printf '%s\n' "Group: $group"; fi
    if [ -n "$packager" ] && [ "$packager" != "(none)" ]; then printf '%s\n' "Packager: $packager"; fi
    if [ -n "$url" ] && [ "$url" != "(none)" ]; then printf '%s\n' "URL: $url"; fi
    if [ -n "$icon_ext" ]; then printf '%s\n' "Icon: baselibs-icon.$icon_ext"; fi
    if [ -n "$prefixes" ]; then printf '%s\n' "Prefixes: $prefixes"; fi
    printf '%s\n' "Autoreqprov: $autoreqprov"
    if [ -n "$epoch" ]; then printf '%s\n' "Provides: $gen = $epoch:$genversion-$genrelease"; else printf '%s\n' "Provides: $gen = $genversion-$genrelease"; fi
    subst_placeholders "$work/deps"
    printf '%s\n' "%description -n $gen"
    if [ -n "$legacyversion" ]; then
      printf '%s\n\n' "This rpm was re-packaged from $name-$version-$release"
    fi
    sed 's/%/%%/g' "$work/description"; printf '\n'
    printf '%s\n' "%install"
    printf '%s\n' "mkdir -p %{buildroot} && cp -a $work/buildroot/. %{buildroot}/"
    subst_placeholders "$work/scriptlets"
    printf '%s\n' "%files -n $gen -f $work/files.list"
    cat "$work/changelog.spec"
  } > "$work/gen.spec"
  rpmbuild -bb --target "$tarch" --define "_topdir $topdir" --define "_buildrootdir $work/buildrootdir" --define "_sourcedir $work/sources" "$work/gen.spec" || exit 1
  rm -rf "$work"; trap - EXIT
done
"#;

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
    debuginfo: bool,
) -> Result<(), BackendError> {
    let confs = read_confs(sources, recipe)?;
    if confs
        .iter()
        .all(|(_, conf)| conf.named.is_empty() && conf.unrecognised.is_empty())
    {
        return Ok(());
    }
    let naming: Vec<&Named> = confs
        .iter()
        .flat_map(|(_, conf)| conf.named.iter())
        .collect();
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
             baselibs generation cannot be verified; refusing"
        ))
    };
    let source = std::fs::read_to_string(&path).map_err(|error| unverifiable(error.to_string()))?;
    let summary = parse_spec(&source).map_err(|error| unverifiable(error.to_string()))?;
    validate_baselibs_internal(sources, recipe, &summary, arch, debuginfo)
}

/// The `baselibs.conf` stock reads at the sources root, plus
/// one beside the recipe when the recipe sits in a
/// subdirectory, as separate configs: a naming config in
/// either place is acted on, never silently dropped because
/// the other location was checked, and neither location's
/// `block!` lines or target declarations leak into the other.
/// Empty when neither exists. A config that exists but is not
/// a readable regular UTF-8 file refuses naming it. Each
/// config carries its source-tree-relative path, the form
/// declaration inputs use.
fn read_confs(sources: &Path, recipe: &Path) -> Result<Vec<(PathBuf, BaselibsConf)>, BackendError> {
    let mut dirs = vec![PathBuf::new()];
    if let Some(parent) = recipe.parent() {
        let beside = recipe_dir_relative(sources, parent)?;
        if !beside.as_os_str().is_empty() {
            dirs.push(beside);
        }
    }
    let mut confs = Vec::new();
    for dir in dirs {
        let relative = dir.join("baselibs.conf");
        let conf = sources.join(&relative);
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
        confs.push((relative, parse_conf(&text)));
    }
    Ok(confs)
}

/// The recipe's directory in source-tree-relative,
/// component-clean form, as declared Source inputs carry:
/// `./sub/demo.spec`, `sub/../sub/demo.spec`, and an
/// absolute recipe inside the sources all consume the same
/// beside-recipe config as `sub/demo.spec`, never a second
/// spelling of it and never a cleaned absolute parent
/// nested under the sources. A recipe directory outside
/// the sources refuses instead of silently reading configs
/// under a reduced spelling. Both sides resolve through
/// the shared physical-path resolution, so a symlinked
/// recipe directory is judged by where it points, `..`
/// applies to the link target rather than the lexical
/// parent, a dangling link names its target location, and
/// a nonexistent tail inside the sources stays inside:
/// no lexical fallback ever consumes a coincident config
/// or drops the beside-recipe location.
fn recipe_dir_relative(sources: &Path, parent: &Path) -> Result<PathBuf, BackendError> {
    let outside = || {
        BackendError::Unsupported(
            "recipe resolves outside the source tree; baselibs generation cannot be verified; refusing"
                .into(),
        )
    };
    let joined = if parent.is_absolute() {
        parent.to_owned()
    } else {
        sources.join(parent)
    };
    let sources_physical = buildcrab_core::physical_path(sources).map_err(|error| {
        BackendError::Unsupported(format!(
            "cannot resolve source tree: {error}; baselibs generation cannot be verified; refusing"
        ))
    })?;
    let parent_physical = buildcrab_core::physical_path(&joined).map_err(|error| {
        BackendError::Unsupported(format!(
            "cannot resolve recipe directory: {error}; baselibs generation cannot be verified; refusing"
        ))
    })?;
    parent_physical
        .strip_prefix(&sources_physical)
        .map(Path::to_owned)
        .map_err(|_| outside())
}

/// The shaping evaluation for one generated package: the
/// generated name, placement state, encoded filter rules,
/// and dependency/scriptlet directives with planning-known
/// substitutions applied.
struct EvaluatedShaping {
    generated: String,
    prefix: String,
    configdir: String,
    legacy_version: String,
    rules: Vec<String>,
    directives: Vec<Directive>,
}

/// Evaluate the shaping lines for `package` generating for
/// one target as stock `mkbaselibs` evaluates the local
/// config after the global one: placement directives set
/// state wherever they sit, `targetname` applies before
/// any package section or in the matching section, filter
/// lines apply only in the matching section, and
/// dependency, scriptlet, and `autoreqprov` lines apply
/// in the matching section or before any section (the
/// pre-section carry is a deliberate divergence from
/// stock's silent drop). A shaping line in a regex
/// package section
/// that could apply refuses, as regex matching is not
/// modelled. A line outside the modelled bound refuses
/// naming it.
fn evaluate_shaping(
    conf: &BaselibsConf,
    package: &str,
    arch: &str,
    target_arch: &str,
    target_type: &str,
) -> Result<EvaluatedShaping, BackendError> {
    let refuse = |line: &str| {
        BackendError::Unsupported(format!(
            "baselibs.conf carries a generation-shaping line ({line:?}) for {package}; baselibs generation is not supported for it; refusing"
        ))
    };
    // Stock global config state the local config starts
    // from: no prefix, the target type's extension, the
    // baselibs bin configdir, `<name>-<targettype>`.
    let mut prefix = String::new();
    let mut extension = if target_type == "32bit" { "32" } else { "64" }.to_owned();
    let mut configdir = format!("/usr/lib/baselibs-{target_type}/bin");
    let mut targetname = format!("{package}-{target_type}");
    let mut legacy_version = String::new();
    let mut baselib_rules: Vec<String> = Vec::new();
    let mut config_rules: Vec<String> = Vec::new();
    let mut directives: Vec<Directive> = Vec::new();
    enum Event<'a> {
        Directive(&'a Directive),
        Shaping(&'a ShapingLine),
    }
    let mut events: Vec<(usize, Event<'_>)> = conf
        .directives
        .iter()
        .map(|directive| (directive.order, Event::Directive(directive)))
        .chain(
            conf.shaping
                .iter()
                .map(|shaping| (shaping.order, Event::Shaping(shaping))),
        )
        .collect();
    events.sort_by_key(|(order, _)| *order);
    let substitute = |value: &str,
                      regex_seen: bool,
                      line: &str,
                      prefix: &str,
                      extension: &str,
                      configdir: &str|
     -> Result<String, BackendError> {
        if value.contains("<match1>") && regex_seen {
            return Err(refuse(line));
        }
        Ok(value
            .replace("<targettype>", target_type)
            .replace("<targetarch>", target_arch)
            .replace("<name>", package)
            .replace("<prefix>", prefix)
            .replace("<extension>", extension)
            .replace("<configdir>", configdir)
            .replace("<match1>", ""))
    };
    for (_, event) in events {
        match event {
            Event::Directive(directive) => {
                if !directive
                    .section_prefixes
                    .matches(arch, &(target_arch, target_type))
                    || !directive
                        .prefixes
                        .matches(arch, &(target_arch, target_type))
                {
                    continue;
                }
                match &directive.section {
                    BlockedSection::All => {}
                    BlockedSection::Named(name) if name == package => {}
                    BlockedSection::Regex(_) => return Err(refuse(&directive.line)),
                    _ => continue,
                }
                let mut directive = directive.clone();
                directive.value = substitute(
                    &directive.value,
                    directive.regex_seen,
                    &directive.line,
                    &prefix,
                    &extension,
                    &configdir,
                )?;
                directives.push(directive);
            }
            Event::Shaping(shaping) => {
                if !shaping.prefixes.matches(arch, &(target_arch, target_type)) {
                    continue;
                }
                let placement = matches!(
                    shaping.kind.as_str(),
                    "prefix" | "extension" | "configdir" | "legacyversion"
                );
                if !placement
                    && !shaping
                        .section_prefixes
                        .matches(arch, &(target_arch, target_type))
                {
                    continue;
                }
                let applies = if placement {
                    true
                } else if shaping.kind == "targetname" {
                    match &shaping.section {
                        BlockedSection::All => true,
                        BlockedSection::Named(name) => name == package,
                        BlockedSection::Regex(_) => {
                            return Err(refuse(&shaping.line));
                        }
                        BlockedSection::Inert => false,
                    }
                } else {
                    match &shaping.section {
                        BlockedSection::Named(name) => name == package,
                        BlockedSection::Regex(_) => {
                            return Err(refuse(&shaping.line));
                        }
                        BlockedSection::All | BlockedSection::Inert => false,
                    }
                };
                if !applies {
                    continue;
                }
                let value = substitute(
                    &shaping.value,
                    shaping.regex_seen,
                    &shaping.line,
                    &prefix,
                    &extension,
                    &configdir,
                )?;
                let value = value.trim();
                match shaping.kind.as_str() {
                    "prefix" => {
                        if !is_canonical_absolute_path(value) {
                            return Err(refuse(&shaping.line));
                        }
                        prefix = value.to_owned();
                    }
                    "extension" => {
                        if value.is_empty()
                            || !value.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_' | '.')
                            })
                        {
                            return Err(refuse(&shaping.line));
                        }
                        extension = value.to_owned();
                    }
                    "configdir" => {
                        if !is_canonical_absolute_path(value) {
                            return Err(refuse(&shaping.line));
                        }
                        configdir = value.to_owned();
                    }
                    "legacyversion" => {
                        if value.is_empty()
                            || !value.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~')
                            })
                        {
                            return Err(refuse(&shaping.line));
                        }
                        legacy_version = value.to_owned();
                    }
                    "targetname" => {
                        if !value
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_alphanumeric())
                            || !value.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_' | '.')
                            })
                        {
                            return Err(refuse(&shaping.line));
                        }
                        targetname = value.to_owned();
                    }
                    "baselib" => baselib_rules.push(encode_baselib_rule(value, &shaping.line)?),
                    "config" => config_rules.push(encode_config_rule(value, &shaping.line)?),
                    _ => return Err(refuse(&shaping.line)),
                }
            }
        }
    }
    // Stock phase order: every baselib rule applies before
    // every config rule, whatever the config interleaving.
    let mut rules = baselib_rules;
    rules.extend(config_rules);
    Ok(EvaluatedShaping {
        generated: targetname,
        prefix,
        configdir,
        legacy_version,
        rules,
        directives,
    })
}

/// The inner text of a `"..."` quoted directive value, or
/// `None` for any other shape: stock dies on an unquoted
/// dependency or scriptlet rule.
fn unquote(value: &str) -> Option<&str> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') {
        return None;
    }
    Some(inner)
}

/// An absolute, canonical, spec-safe path: no empty, dot,
/// or parent component, no trailing slash, and only the
/// characters a generated spec path carries unquoted.
fn is_canonical_absolute_path(value: &str) -> bool {
    value.len() > 1
        && value.starts_with('/')
        && !value.ends_with('/')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '+' | '~' | '-'))
        && value
            .split('/')
            .skip(1)
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

/// One `baselib` filter rule encoded for the generation
/// script, or a refusal naming the line: `+regex`,
/// `-regex`, a move rule (`+regex -> dest` with capture
/// substitution, or `+path -> dest` literal), and a quoted
/// symlink rule (`"linkpath -> target"`).
fn encode_baselib_rule(value: &str, line: &str) -> Result<String, BackendError> {
    let refuse = || {
        BackendError::Unsupported(format!(
            "baselibs.conf carries a generation-shaping line ({line:?}); baselibs generation is not supported for it; refusing"
        ))
    };
    if value.contains('\t') {
        return Err(refuse());
    }
    if let Some(rule) = value.strip_prefix('+') {
        if let Some((source, dest)) = rule.split_once("->") {
            let (source, dest) = (source.trim_end(), dest.trim_start());
            if dest
                .chars()
                .zip(dest.chars().skip(1))
                .any(|(c, next)| c == '$' && ('1'..='9').contains(&next))
            {
                // Capture substitution: the regex must be
                // anchored, so the script's `sed` replacement
                // covers the whole path exactly as stock's
                // match does, and every `$n` names a capture.
                if !source.starts_with('^') || !source.ends_with('$') {
                    return Err(refuse());
                }
                let translated = translate_regex(source, line)?;
                let mut sed_dest = String::new();
                let mut chars = dest.chars();
                while let Some(c) = chars.next() {
                    if c == '$' {
                        let Some(digit) = chars.next().filter(|d| ('1'..='9').contains(d)) else {
                            return Err(refuse());
                        };
                        let capture = digit as usize - '0' as usize;
                        let Some(group) = translated
                            .capture_map
                            .get(capture - 1)
                            .filter(|group| **group <= 9)
                        else {
                            return Err(refuse());
                        };
                        sed_dest.push('\\');
                        sed_dest.push_str(&group.to_string());
                    } else {
                        sed_dest.push(c);
                    }
                }
                if !is_canonical_absolute_path(
                    &dest.replace(|c: char| c == '$' || c.is_ascii_digit(), "x"),
                ) {
                    return Err(refuse());
                }
                return Ok(format!("rule-baselib-move\t{}\t{sed_dest}", translated.ere));
            }
            if !is_canonical_absolute_path(source) || !is_canonical_absolute_path(dest) {
                return Err(refuse());
            }
            return Ok(format!("rule-baselib-move-literal\t{source}\t{dest}"));
        }
        let translated = translate_regex(rule, line)?;
        return Ok(format!("rule-baselib-add\t{}", translated.ere));
    }
    if let Some(rule) = value.strip_prefix('-') {
        let translated = translate_regex(rule, line)?;
        return Ok(format!("rule-baselib-remove\t{}", translated.ere));
    }
    if let Some(inner) = unquote(value) {
        let Some((linkpath, target)) = inner.split_once("->") else {
            return Err(refuse());
        };
        let (linkpath, target) = (linkpath.trim_end(), target.trim_start());
        if !is_canonical_absolute_path(linkpath)
            || target.is_empty()
            || target.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(c, '%' | '|' | '*' | '?' | '[' | ']' | '{' | '}' | '\\')
            })
        {
            return Err(refuse());
        }
        return Ok(format!("rule-baselib-symlink\t{linkpath}\t{target}"));
    }
    Err(refuse())
}

/// One `config` filter rule encoded for the generation
/// script: `+regex` selects relocated config payload,
/// `-regex` deselects it; any other shape is the bad
/// config rule stock dies on.
fn encode_config_rule(value: &str, line: &str) -> Result<String, BackendError> {
    if value.contains('\t') {
        return Err(BackendError::Unsupported(format!(
            "baselibs.conf carries a generation-shaping line ({line:?}); baselibs generation is not supported for it; refusing"
        )));
    }
    if let Some(rule) = value.strip_prefix('+') {
        let translated = translate_regex(rule, line)?;
        return Ok(format!("rule-config-add\t{}", translated.ere));
    }
    if let Some(rule) = value.strip_prefix('-') {
        let translated = translate_regex(rule, line)?;
        return Ok(format!("rule-config-remove\t{}", translated.ere));
    }
    Err(BackendError::Unsupported(format!(
        "baselibs.conf carries a generation-shaping line ({line:?}); baselibs generation is not supported for it; refusing"
    )))
}

/// A stock regex translated to the ERE the generation
/// script's `grep`/`sed` judge, with the capture map from
/// stock capture numbers to ERE group numbers (a
/// non-capturing group still captures in ERE).
struct TranslatedRegex {
    ere: String,
    capture_map: Vec<usize>,
}

/// Translate a `baselibs.conf` regex to ERE, fail-closed:
/// literals, `.`, anchors at the pattern edges, character
/// classes, capturing and non-capturing groups,
/// alternation, greedy quantifiers, and the `\d`/`\w`/`\s`
/// classes (and negations) are modelled; lookaround,
/// backreferences, non-greedy or possessive quantifiers,
/// and every other escape refuse naming the line instead
/// of being judged by a different regex dialect silently.
fn translate_regex(pattern: &str, line: &str) -> Result<TranslatedRegex, BackendError> {
    let refuse = || {
        BackendError::Unsupported(format!(
            "baselibs.conf carries a regex outside the modelled bound ({line:?}); baselibs generation is not supported for it; refusing"
        ))
    };
    if pattern.is_empty() || pattern.len() > 512 {
        return Err(refuse());
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut ere = String::new();
    let mut capture_map: Vec<usize> = Vec::new();
    let mut groups = 0usize;
    let mut depth = 0usize;
    // What the previous token was, for quantifier and
    // alternation shape: 0 start/open/alternation, 1 atom,
    // 2 quantifier, 3 anchor.
    let mut prev = 0u8;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                let Some(&next) = chars.get(i + 1) else {
                    return Err(refuse());
                };
                match next {
                    'd' => ere.push_str("[0-9]"),
                    'D' => ere.push_str("[^0-9]"),
                    'w' => ere.push_str("[A-Za-z0-9_]"),
                    'W' => ere.push_str("[^A-Za-z0-9_]"),
                    // Delimiter-safe: the serialized rule is
                    // tab-delimited, so a literal tab in the
                    // ERE would split it into value/dest.
                    's' => ere.push_str("[[:blank:]]"),
                    'S' => ere.push_str("[^[:blank:]]"),
                    '+' | '?' | '(' | ')' | '|' | '{' | '}' | '*' | '$' | '.' => {
                        ere.push_str(&format!("[{next}]"));
                    }
                    '[' => ere.push_str("[[]"),
                    ']' => ere.push_str("[]]"),
                    // A literal caret has no exact ERE class
                    // form ([\^] also matches a backslash),
                    // so it refuses instead of widening.
                    '^' => return Err(refuse()),
                    '\\' => ere.push_str("[\\\\]"),
                    c if c.is_ascii_punctuation() => ere.push(c),
                    _ => return Err(refuse()),
                }
                prev = 1;
                i += 2;
            }
            '[' => {
                // Character class, carried verbatim: stock
                // and ERE classes agree on ranges, negation,
                // a leading `]` literal, and POSIX classes;
                // a backslash inside one does not, and
                // refuses.
                let start = i;
                i += 1;
                if chars.get(i) == Some(&'^') {
                    i += 1;
                }
                if chars.get(i) == Some(&']') {
                    i += 1;
                }
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '\\' => return Err(refuse()),
                        ']' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        '[' if chars.get(i + 1) == Some(&':') => {
                            // Search after the opening `[:`:
                            // in `[[:]]` the first `: ]` is
                            // the opener itself, and slicing
                            // the name from it would panic.
                            let rest: String = chars[i..].iter().collect();
                            let Some(end) = rest[2..].find(":]").map(|at| at + 2) else {
                                return Err(refuse());
                            };
                            let name = &rest[2..end];
                            if !matches!(
                                name,
                                "alnum"
                                    | "alpha"
                                    | "blank"
                                    | "cntrl"
                                    | "digit"
                                    | "graph"
                                    | "lower"
                                    | "print"
                                    | "punct"
                                    | "space"
                                    | "upper"
                                    | "xdigit"
                            ) {
                                return Err(refuse());
                            }
                            i += end + 2;
                        }
                        _ => i += 1,
                    }
                }
                if !closed || i - start <= 2 {
                    return Err(refuse());
                }
                ere.extend(&chars[start..i]);
                prev = 1;
            }
            '(' => {
                if chars.get(i + 1) == Some(&'?') {
                    if chars.get(i + 2) != Some(&':') {
                        return Err(refuse());
                    }
                    i += 3;
                } else {
                    capture_map.push(groups + 1);
                    i += 1;
                }
                groups += 1;
                depth += 1;
                ere.push('(');
                prev = 0;
            }
            ')' => {
                if depth == 0 {
                    return Err(refuse());
                }
                depth -= 1;
                ere.push(')');
                prev = 1;
                i += 1;
            }
            '|' => {
                if prev == 0 {
                    return Err(refuse());
                }
                ere.push('|');
                prev = 0;
                i += 1;
            }
            '*' | '+' | '?' => {
                if prev != 1 {
                    return Err(refuse());
                }
                if matches!(chars.get(i + 1), Some('?' | '+')) {
                    return Err(refuse());
                }
                ere.push(c);
                prev = 2;
                i += 1;
            }
            '{' => {
                // A valid interval quantifies; any other
                // `{` is the literal stock reads.
                let rest: String = chars[i..].iter().collect();
                let interval = rest.find('}').map(|end| &rest[1..end]).filter(|inner| {
                    let (low, high) = match inner.split_once(',') {
                        Some((low, high)) => (low, Some(high)),
                        None => (*inner, None),
                    };
                    !low.is_empty()
                        && low.chars().all(|c| c.is_ascii_digit())
                        && high.is_none_or(|high| {
                            high.is_empty() || high.chars().all(|c| c.is_ascii_digit())
                        })
                });
                match interval {
                    Some(inner) => {
                        if prev != 1 {
                            return Err(refuse());
                        }
                        let (low, high) = match inner.split_once(',') {
                            Some((low, high)) => (low, Some(high)),
                            None => (inner, None),
                        };
                        let low: u32 = low.parse().map_err(|_| refuse())?;
                        if low > 1000 {
                            return Err(refuse());
                        }
                        if let Some(high) = high.filter(|high| !high.is_empty()) {
                            let high: u32 = high.parse().map_err(|_| refuse())?;
                            if high < low || high > 1000 {
                                return Err(refuse());
                            }
                        }
                        let end = rest.find('}').unwrap();
                        if matches!(chars.get(i + end + 1), Some('?' | '+')) {
                            return Err(refuse());
                        }
                        ere.push_str(&rest[..=end]);
                        prev = 2;
                        i += end + 1;
                    }
                    None => {
                        ere.push_str("[{]");
                        prev = 1;
                        i += 1;
                    }
                }
            }
            '^' => {
                if i != 0 && !matches!(chars.get(i - 1), Some('(' | '|')) {
                    return Err(refuse());
                }
                ere.push('^');
                prev = 3;
                i += 1;
            }
            '$' => {
                if i + 1 != chars.len() && !matches!(chars.get(i + 1), Some(')' | '|')) {
                    return Err(refuse());
                }
                ere.push('$');
                prev = 3;
                i += 1;
            }
            c if c.is_control() => return Err(refuse()),
            c => {
                ere.push(c);
                prev = 1;
                i += 1;
            }
        }
    }
    if depth != 0 || prev == 0 {
        return Err(refuse());
    }
    Ok(TranslatedRegex { ere, capture_map })
}

/// Placement directives and filter rules shape the
/// generated package but never decide whether generation
/// happens for a named package: inert when generation
/// creates nothing or their prefixes narrow them away
/// from the generation target, applied by
/// `evaluate_shaping` when they would shape a produced
/// package. Dependency, scriptlet, and `autoreqprov`
/// directives are modelled (`resolve_directives`).
/// Anything else outside the naming grammar is
/// unrecognised and refuses where naming could apply,
/// rather than being read as inert by guesswork.
const SHAPING_DIRECTIVES: &[&str] = &[
    "extension",
    "prefix",
    "configdir",
    "targetname",
    "legacyversion",
    "baselib",
    "config",
];

/// Dependency directives in stock rendering order, with
/// `suggests` where stock collects it: stock never prints
/// the suggests list, so carrying it is a deliberate
/// divergence from that silent drop.
const DEPENDENCY_DIRECTIVES: &[(&str, &str)] = &[
    ("provides", "Provides"),
    ("prereq", "Prereq"),
    ("requires", "Requires"),
    ("recommends", "Recommends"),
    ("supplements", "Supplements"),
    ("suggests", "Suggests"),
    ("obsoletes", "Obsoletes"),
    ("conflicts", "Conflicts"),
];

/// Scriptlet directives, normalised to the spec section
/// each renders as. Stock pushes `postun` onto the preun
/// list; landing it in `%postun` is a deliberate divergence
/// from that silent misplacement.
const SCRIPTLET_DIRECTIVES: &[(&str, &str)] = &[
    ("pre", "pre"),
    ("prein", "pre"),
    ("post", "post"),
    ("postin", "post"),
    ("preun", "preun"),
    ("postun", "postun"),
];

fn directive_refusal(line: &str, detail: &str) -> BackendError {
    BackendError::Unsupported(format!(
        "baselibs.conf directive ({line:?}) {detail}; baselibs generation is not supported for it; refusing"
    ))
}

/// Substitute the placeholders planning knows (`<name>`,
/// `<targettype>`, `<targetarch>`); placement and
/// regex-match placeholders were resolved in file order
/// by `evaluate_shaping`. `<version>`/`<release>`/`<evr>`
/// stay for the generation script, which substitutes the
/// built package's exact values.
fn substitute_known(
    value: &str,
    package: &str,
    target_arch: &str,
    target_type: &str,
    _line: &str,
) -> Result<String, BackendError> {
    Ok(value
        .replace("<targettype>", target_type)
        .replace("<targetarch>", target_arch)
        .replace("<name>", package))
}

/// A literal version/release the summary carries, for
/// judging a `-regex` removal against an accumulated entry
/// carrying `<version>`/`<release>`/`<evr>`: a macro value
/// cannot be judged at planning, so the removal refuses
/// instead of matching a guessed expansion.
fn literal_evr_part<'a>(
    summary: &'a SpecSummary,
    placeholder: &str,
    line: &str,
) -> Result<Option<&'a str>, BackendError> {
    let literal = |value: &'a str| {
        (!value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^')))
        .then_some(value)
    };
    let value =
        match placeholder {
            "<version>" => literal(&summary.version),
            "<release>" => literal(&summary.release),
            "<evr>" => {
                if summary.epoch.as_deref().is_some_and(|epoch| {
                    epoch.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit())
                }) {
                    None
                } else {
                    return Ok(None);
                }
            }
            _ => None,
        };
    match value {
        Some(value) => Ok(Some(value)),
        None => Err(directive_refusal(
            line,
            &format!(
                "removes against a {placeholder} entry and the spec value is not a literal that can be judged at planning"
            ),
        )),
    }
}

/// Resolve `<version>`/`<release>`/`<evr>` in one string
/// from the summary's literal values, for removal matching
/// only; the rendered entry keeps its placeholders for the
/// generation script.
fn resolve_for_match(
    value: &str,
    summary: &SpecSummary,
    line: &str,
) -> Result<String, BackendError> {
    let mut resolved = value.to_owned();
    if resolved.contains("<evr>") {
        literal_evr_part(summary, "<evr>", line)?;
        let version = literal_evr_part(summary, "<version>", line)?.unwrap_or_default();
        let release = literal_evr_part(summary, "<release>", line)?.unwrap_or_default();
        let evr = match &summary.epoch {
            Some(epoch) => format!("{epoch}:{version}-{release}"),
            None => format!("{version}-{release}"),
        };
        resolved = resolved.replace("<evr>", &evr);
    }
    for placeholder in ["<version>", "<release>"] {
        if resolved.contains(placeholder) {
            let part = literal_evr_part(summary, placeholder, line)?.unwrap_or_default();
            resolved = resolved.replace(placeholder, part);
        }
    }
    Ok(resolved)
}

/// One accumulated dependency entry: the string stock
/// accumulates (what a `-regex` removal matches) and the
/// string rendered into the generated spec. They differ
/// only for the global `-devel` requires, where stock
/// requires the version only and the rendered form
/// requires the exact EVR.
struct DependencyEntry {
    stock: String,
    rendered: String,
}

/// Resolve the directives applying to one generated package
/// into its `autoreqprov`, dependency spec lines, and
/// scriptlet spec fragment. Quoted literals accumulate per
/// kind, `-regex` removes accumulated entries of its kind
/// matching the pattern, scriptlets accumulate per section
/// and merge with the ldconfig `%post`/`%postun` pair, and
/// anything outside that grammar refuses naming the line.
fn resolve_directives(
    directives: &[&Directive],
    summary: &SpecSummary,
    package: &str,
    generated: &str,
    target_arch: &str,
    target_type: &str,
    prefix: &str,
) -> Result<(bool, Vec<String>, Vec<String>), BackendError> {
    let mut autoreqprov = true;
    let mut dependencies: Vec<(&str, Vec<DependencyEntry>)> = DEPENDENCY_DIRECTIVES
        .iter()
        .map(|(kind, _)| (*kind, Vec::new()))
        .collect();
    if package.ends_with("-devel") {
        for (kind, entries) in &mut dependencies {
            if *kind == "requires" {
                entries.push(DependencyEntry {
                    stock: format!("{package} = <version>"),
                    rendered: format!("{package} = <evr>"),
                });
            }
        }
    }
    let mut scriptlets: Vec<(&str, Vec<(String, String)>)> = ["pre", "post", "preun", "postun"]
        .into_iter()
        .map(|kind| (kind, Vec::new()))
        .collect();
    for directive in directives {
        let value = substitute_known(
            &directive.value,
            package,
            target_arch,
            target_type,
            &directive.line,
        )?;
        if directive.kind == "autoreqprov" {
            autoreqprov = match value.trim() {
                "on" | "yes" | "true" | "1" => true,
                "off" | "no" | "false" | "0" => false,
                _ => {
                    return Err(directive_refusal(
                        &directive.line,
                        "carries an autoreqprov value outside on/off",
                    ));
                }
            };
            continue;
        }
        if let Some((_, entries)) = dependencies
            .iter_mut()
            .find(|(kind, _)| *kind == directive.kind)
        {
            if let Some(pattern) = value.strip_prefix('-') {
                if pattern.is_empty()
                    || pattern.contains('%')
                    || pattern.chars().any(char::is_control)
                {
                    return Err(directive_refusal(
                        &directive.line,
                        "carries a removal pattern that is not modelled",
                    ));
                }
                let pattern = resolve_for_match(pattern, summary, &directive.line)?;
                let regex = regex::Regex::new(&pattern).map_err(|_| {
                    directive_refusal(
                        &directive.line,
                        "carries a removal pattern that is not a modelled regex",
                    )
                })?;
                let mut kept = Vec::new();
                for entry in entries.drain(..) {
                    let stock = resolve_for_match(&entry.stock, summary, &directive.line)?;
                    if !regex.is_match(&stock) {
                        kept.push(entry);
                    }
                }
                *entries = kept;
            } else if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                let inner = &value[1..value.len() - 1];
                if inner.is_empty()
                    || !inner
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '('))
                    || !inner.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(
                                c,
                                ' ' | '-'
                                    | '.'
                                    | '_'
                                    | '+'
                                    | '/'
                                    | ':'
                                    | '~'
                                    | '^'
                                    | '('
                                    | ')'
                                    | '<'
                                    | '>'
                                    | '='
                                    | '!'
                                    | '|'
                                    | '&'
                                    | ','
                            )
                    })
                {
                    return Err(directive_refusal(
                        &directive.line,
                        "carries a dependency value that is not modelled",
                    ));
                }
                entries.push(DependencyEntry {
                    stock: inner.to_owned(),
                    rendered: inner.to_owned(),
                });
            } else {
                return Err(directive_refusal(
                    &directive.line,
                    "is neither a quoted literal nor a -regex removal",
                ));
            }
            continue;
        }
        if let Some((_, section)) = SCRIPTLET_DIRECTIVES
            .iter()
            .find(|(kind, _)| *kind == directive.kind)
        {
            if !(value.len() >= 2 && value.starts_with('"') && value.ends_with('"')) {
                return Err(directive_refusal(
                    &directive.line,
                    "is not a quoted scriptlet",
                ));
            }
            let inner = &value[1..value.len() - 1];
            if inner.is_empty() || inner.contains('%') || inner.chars().any(char::is_control) {
                return Err(directive_refusal(
                    &directive.line,
                    "carries a scriptlet value that is not modelled",
                ));
            }
            for (kind, entries) in &mut scriptlets {
                if kind == section {
                    entries.push((inner.to_owned(), directive.line.clone()));
                }
            }
            continue;
        }
        return Err(directive_refusal(&directive.line, "is not modelled"));
    }
    let dependency_lines = dependencies
        .into_iter()
        .flat_map(|(kind, entries)| {
            let tag = DEPENDENCY_DIRECTIVES
                .iter()
                .find(|(directive, _)| *directive == kind)
                .map(|(_, tag)| *tag)
                .unwrap_or(kind);
            entries
                .into_iter()
                .map(move |entry| format!("{tag}: {}", entry.rendered))
        })
        .collect();
    Ok((
        autoreqprov,
        dependency_lines,
        render_scriptlets(&scriptlets, generated, prefix)?,
    ))
}

/// Render the scriptlet fragment: each section's entries in
/// order, with the ldconfig program pair merged into
/// `%post`/`%postun`. A shell-form section runs
/// `/sbin/ldconfig` first, as stock's global post does; a
/// program-form (`-p`) section cannot also run ldconfig,
/// so a non-ldconfig program there refuses naming its
/// directive instead of dropping either.
fn render_scriptlets(
    scriptlets: &[(&str, Vec<(String, String)>)],
    generated: &str,
    prefix: &str,
) -> Result<Vec<String>, BackendError> {
    // With a payload prefix stock runs
    // `/sbin/ldconfig -r <prefix>` in `%post`; the pair
    // divergence carries the same command in `%postun`.
    let ldconfig_command = if prefix.is_empty() {
        "/sbin/ldconfig".to_owned()
    } else {
        format!("/sbin/ldconfig -r {prefix}")
    };
    let mut lines = Vec::new();
    for (kind, entries) in scriptlets {
        let ldconfig = matches!(*kind, "post" | "postun");
        if entries.is_empty() {
            if ldconfig {
                if prefix.is_empty() {
                    lines.push(format!("%{kind} -n {generated} -p /sbin/ldconfig"));
                } else {
                    lines.push(format!("%{kind} -n {generated}"));
                    lines.push(ldconfig_command.clone());
                }
            }
            continue;
        }
        if entries[0].0.starts_with("-p") {
            if entries.len() > 1 {
                return Err(directive_refusal(
                    &entries[0].1,
                    "is a program-form scriptlet with further entries, which is not modelled",
                ));
            }
            let program = entries[0].0.strip_prefix("-p ").ok_or_else(|| {
                directive_refusal(&entries[0].1, "carries a malformed -p program")
            })?;
            if !program.starts_with('/')
                || program.chars().any(|c| {
                    c.is_control() || matches!(c, ';' | '&' | '|' | '$' | '`' | '"' | '\'')
                })
            {
                return Err(directive_refusal(
                    &entries[0].1,
                    "carries a -p program that is not modelled",
                ));
            }
            if ldconfig && entries[0].0 != "-p /sbin/ldconfig" {
                return Err(directive_refusal(
                    &entries[0].1,
                    "is a program-form scriptlet that cannot combine with the ldconfig pair",
                ));
            }
            if ldconfig && !prefix.is_empty() {
                lines.push(format!("%{kind} -n {generated}"));
                lines.push(ldconfig_command.clone());
            } else {
                lines.push(format!("%{kind} -n {generated} {}", entries[0].0));
            }
            continue;
        }
        if let Some(entry) = entries.iter().find(|entry| entry.0.starts_with("-p")) {
            return Err(directive_refusal(
                &entry.1,
                "is a program-form scriptlet after shell entries, which is not modelled",
            ));
        }
        lines.push(format!("%{kind} -n {generated}"));
        if ldconfig {
            lines.push(ldconfig_command.clone());
        }
        lines.extend(entries.iter().map(|entry| entry.0.clone()));
    }
    Ok(lines)
}

/// The remainder of a config line after `words`
/// whitespace-separated words, trimmed: a directive value
/// with its internal spacing preserved.
fn line_remainder(line: &str, words: usize) -> &str {
    let mut rest = line;
    for _ in 0..words {
        rest = rest.trim_start();
        rest = rest
            .split_once(char::is_whitespace)
            .map(|(_, remainder)| remainder)
            .unwrap_or("");
    }
    rest.trim_start()
}

fn parse_conf(text: &str) -> BaselibsConf {
    let mut conf = BaselibsConf::default();
    // The package section a `block!` line sits in: the last
    // naming line seen, as stock tracks the current package.
    let mut section = BlockedSection::All;
    let mut section_prefixes = Prefixes::default();
    let mut order = 0usize;
    let mut regex_seen = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // A bare line starting `+`, `-`, or `"` is a
        // baselib filter rule in stock, never a package
        // name: a package so named needs the `package`
        // form.
        if line.starts_with(['+', '-', '"']) {
            conf.shaping.push(ShapingLine {
                section: section.clone(),
                section_prefixes: section_prefixes.clone(),
                prefixes: Prefixes::default(),
                kind: "baselib".to_owned(),
                value: line.to_owned(),
                line: line.to_owned(),
                order,
                regex_seen,
            });
            order += 1;
            continue;
        }
        if is_package_name(line) {
            section = BlockedSection::Named(line.to_owned());
            section_prefixes = Prefixes::default();
            conf.named.push(Named {
                name: line.to_owned(),
                prefixes: Prefixes::default(),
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
        let mut prefixes = Prefixes::default();
        let mut unmodelled_prefix = false;
        for kind in ["arch", "targettype", "targetarch"] {
            if tokens.len() >= 2 && tokens[0] == kind {
                if tokens[1].contains('<') {
                    unmodelled_prefix = true;
                    break;
                }
                let value = Some(tokens[1].to_owned());
                match kind {
                    "arch" => prefixes.arch = value,
                    "targettype" => prefixes.targettype = value,
                    _ => prefixes.targetarch = value,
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
        } else if tokens.len() == 1
            && is_package_name(tokens[0])
            && !tokens[0].starts_with(['+', '-', '"'])
        {
            Some(tokens[0])
        } else {
            None
        };
        if let Some(name) = name {
            section = BlockedSection::Named(name.to_owned());
            section_prefixes = prefixes.clone();
            let named = Named {
                name: name.to_owned(),
                prefixes,
            };
            if !conf.named.contains(&named) {
                conf.named.push(named);
            }
            continue;
        }
        if tokens == ["block!"] {
            conf.blocked.push(Blocked {
                name: section.clone(),
                prefixes,
            });
            continue;
        }
        // A dotted package name is outside the charset stock
        // collects rpm names in (the dot form is the deb
        // variant), so naming it generates nothing in either
        // the `package <name>` or the bare form stock rewrites
        // to it; its section is inert.
        if (tokens.len() == 2 && tokens[0] == "package" && is_dotted_package_name(tokens[1]))
            || (tokens.len() == 1
                && is_dotted_package_name(tokens[0])
                && !tokens[0].starts_with(['+', '-', '"']))
        {
            section = BlockedSection::Inert;
            section_prefixes = prefixes;
            continue;
        }
        // A regex package section (`package /.../`) names no
        // package by itself in stock — the named-package gate
        // collects literal names only — so it arms no naming
        // here; a `block!` inside it is judged in
        // `conf_generation`, where the generation targets it
        // could block are known.
        if tokens.len() == 2
            && tokens[0] == "package"
            && tokens[1].starts_with('/')
            && tokens[1].ends_with('/')
            && tokens[1].len() > 2
        {
            section = BlockedSection::Regex(tokens[1].to_owned());
            section_prefixes = prefixes;
            regex_seen = true;
            continue;
        }
        // Dependency, scriptlet, and `autoreqprov`
        // directives never decide whether generation
        // happens; they are recorded with their section and
        // prefixes and resolved per generated package. The
        // value is the raw remainder after the directive
        // word, spacing inside quotes preserved.
        if tokens.len() >= 2
            && (DEPENDENCY_DIRECTIVES
                .iter()
                .any(|(kind, _)| *kind == tokens[0])
                || SCRIPTLET_DIRECTIVES
                    .iter()
                    .any(|(kind, _)| *kind == tokens[0])
                || tokens[0] == "autoreqprov")
        {
            conf.directives.push(Directive {
                section: section.clone(),
                section_prefixes: section_prefixes.clone(),
                value: line_remainder(line, prefixes.words() + 1).to_owned(),
                prefixes,
                kind: tokens[0].to_owned(),
                line: line.to_owned(),
                order,
                regex_seen,
            });
            order += 1;
            continue;
        }
        // Filter rules and placement directives never decide
        // whether generation happens (see
        // `SHAPING_DIRECTIVES`); they are recorded with their
        // section and prefixes and evaluated per generated
        // package.
        if tokens.first().is_some_and(|first| {
            first.starts_with(['+', '-', '"'])
                || (tokens.len() >= 2 && SHAPING_DIRECTIVES.contains(first))
        }) {
            let (kind, value) = if SHAPING_DIRECTIVES.contains(&tokens[0]) {
                (
                    tokens[0].to_owned(),
                    line_remainder(line, prefixes.words() + 1).to_owned(),
                )
            } else {
                (
                    "baselib".to_owned(),
                    line_remainder(line, prefixes.words()).to_owned(),
                )
            };
            conf.shaping.push(ShapingLine {
                section: section.clone(),
                section_prefixes: section_prefixes.clone(),
                prefixes,
                kind,
                value,
                line: line.to_owned(),
                order,
                regex_seen,
            });
            order += 1;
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

    /// The generation-script end-to-end tests build an
    /// x86_64 fixture package with the host rpmbuild;
    /// a host whose rpmbuild has no x86_64 target
    /// (arm64 macOS) skips them like a missing tool.
    fn host_rpmbuild_builds_x86_64() -> bool {
        let Ok(output) = std::process::Command::new("rpmbuild")
            .arg("--showrc")
            .output()
        else {
            return false;
        };
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("compatible build archs:"))
            .is_some_and(|archs| archs.split_whitespace().any(|arch| arch == "x86_64"))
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
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn naming_conf_generates_modelled_packages() {
        // Modelled naming generates the target package: i586
        // maps to x86_64:32bit and ia64:x86 in the global
        // union, narrowed by whichever prefixes apply. A block
        // in another section, or narrowed away from the
        // applicable target, suppresses nothing.
        for (conf, generated, target_arch) in [
            ("targettype 32bit demo\n", "demo-32bit", "x86_64"),
            (
                "targettype 32bit package demo-devel\n",
                "demo-devel-32bit",
                "x86_64",
            ),
            (
                "arch i586 targettype 32bit package demo\n",
                "demo-32bit",
                "x86_64",
            ),
            (
                "targettype 32bit package demo-devel\n",
                "demo-devel-32bit",
                "x86_64",
            ),
            ("targetarch x86_64 package demo\n", "demo-32bit", "x86_64"),
            (
                "arch i586 targettype 32bit targetarch x86_64 package demo\n",
                "demo-32bit",
                "x86_64",
            ),
            // Bare names behind prefixes name exactly as the
            // `package` form does.
            ("arch i586 targettype 32bit demo\n", "demo-32bit", "x86_64"),
            ("targettype 32bit demo\n", "demo-32bit", "x86_64"),
            ("targetarch x86_64 demo\n", "demo-32bit", "x86_64"),
            (
                "arch i586 targettype 32bit demo-devel\n",
                "demo-devel-32bit",
                "x86_64",
            ),
            (
                "package other\nblock!\ntargettype 32bit package demo\n",
                "demo-32bit",
                "x86_64",
            ),
            (
                "targettype 32bit package demo\ntargettype 64bit block!\n",
                "demo-32bit",
                "x86_64",
            ),
            (
                "targettype 32bit package demo\narch ppc block!\n",
                "demo-32bit",
                "x86_64",
            ),
            (" targettype 32bit demo \n", "demo-32bit", "x86_64"),
            ("targettype 32bit package demo\n", "demo-32bit", "x86_64"),
            (
                "arch i586 targettype 32bit package\tdemo-devel\n",
                "demo-devel-32bit",
                "x86_64",
            ),
            (
                "arch ppc block!\ntargettype 32bit package demo\n",
                "demo-32bit",
                "x86_64",
            ),
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let packages =
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            assert!(
                packages.iter().any(|package| {
                    package.generated == generated && package.target_arch == target_arch
                }),
                "{conf:?}: {packages:?}"
            );
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn regex_block_refuses_where_it_could_block_generation() {
        // Stock matches a regex package section against the
        // built package, so a `block!` there can suppress
        // generation a literal naming line would otherwise
        // produce. Which literal packages a regex matches is
        // not modelled, so a regex block whose prefixes match
        // a generation target refuses instead of generating
        // past it.
        for conf in [
            "targettype 32bit demo\npackage /demo/\nblock!\n",
            "package /demo/\nblock!\ntargettype 32bit demo\n",
            "targettype 32bit demo\npackage /demo.*/\ntargettype 32bit block!\n",
            "targettype 32bit demo\npackage /demo/\narch i586 block!\n",
            "targettype 32bit demo\npackage /demo/\ntargetarch x86_64 block!\n",
            "targettype 32bit demo-devel\npackage /demo/\nblock!\n",
            // Prefixes on the regex section line itself are
            // not modelled either: the block still refuses.
            "targettype 32bit demo\ntargettype 64bit package /demo/\nblock!\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error = match baselibs_generation(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "i586",
                false,
            ) {
                Ok(packages) => panic!("{conf:?}: generated {packages:?}"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("regex") && error.to_string().contains("block!"),
                "{conf:?}: {error}"
            );
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .unwrap_err();
        }
        // A regex block narrowed away from the generation
        // target suppresses nothing in stock, and a regex
        // block with no literal naming generates nothing:
        // both stay accepted.
        for conf in [
            "targettype 32bit demo\npackage /demo/\ntargettype 64bit block!\n",
            "targettype 32bit demo\npackage /demo/\narch ppc block!\n",
            "targettype 32bit demo\npackage /demo/\ntargetarch ia64 block!\n",
            // A regex block matching only a target a literal
            // block already suppresses blocks nothing more.
            "demo\ntargettype x86 block!\npackage /demo/\ntargettype x86 block!\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let packages =
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            assert_eq!(packages.len(), 1, "{conf:?}: {packages:?}");
            assert_eq!(packages[0].generated, "demo-32bit");
        }
        for conf in [
            "package /demo/\nblock!\n",
            "package /demo/\nblock!\nother\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let packages =
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            assert!(packages.is_empty(), "{conf:?}: {packages:?}");
        }
    }

    #[test]
    fn unmodelled_naming_refuses_naming_the_package() {
        for conf in [
            // Debuginfo/debugsource variants are outside the
            // modelled core.
            "package demo-debuginfo\n",
            "package demo-devel-debuginfo\n",
            "package demo-debugsource\n",
            // Unnarrowed naming matching several targets,
            // and the x86
            // target type, are outside the modelled core.
            "demo\n",
            "arch i586 package demo\n",
            "targettype x86 package demo\n",
            "targetarch ia64 package demo\n",
            // Lines outside the modelled grammar refuse where
            // naming could apply instead of reading as inert.
            "foo package demo\n",
            "targettype 32bit arch i586 package demo\n",
            // Prefixes strip once each in stock order (arch,
            // targettype, targetarch): a repeated or out-of-order
            // prefix is a line outside the modelled grammar, not
            // a last-value-wins narrowing.
            "targetarch x86_64 arch i586 package demo\n",
            "arch i586 arch ppc package demo\n",
            "arch ppc arch i586 package demo\n",
            "targettype 32bit targettype 64bit package demo\n",
            "package demo\narch ppc arch i586 block!\n",
            "targettype <targettype> package demo\n",
            "targetarch <targetarch> package demo\n",
            "package demo extra\n",
            "package demo\nfoo bar\n",
            // Generation-shaping lines outside the modelled
            // bound refuse instead of generating unshaped: a
            // relative prefix, a bad targetname, a lookahead
            // filter regex, an unanchored move rule, a quoted
            // config rule, and an unquoted metadata directive.
            "targettype 32bit package demo\nprefix relative/path\n",
            "targettype 32bit package demo\ntargetname -bad\n",
            "targettype 32bit package demo\n+^/usr/lib/(?=lib).*\\.so$\n",
            // A literal-caret escape has no exact ERE form
            // and refuses instead of matching a backslash.
            "targettype 32bit package demo\n+/usr/lib/\\^lib.*\\.so$\n",
            "targettype 32bit package demo\n+/usr/lib/(.*\\.so) -> /opt/$1\n",
            "targettype 32bit package demo\nconfig \"/usr/bin/demo-config -> /opt/demo-config\"\n",
            "targettype 32bit package demo\nprovides demo-compat\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error = match validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "i586",
                false,
            ) {
                Ok(()) => panic!("{conf:?}: accepted"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("baselibs.conf"),
                "{conf:?}: {error}"
            );
            assert!(
                validate_baselibs_internal_recipe(
                    dir.path(),
                    Path::new("demo.spec"),
                    "i586",
                    false
                )
                .is_err(),
                "{conf:?}"
            );
        }
    }

    #[test]
    fn conf_dependency_and_scriptlet_directives_generate() {
        // Dependency, scriptlet, and autoreqprov directives
        // in a named section shape the generated package as
        // stock shapes it after the global config, and a
        // line before any section carries to every generated
        // package (the deliberate divergence from stock's
        // silent drop): quoted
        // literals accumulate per kind, a `-regex` removal
        // drops accumulated entries of its kind (the global
        // `-devel` requires included), prefixes narrow a
        // directive away from the generation target, and
        // `<name>`/`<targettype>` substitute at planning
        // while `<version>`/`<evr>` stay for generation in
        // dependency and scriptlet lines alike; the
        // `prein`/`postin` aliases land in `%pre`/`%post`.
        // `suggests` carries, `postun` lands in `%postun`,
        // and a pre-section directive carries, the three
        // deliberate divergences from stock's silent drops.
        let conf = "requires \"all-pkg\"\n\
                    targettype 32bit package demo\n\
                    provides \"demo-compat = <evr>\"\n\
                    provides \"<name>-<targettype> = <version>\"\n\
                    requires \"glibc-32bit\"\n\
                    requires -glibc\n\
                    targettype 64bit requires \"wrong-target\"\n\
                    targettype 64bit extension 64\n\
                    prereq \"pre-pkg\"\n\
                    recommends \"rec-pkg\"\n\
                    supplements \"sup-pkg\"\n\
                    suggests \"sug-pkg\"\n\
                    obsoletes \"old-demo < <version>\"\n\
                    conflicts \"bad-demo\"\n\
                    pre \"echo pre-hello\"\n\
                    prein \"echo prein-<version>\"\n\
                    post \"echo post-hello\"\n\
                    postin \"echo postin-<evr>\"\n\
                    preun \"echo preun-hello\"\n\
                    postun \"echo postun-hello\"\n\
                    autoreqprov off\n\
                    targettype 32bit package demo-devel\n\
                    requires -demo-devel\n";
        let (dir, summary) = fixture(SPEC, Some(conf));
        let packages =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap();
        assert_eq!(packages.len(), 2, "{packages:?}");
        let demo = &packages[0];
        assert_eq!(demo.generated, "demo-32bit");
        assert!(!demo.autoreqprov);
        assert_eq!(
            demo.dependencies,
            [
                "Provides: demo-compat = <evr>",
                "Provides: demo-32bit = <version>",
                "Prereq: pre-pkg",
                "Requires: all-pkg",
                "Recommends: rec-pkg",
                "Supplements: sup-pkg",
                "Suggests: sug-pkg",
                "Obsoletes: old-demo < <version>",
                "Conflicts: bad-demo",
            ]
        );
        assert_eq!(
            demo.scriptlets,
            [
                "%pre -n demo-32bit",
                "echo pre-hello",
                "echo prein-<version>",
                "%post -n demo-32bit",
                "/sbin/ldconfig",
                "echo post-hello",
                "echo postin-<evr>",
                "%preun -n demo-32bit",
                "echo preun-hello",
                "%postun -n demo-32bit",
                "/sbin/ldconfig",
                "echo postun-hello",
            ]
        );
        let devel = &packages[1];
        assert_eq!(devel.generated, "demo-devel-32bit");
        assert!(devel.autoreqprov);
        assert_eq!(devel.dependencies, ["Requires: all-pkg"]);
        assert_eq!(
            devel.scriptlets,
            [
                "%post -n demo-devel-32bit -p /sbin/ldconfig",
                "%postun -n demo-devel-32bit -p /sbin/ldconfig",
            ]
        );
    }

    #[test]
    fn placement_directives_apply_where_stock_sets_them() {
        // Stock sets prefix/extension/configdir/
        // legacyversion unconditionally in parse_config,
        // gated only by the line's own arch/targettype/
        // targetarch prefixes: a placement line in a
        // section narrowed away from the generation target,
        // or in another package's section, still shapes
        // the generated package. `targetname` keeps section
        // logic (set only before any package section or in
        // a matching one; a regex section that could apply
        // refuses), and filter rules stay section-scoped.
        for (conf, generated, prefix) in [
            (
                "targettype 64bit package demo\nprefix /emul\ntargettype 32bit package demo\n",
                "demo-32bit",
                "/emul",
            ),
            (
                "package other\nprefix /emul\ntargettype 32bit package demo\n",
                "demo-32bit",
                "/emul",
            ),
            (
                "package other\nconfigdir /etc\ntargettype 32bit package demo\n",
                "demo-32bit",
                "",
            ),
            (
                "package other\nlegacyversion 1\ntargettype 32bit package demo\n",
                "demo-32bit",
                "",
            ),
            (
                "package other\ntargettype 32bit prefix /emul\ntargettype 32bit package demo\n",
                "demo-32bit",
                "/emul",
            ),
            (
                "targetname demo-compat\ntargettype 32bit package demo\n",
                "demo-compat",
                "",
            ),
            (
                "package foo.bar\nprefix /emul\ntargettype 32bit package demo\n",
                "demo-32bit",
                "/emul",
            ),
            (
                "targettype 32bit package demo\ntargetname demo-compat\n",
                "demo-compat",
                "",
            ),
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let packages =
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            assert_eq!(packages.len(), 1, "{conf:?}: {packages:?}");
            assert_eq!(packages[0].generated, generated, "{conf:?}");
            assert_eq!(packages[0].prefix, prefix, "{conf:?}");
        }
        // Extension set in another section is state for
        // <extension> substitution; the default targetname
        // stays <name>-<targettype>.
        let (dir, summary) = fixture(
            SPEC,
            Some("package other\nextension 32\ntargettype 32bit package demo\n"),
        );
        let packages =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap();
        assert_eq!(packages[0].generated, "demo-32bit");
        // A targetname in a regex section that could apply
        // refuses: which packages the regex matches is not
        // modelled.
        let (dir, summary) = fixture(
            SPEC,
            Some("targettype 32bit package demo\npackage /demo.*/\ntargetname demo-compat\n"),
        );
        let error =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_err();
        assert!(error.to_string().contains("generation-shaping"), "{error}");
        for conf in [
            // A placement line narrowed away by its own
            // prefixes sets nothing in stock.
            "package other\ntargettype 64bit prefix /emul\ntargettype 32bit package demo\n",
            // targetname in another section, or in a section
            // narrowed away from the target, is not set.
            "package other\ntargetname demo-compat\ntargettype 32bit package demo\n",
            "targettype 64bit package demo\ntargetname demo-compat\ntargettype 32bit package demo\n",
            // A filter rule in another section shapes
            // nothing for this package.
            "package other\n+.*/lib/.*\\.so$\ntargettype 32bit package demo\n",
            "targettype 32bit package demo\ntargettype 64bit targetname demo-compat\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let packages =
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            assert_eq!(packages.len(), 1, "{conf:?}: {packages:?}");
            assert_eq!(packages[0].generated, "demo-32bit");
            assert_eq!(packages[0].prefix, "");
            assert!(packages[0].rules.is_empty(), "{conf:?}: {packages:?}");
        }
    }

    #[test]
    fn conf_directive_unmodelled_shapes_refuse() {
        for conf in [
            // Unquoted dependency and scriptlet values: stock
            // dies on the bad rule.
            "targettype 32bit package demo\nprovides demo-compat\n",
            "targettype 32bit package demo\npost echo hello\n",
            // A macro value and a <match1> substitution after
            // a regex section are not modelled.
            "targettype 32bit package demo\nrequires \"foo = %{version}\"\n",
            "package /demo.*/\ntargettype 32bit package demo\nrequires \"<match1> = <version>\"\n",
            // Autoreqprov outside on/off, a malformed removal
            // regex, and a dependency value carrying spec
            // syntax refuse naming the line.
            "targettype 32bit package demo\nautoreqprov maybe\n",
            "targettype 32bit package demo\nrequires -[\n",
            "targettype 32bit package demo\nrequires \"foo; bar\"\n",
            // A program-form post cannot combine with the
            // ldconfig pair.
            "targettype 32bit package demo\npost \"-p /bin/true\"\n",
            // A directive in a regex section could shape the
            // generated package; regex matching is not
            // modelled.
            "targettype 32bit package demo\npackage /demo.*/\nrequires \"foo\"\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error =
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap_err();
            assert!(
                error.to_string().contains("baselibs.conf"),
                "{conf:?}: {error}"
            );
        }
    }

    #[test]
    fn conf_filter_and_placement_directives_generate() {
        // Filter rules and placement directives apply as
        // stock applies them after the global config:
        // placement sets state wherever it sits (last wins),
        // targetname and filter rules apply in the matching
        // section, placement placeholders substitute in file
        // order, and a pre-section dependency line carries.
        let conf = "requires \"all-pkg\"\n\
                    prefix /opt/ia32\n\
                    targettype 32bit package demo\n\
                    extension 32\n\
                    targetname <name>-compat<extension>\n\
                    configdir /opt/baselibs/bin\n\
                    legacyversion 0.9\n\
                    requires \"<configdir>/helper\"\n\
                    post \"echo <prefix>\"\n\
                    +^/usr/lib/(libextra\\.txt)$ -> /opt/moved/$1\n\
                    -libdrop\n\
                    \"/usr/lib/liblink.so -> libdemo.so\"\n\
                    config +^/usr/share/demo/.*-helper$\n\
                    config -kde-helper$\n\
                    package other\n\
                    prefix /opt/other\n";
        let (dir, summary) = fixture(SPEC, Some(conf));
        let packages =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap();
        assert_eq!(packages.len(), 1, "{packages:?}");
        let demo = &packages[0];
        assert_eq!(demo.generated, "demo-compat32");
        assert_eq!(demo.prefix, "/opt/other");
        assert_eq!(demo.configdir, "/opt/baselibs/bin");
        assert_eq!(demo.legacy_version, "0.9");
        assert_eq!(
            demo.dependencies,
            ["Requires: all-pkg", "Requires: /opt/baselibs/bin/helper"]
        );
        assert_eq!(
            demo.scriptlets,
            [
                "%post -n demo-compat32",
                "/sbin/ldconfig -r /opt/other",
                "echo /opt/ia32",
                "%postun -n demo-compat32",
                "/sbin/ldconfig -r /opt/other",
            ]
        );
        assert_eq!(
            demo.rules,
            [
                "rule-baselib-move\t^/usr/lib/(libextra[.]txt)$\t/opt/moved/\\1",
                "rule-baselib-remove\tlibdrop",
                "rule-baselib-symlink\t/usr/lib/liblink.so\tlibdemo.so",
                "rule-config-add\t^/usr/share/demo/.*-helper$",
                "rule-config-remove\tkde-helper$",
            ]
        );
    }

    #[test]
    fn filter_regex_whitespace_and_malformed_class_shapes() {
        // The serialized rule is tab-delimited: a \s/\S
        // translation carrying a literal tab would split
        // the ERE into value and destination at the IFS
        // read. The blank classes are delimiter-safe.
        let rule = encode_baselib_rule(r"+^/usr/lib/\s+lib\S+$", "line").unwrap();
        assert_eq!(
            rule,
            "rule-baselib-add\t^/usr/lib/[[:blank:]]+lib[^[:blank:]]+$"
        );
        assert_eq!(rule.matches('\t').count(), 1, "{rule:?}");
        let rule = encode_config_rule(r"+\S+$", "line").unwrap();
        assert_eq!(rule, "rule-config-add\t[^[:blank:]]+$");
        // A malformed POSIX class refuses, never panics:
        // in `[[:]]` the first `:]` is the opener itself.
        for bad in ["+[[:]]", "+[[:alpha]", "+[[:bogus:]]", "+[a-"] {
            assert!(encode_baselib_rule(bad, "line").is_err(), "{bad}");
        }
        // A well-formed POSIX class still translates.
        assert!(encode_baselib_rule("+[[:alpha:]]+", "line").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_refuses_invalid_filter_range() {
        // [z-a] reaches grep as an invalid range (exit 2):
        // the script refuses naming the rule instead of
        // silently treating it as a non-match. The
        // serialized \S rule beside it exercises the
        // tab-delimited read whole.
        let files = "/usr/lib/libdemo.so|33188||0|root|root|4294967295\n\
                     /usr/lib/libkeep.so|33188||0|root|root|4294967295\n";
        let modes = "33188\n33188\n";
        let (ok, stderr, _spec, _files) = generation_stub_shaping(
            files,
            modes,
            &[],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
            "on",
            &[],
            &[],
            "/opt/ia32",
            "/opt/baselibs/bin",
            "",
            &["rule-baselib-remove\t[z-a]"],
        );
        assert!(!ok, "invalid range must refuse");
        assert!(stderr.contains("filter rule is not modelled"), "{stderr}");
        let (ok, stderr, _spec, files_list) = generation_stub_shaping(
            files,
            modes,
            &[],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
            "on",
            &[],
            &[],
            "/opt/ia32",
            "/opt/baselibs/bin",
            "",
            &["rule-baselib-remove\t^/usr/lib/libdemo[^[:blank:]]+$"],
        );
        assert!(ok, "{stderr}");
        let files_list = files_list.expect("generated file list captured");
        assert!(
            !files_list.contains("libdemo.so"),
            "serialized \\S rule removes the payload: {files_list}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_applies_filter_and_placement() {
        // The generation script applies the encoded rules
        // in stock phase order under the prefix and
        // configdir, and a legacy version stamps the
        // build-time-dated release.
        let files = "/usr/lib/libdemo.so|33188||0|daemon|games|4294967295\n\
                     /usr/lib/libdrop.so|33188||0|root|root|4294967295\n\
                     /usr/lib/libextra.txt|33188||0|root|root|4294967295\n\
                     /usr/bin/demo-config|33188||0|daemon|games|4294967295\n\
                     /usr/share/demo/demo-helper|33188||0|root|root|4294967295\n\
                     /usr/share/demo/kde-helper|33188||0|root|root|4294967295\n";
        let modes = "33188\n33188\n33188\n33188\n33188\n33188\n";
        let (ok, stderr, spec, files_list) = generation_stub_shaping(
            files,
            modes,
            &[],
            "topdir",
            "demo-compat32",
            "x86_64",
            "32bit",
            "on",
            &[],
            &[
                "%post -n demo-compat32",
                "/sbin/ldconfig -r /opt/ia32",
                "%postun -n demo-compat32",
                "/sbin/ldconfig -r /opt/ia32",
            ],
            "/opt/ia32",
            "/opt/baselibs/bin",
            "0.9",
            &[
                "rule-baselib-move\t^/usr/lib/(libextra[.]txt)$\t/opt/moved/\\1",
                "rule-baselib-remove\tlibdrop",
                "rule-baselib-symlink\t/usr/lib/liblink.so\tlibdemo.so",
                "rule-config-add\t^/usr/share/demo/.*-helper$",
                "rule-config-remove\tkde-helper$",
            ],
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        assert!(spec.contains("Version: 0.9\n"), "{spec}");
        assert!(spec.contains("Release: 202612280506\n"), "{spec}");
        assert!(
            spec.contains("Provides: demo-compat32 = 0.9-202612280506\n"),
            "{spec}"
        );
        assert!(
            spec.contains("This rpm was re-packaged from demo-1-1\n"),
            "{spec}"
        );
        let files_list = files_list.expect("generated file list captured");
        for want in [
            "%attr(644,daemon,games) /opt/ia32/usr/lib/libdemo.so",
            "%attr(644,root,root) /opt/moved/libextra.txt",
            "%attr(-,root,root) /usr/lib/liblink.so",
            "%attr(644,daemon,games) /opt/baselibs/bin/demo-config",
            "%attr(644,root,root) /opt/baselibs/bin/demo-helper",
        ] {
            assert!(files_list.contains(want), "missing {want:?}: {files_list}");
        }
        for absent in [
            "libdrop",
            "kde-helper",
            "%dir %attr(755,root,root) /opt\n",
            "%dir %attr(755,root,root) /opt/ia32\n",
        ] {
            assert!(
                !files_list.contains(absent),
                "present {absent:?}: {files_list}"
            );
        }
    }

    #[test]
    fn unnarrowed_refusal_reports_matching_targets() {
        // s390 has one global target; a local declaration adds
        // the second match. The refusal reports the matching
        // targets for the package and architecture, never
        // attributing a local conflict to the global config.
        let (dir, summary) = fixture(SPEC, Some("arch s390 targets ppc64:32bit\ndemo\n"));
        let error =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "s390", false)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("matching targets for demo on s390 are s390x:32bit, ppc64:32bit"),
            "{error}"
        );
        assert!(!error.to_string().contains("global"), "{error}");
    }

    #[test]
    fn debuginfo_conditional_collision_and_bad_target_refuse() {
        let (dir, summary) = fixture(SPEC, Some("targettype 32bit demo\n"));
        assert!(
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", true)
                .is_err(),
            "debuginfo capability with generation refuses"
        );
        // Every validator judges the debuginfo request the
        // same way planning does: naming accepted without it
        // refuses with it, on the summary and recipe surfaces.
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
            .unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", true)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("debuginfo generation is requested"),
            "{error}"
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", true)
                .is_err(),
            "recipe validator refuses debuginfo naming"
        );
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\n%description\ndemo\n\n%if 0%{?suse_version}\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n";
        let (dir, summary) = fixture(spec, Some("targettype 32bit package demo-devel\n"));
        assert!(
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .is_err(),
            "conditional subpackage refuses"
        );
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%package 32bit\n";
        let (dir, summary) = fixture(spec, Some("targettype 32bit demo\n"));
        assert!(
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .is_err(),
            "generated-name collision refuses"
        );
        let (dir, summary) = fixture(
            SPEC,
            Some("arch i586 targets a..b:32bit\ntargetarch a..b demo\n"),
        );
        let error =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_err();
        assert!(
            error.to_string().contains("target architecture"),
            "dot-component target arch refuses: {error}"
        );
    }

    #[test]
    fn generated_name_collisions_refuse_across_entries_and_configs() {
        // Two entries narrowed to different target
        // architectures of one target type each resolve to
        // one target, but both generate demo-32bit: the
        // declaration would repeat that output, so validation
        // refuses the collision instead of planning it.
        let conf = "arch i586 targets ia64:32bit\n\
                    targettype 32bit targetarch x86_64 package demo\n\
                    targettype 32bit targetarch ia64 package demo\n";
        let (dir, summary) = fixture(SPEC, Some(conf));
        let error =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_err();
        assert!(
            error.to_string().contains("demo-32bit"),
            "collision names the generated package: {error}"
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .is_err(),
            "recipe validation refuses the collision"
        );
        // The same collision split across the two config
        // locations refuses the same way.
        let (dir, summary) = fixture(
            SPEC,
            Some("targettype 32bit targetarch x86_64 package demo\n"),
        );
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(
            dir.path().join("sub/baselibs.conf"),
            "arch i586 targets ia64:32bit\n\
             targettype 32bit targetarch ia64 package demo\n",
        )
        .unwrap();
        assert!(
            baselibs_generation(
                dir.path(),
                Path::new("sub/demo.spec"),
                &summary,
                "i586",
                false
            )
            .is_err(),
            "cross-config collision refuses"
        );
        // Exact duplicate entries generate once, and distinct
        // generated names (32bit beside 64bit) both generate.
        let (dir, summary) = fixture(
            SPEC,
            Some("targettype 32bit demo\ntargettype 32bit package demo\n"),
        );
        assert_eq!(
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap()
                .len(),
            1,
            "exact duplicates generate once"
        );
        let (dir, summary) = fixture(
            SPEC,
            Some(
                "arch i586 targets ia64:64bit\n\
                 targettype 32bit targetarch x86_64 package demo\n\
                 targettype 64bit package demo\n",
            ),
        );
        let packages =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap();
        assert_eq!(packages.len(), 2, "{packages:?}");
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
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, arch, false)
                .unwrap_or_else(|error| panic!("{arch} {conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), arch, false)
                .unwrap_or_else(|error| panic!("{arch} {conf:?}: {error}"));
        }
        // A local targets declaration for the architecture makes
        // the same naming line generation-triggering again.
        let (dir, summary) = fixture(SPEC, Some("arch x86_64 targets x86_64:x86-64-v3\ndemo\n"));
        assert!(
            validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "x86_64",
                false
            )
            .is_err()
        );
        // A noarch package with no local target declared for
        // noarch has no target even on a source arch.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
            .unwrap();
    }

    #[test]
    fn macro_package_names_refuse_as_unverifiable() {
        let spec = "Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_err();
        assert!(error.to_string().contains("macros"), "{error}");
        // Without a target for the architecture there is nothing
        // to verify, macro names notwithstanding.
        validate_baselibs_internal(
            dir.path(),
            Path::new("demo.spec"),
            &summary,
            "x86_64",
            false,
        )
        .unwrap();
    }

    #[test]
    fn prefixes_must_match_one_target() {
        // i586 targets x86_64:32bit globally; a local target adds
        // ppc:64bit. A line narrowed to targettype 64bit and
        // targetarch x86_64 matches no single target.
        let (dir, summary) = fixture(
            SPEC,
            Some("arch i586 targets ppc:64bit\n targettype 64bit targetarch x86_64 package demo\n"),
        );
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
            .unwrap();
        let (dir, summary) = fixture(
            SPEC,
            Some("arch i586 targets ppc:64bit\n targettype 64bit targetarch ppc package demo\n"),
        );
        let packages =
            baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap();
        assert_eq!(packages.len(), 1, "{packages:?}");
        assert_eq!(packages[0].generated, "demo-64bit");
        assert_eq!(packages[0].target_arch, "ppc");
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
            validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "x86_64",
                false
            )
            .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64", false)
                .is_err()
        );
        // The same through a subpackage built noarch.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: noarch\n";
        let conf = "arch noarch targets i586:32bit\npackage demo-devel\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "x86_64",
                false
            )
            .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64", false)
                .is_err()
        );
        // Agreement the other way: the target is declared for
        // the requested architecture only and the package
        // builds noarch, so generation creates nothing and
        // both checks accept.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let conf = "arch x86_64 targets i586:32bit\ndemo\n";
        let (dir, summary) = fixture(spec, Some(conf));
        validate_baselibs_internal(
            dir.path(),
            Path::new("demo.spec"),
            &summary,
            "x86_64",
            false,
        )
        .unwrap();
        validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64", false)
            .unwrap();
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
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .is_err()
        );
        // Init and planning agree the other way too: a
        // conditional i586 package under an x86_64 request can
        // build i586, so init must not shortcut on x86_64.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\
                    %if 0%{?suse_version}\nBuildArch: i586\n%endif\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        assert!(
            validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "x86_64",
                false
            )
            .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64", false)
                .is_err()
        );
        // Unconditional noarch stays the no-op it is.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
            .unwrap();
    }

    #[test]
    fn sources_root_conf_names_for_a_subdirectory_recipe() {
        // Stock reads $TOPDIR/SOURCES/baselibs.conf: the
        // sources root, not the recipe directory.
        let (dir, summary) = fixture(SPEC, Some("targettype 32bit demo\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        let recipe = Path::new("sub/demo.spec");
        assert_eq!(
            baselibs_generation(dir.path(), recipe, &summary, "i586", false)
                .unwrap()
                .len(),
            1,
            "the narrowed target generates"
        );
        validate_baselibs_internal_recipe(dir.path(), recipe, "i586", false).unwrap();
        // A config beside a subdirectory recipe is acted on
        // too, never dropped for the sources-root location.
        let (dir, summary) = fixture(SPEC, None);
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(
            dir.path().join("sub/baselibs.conf"),
            "targettype 32bit demo\n",
        )
        .unwrap();
        assert_eq!(
            baselibs_generation(dir.path(), recipe, &summary, "i586", false)
                .unwrap()
                .len(),
            1
        );
        validate_baselibs_internal_recipe(dir.path(), recipe, "i586", false).unwrap();
        // Each location is judged independently: a block! beside
        // the recipe does not suppress naming at the sources
        // root stock reads, and a target declared in one
        // location does not arm naming in the other.
        let (dir, summary) = fixture(SPEC, Some("targettype 32bit package demo\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(
            dir.path().join("sub/baselibs.conf"),
            "package demo\nblock!\n",
        )
        .unwrap();
        assert_eq!(
            baselibs_generation(dir.path(), recipe, &summary, "i586", false)
                .unwrap()
                .len(),
            1,
            "the block beside the recipe does not suppress root naming"
        );
        validate_baselibs_internal_recipe(dir.path(), recipe, "i586", false).unwrap();
        let (dir, summary) = fixture(SPEC, Some("arch x86_64 targets i586:32bit\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/demo.spec"), SPEC).unwrap();
        std::fs::write(
            dir.path().join("sub/baselibs.conf"),
            "targettype 32bit demo\n",
        )
        .unwrap();
        validate_baselibs_internal(dir.path(), recipe, &summary, "x86_64", false).unwrap();
        validate_baselibs_internal_recipe(dir.path(), recipe, "x86_64", false).unwrap();
    }

    #[test]
    fn consumed_config_paths_are_component_clean() {
        // The declaration declares consumed configs in the
        // component-clean spelling Source inputs carry, so a
        // `./`-spelled recipe path never declares the same
        // config twice under two spellings.
        let (dir, _summary) = fixture(SPEC, Some("targettype 32bit demo\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/baselibs.conf"), "# inert\n").unwrap();
        let paths: Vec<PathBuf> = read_confs(dir.path(), Path::new("./sub/demo.spec"))
            .unwrap()
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(
            paths,
            [
                PathBuf::from("baselibs.conf"),
                PathBuf::from("sub/baselibs.conf")
            ]
        );
        let paths: Vec<PathBuf> = read_confs(dir.path(), Path::new("./demo.spec"))
            .unwrap()
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(paths, [PathBuf::from("baselibs.conf")]);
        // An absolute recipe inside the sources (the request
        // contract allows it) consumes the config beside it,
        // declared source-tree-relative, never a cleaned
        // spelling of the absolute parent nested under the
        // sources.
        let absolute = dir.path().join("sub/demo.spec");
        let paths: Vec<PathBuf> = read_confs(dir.path(), &absolute)
            .unwrap()
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(
            paths,
            [
                PathBuf::from("baselibs.conf"),
                PathBuf::from("sub/baselibs.conf")
            ]
        );
        // `..` spellings reduce against the sources: beside
        // the recipe is where the reduced parent sits.
        for (recipe, expected) in [
            ("sub/../demo.spec", vec![PathBuf::from("baselibs.conf")]),
            (
                "sub/../sub/demo.spec",
                vec![
                    PathBuf::from("baselibs.conf"),
                    PathBuf::from("sub/baselibs.conf"),
                ],
            ),
        ] {
            let paths: Vec<PathBuf> = read_confs(dir.path(), Path::new(recipe))
                .unwrap()
                .into_iter()
                .map(|(path, _)| path)
                .collect();
            assert_eq!(paths, expected, "{recipe}");
        }
        // A recipe outside the sources refuses instead of
        // silently reading configs under a cleaned spelling.
        for recipe in [
            PathBuf::from("../demo.spec"),
            PathBuf::from("sub/../../demo.spec"),
            dir.path().parent().unwrap().join("demo.spec"),
        ] {
            assert!(
                read_confs(dir.path(), &recipe).is_err(),
                "{recipe:?} outside the sources refuses"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn consumed_config_paths_resolve_physically_through_symlinks() {
        // A parent that does not canonicalize still resolves
        // physically: `..` applies to the link target, and a
        // dangling link names its target location. Neither may
        // fall back to a lexical spelling that consumes a
        // coincident config inside the sources or silently
        // drops the beside-recipe location.
        let (dir, _summary) = fixture(SPEC, Some("targettype 32bit demo\n"));
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/baselibs.conf"), "# inert\n").unwrap();
        let (outside, _outside_summary) = fixture(SPEC, None);
        std::fs::create_dir_all(outside.path().join("dir")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("dir"), dir.path().join("linkdir")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("linkout")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("gone"), dir.path().join("dangling"))
            .unwrap();
        for recipe in [
            "linkdir/../sub/demo.spec",
            "linkout/gone/demo.spec",
            "dangling/demo.spec",
        ] {
            assert!(
                read_confs(dir.path(), Path::new(recipe)).is_err(),
                "{recipe} resolves outside the sources and refuses"
            );
        }
        // The mirror cell: symlinked sources with an absolute
        // nonexistent parent inside them is inside, not a
        // lexical mismatch refusal.
        let (alias_parent, _alias_summary) = fixture(SPEC, None);
        let alias = alias_parent.path().join("sources");
        std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
        let paths: Vec<PathBuf> = read_confs(&alias, &dir.path().join("gone/demo.spec"))
            .unwrap()
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(paths, [PathBuf::from("baselibs.conf")]);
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
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn stock_name_charset_is_collected_exactly() {
        // Stock get_pkgnames collects [-+_a-zA-Z0-9]+ with no
        // first-character restriction: naming an unbuilt
        // package in that charset is a no-op, naming a built
        // one generates.
        for conf in [
            "_other\n",
            "package _other\n",
            "+other\n",
            "package +other\n",
            "-other\n",
            "package -other\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
        let spec = "Name: _demo\nVersion: 1\nRelease: 1\n";
        for conf in [
            "targettype 32bit _demo\n",
            "targettype 32bit package _demo\n",
            "arch i586 targettype 32bit _demo\n",
        ] {
            let (dir, summary) = fixture(spec, Some(conf));
            assert!(
                baselibs_generation(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                    .unwrap()
                    .iter()
                    .any(|package| package.generated == "_demo-32bit"),
                "{conf:?}"
            );
        }
    }

    #[test]
    fn unreadable_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::create_dir(dir.path().join("baselibs.conf")).unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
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
        // spliced header declares cannot be verified: the
        // include flag and the generated-package refusal come
        // from the shared whole-file scan.
        let conf = "targettype 32bit extension 32\npackage demo-sub\n";
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n\
                    %include other.specpart\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .is_err()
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
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586", false)
                .is_err()
        );
    }

    #[test]
    fn include_with_only_unrecognised_lines_refuses() {
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n\
                    %include other.specpart\n";
        let (dir, summary) = fixture(spec, Some("foo bar\n"));
        // x86_64 has no baselibs target, so only the include gate
        // can refuse this config.
        let error = validate_baselibs_internal(
            dir.path(),
            Path::new("demo.spec"),
            &summary,
            "x86_64",
            false,
        )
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
            let error = match validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "i586",
                false,
            ) {
                Ok(()) => panic!("{conf:?}: accepted"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("outside the modelled grammar"),
                "{conf:?}: {error}"
            );
        }
        let spec = "Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n";
        let (dir, summary) = fixture(spec, Some("package other\nfoo bar\n"));
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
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
            false,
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
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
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
            let error = match validate_baselibs_internal(
                dir.path(),
                Path::new("demo.spec"),
                &summary,
                "i586",
                false,
            ) {
                Ok(()) => panic!("{conf:?}: accepted"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("outside the modelled grammar"),
                "{conf:?}: {error}"
            );
        }
        // A regex section with a body between the slashes is inert.
        let (dir, summary) = fixture(SPEC, Some("package /x/\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
            .unwrap();
    }

    #[test]
    fn invalid_utf8_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::write(dir.path().join("baselibs.conf"), [0xff, 0xfe, b'\n']).unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586", false)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot read baselibs.conf as UTF-8 text"),
            "{error}"
        );
    }

    #[test]
    fn generation_script_keeps_ghost_symlink_and_carries_pc() {
        // End to end where the root tools exist: build a
        // package carrying an update-alternatives %ghost
        // symlink and a .pc file, generate its 32bit package,
        // and read the result back. The ghost entry stays a
        // symlink with its recorded target (never a 0-byte
        // regular file) and the .pc file is carried, as
        // stock's global filter carries it.
        if !host_rpmbuild_builds_x86_64() {
            return;
        }
        for tool in ["rpmbuild", "rpm", "rpm2cpio", "cpio", "awk"] {
            if std::process::Command::new(tool)
                .arg("--version")
                .output()
                .is_err()
            {
                return;
            }
        }
        let (dir, _summary) = fixture(SPEC, None);
        let topdir = dir.path().join("topdir");
        for sub in ["SPECS", "RPMS", "BUILD", "BUILDROOT", "SOURCES", "SRPMS"] {
            std::fs::create_dir_all(topdir.join(sub)).unwrap();
        }
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n\
                    Distribution: openSUSE:Factory\n\
                    Vendor: obs://build.opensuse.org/openSUSE:Factory\n\
                    Packager: https://bugs.opensuse.org\n\
                    BuildArch: x86_64\n\n%description\ndemo\n\n%install\n\
                    mkdir -p %{buildroot}/usr/lib/demo %{buildroot}/usr/lib/pkgconfig\n\
                    echo payload > %{buildroot}/usr/lib/demo/libdemo.so.1.0\n\
                    ln -s libdemo.so.1.0 %{buildroot}/usr/lib/demo/libdemo.so.1\n\
                    ln -s /etc/alternatives/libdemo.so.1 %{buildroot}/usr/lib/libdemo.so.1\n\
                    ln -s -- -demo %{buildroot}/usr/lib/libdash.so\n\
                    echo pc > %{buildroot}/usr/lib/pkgconfig/demo.pc\n echo data > %{buildroot}/usr/lib/demo-data.txt\n\
                    mkdir -p %{buildroot}/opt/demo/lib %{buildroot}/usr/bin\n\
                    echo opt > %{buildroot}/opt/demo/lib/libopt.so.1\n\
                    printf '#!/bin/sh\\n' > %{buildroot}/usr/bin/demo-config; chmod +x %{buildroot}/usr/bin/demo-config\n\
                    printf '#!/bin/sh\\n' > %{buildroot}/usr/bin/kde-config; chmod +x %{buildroot}/usr/bin/kde-config\n\n%files\n\
                    /usr/lib/demo/libdemo.so.1.0\n/usr/lib/demo/libdemo.so.1\n\
                    %ghost /usr/lib/libdemo.so.1\n%ghost /usr/lib/libdash.so\n/usr/lib/pkgconfig/demo.pc\n/usr/lib/demo-data.txt\n\
                    /opt/demo/lib/libopt.so.1\n/usr/bin/demo-config\n/usr/bin/kde-config\n\
                    %changelog\n* Wed Dec 24 2025 Jane Doe <jane@example.com> - 1-1\n\
                    - fix 100% thing\n- second line\n\
                    * Mon Dec 01 2025 John Roe <john@example.com> - 0.9-1\n- initial\n";
        std::fs::write(topdir.join("SPECS/demo.spec"), spec).unwrap();
        let run = |args: &[&str]| {
            let output = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        run(&[
            "rpmbuild",
            "-bb",
            "--target",
            "x86_64",
            "--define",
            &format!("_topdir {}", topdir.display()),
            "--define",
            "disturl obs://build.opensuse.org/openSUSE:Factory/demo/abc123-demo-1-1",
            topdir.join("SPECS/demo.spec").to_str().unwrap(),
        ]);
        let source = topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm");
        assert!(source.is_file(), "source rpm built");
        run(&[
            "/bin/sh",
            "-c",
            BASELIBS_GENERATION_SCRIPT,
            "buildcrab-baselibs",
            topdir.to_str().unwrap(),
            source.to_str().unwrap(),
            "demo-32bit",
            "x86_64",
            "32bit",
            "on",
            "0",
            "2",
            "%post -n demo-32bit -p /sbin/ldconfig",
            "%postun -n demo-32bit -p /sbin/ldconfig",
            "",
            "/usr/lib/baselibs-32bit/bin",
            "",
            "0",
        ]);
        let generated = topdir.join("RPMS/x86_64/demo-32bit-1-1.x86_64.rpm");
        assert!(generated.is_file(), "generated rpm built");
        let listing = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "[%{FILENAMES} %{FILELINKTOS} %{FILEFLAGS}\n]",
            generated.to_str().unwrap(),
        ]);
        assert!(
            listing.contains("/usr/lib/libdemo.so.1 /etc/alternatives/libdemo.so.1 64"),
            "ghost symlink kept with target and ghost flag: {listing}"
        );
        assert!(
            listing.contains("/usr/lib/libdash.so -demo 64"),
            "dash-prefixed ghost target kept: {listing}"
        );
        assert!(
            listing.contains("/usr/lib/demo/libdemo.so.1.0"),
            "library payload carried: {listing}"
        );
        assert!(
            listing.contains("/usr/lib/pkgconfig/demo.pc"),
            ".pc carried: {listing}"
        );
        assert!(
            !listing.contains("demo-data.txt"),
            "non-library payload excluded: {listing}"
        );
        assert!(
            listing.contains("/opt/demo/lib/libopt.so.1"),
            "library payload outside the top trees carried: {listing}"
        );
        assert!(
            listing.contains("/usr/lib/baselibs-32bit/bin/demo-config"),
            "bin *-config relocated as stock relocates it: {listing}"
        );
        assert!(
            !listing.contains("kde-config"),
            "kde-config excluded as stock excludes it: {listing}"
        );
        // SOURCERPM provenance names the original source
        // rpm as stock shapes it, never the generated
        // package; the ldconfig pair is the judged
        // divergence from stock's post-only shell scriptlet.
        let meta = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "%{SOURCERPM}\n",
            generated.to_str().unwrap(),
        ]);
        assert_eq!(meta.trim(), "demo-1-1.src.rpm");
        // The source preamble stock mkbaselibs carries
        // (distribution, vendor, packager, disturl stamp)
        // reaches the generated package, not the root
        // macro defaults.
        let preamble = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "%{DISTRIBUTION}|%{VENDOR}|%{PACKAGER}|%{DISTURL}\n",
            generated.to_str().unwrap(),
        ]);
        assert_eq!(
            preamble.trim(),
            "openSUSE:Factory|obs://build.opensuse.org/openSUSE:Factory|\
             https://bugs.opensuse.org|\
             obs://build.opensuse.org/openSUSE:Factory/demo/abc123-demo-1-1"
        );
        let scripts = run(&["rpm", "-qp", "--scripts", generated.to_str().unwrap()]);
        assert!(
            scripts.contains("postinstall program: /sbin/ldconfig"),
            "{scripts}"
        );
        assert!(
            scripts.contains("postuninstall program: /sbin/ldconfig"),
            "{scripts}"
        );
        // The source changelog is carried into the generated
        // package, as stock mkbaselibs copies it: same entry
        // times, names, and text.
        let changelog = |rpm: &std::path::Path| {
            run(&[
                "rpm",
                "-qp",
                "--queryformat",
                "[%{CHANGELOGTIME}|%{CHANGELOGNAME}|%{CHANGELOGTEXT}\n===\n]",
                rpm.to_str().unwrap(),
            ])
        };
        assert_eq!(changelog(&generated), changelog(&source));
        assert!(
            changelog(&generated).contains("Jane Doe <jane@example.com> - 1-1"),
            "changelog carried: {}",
            changelog(&generated)
        );
    }

    // Stubbed root tools: record validation and metadata
    // normalisation judge rpm query output a real rpmbuild
    // refuses to produce (newline payload paths, absent
    // required tags), so `rpm` answers from fixture files
    // and `rpmbuild` captures the generated spec instead of
    // building it. The kept payload is a %ghost symlink, so
    // no staged payload file is needed.
    #[cfg(unix)]
    fn generation_stub(
        files: &str,
        modes: &str,
        tags: &[(&str, &str)],
    ) -> (bool, String, Option<String>) {
        generation_stub_topdir(files, modes, tags, "topdir")
    }

    #[cfg(unix)]
    fn generation_stub_topdir(
        files: &str,
        modes: &str,
        tags: &[(&str, &str)],
        topdir_name: &str,
    ) -> (bool, String, Option<String>) {
        let (ok, stderr, spec, _files_list) = generation_stub_target(
            files,
            modes,
            tags,
            topdir_name,
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        (ok, stderr, spec)
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn generation_stub_target(
        files: &str,
        modes: &str,
        tags: &[(&str, &str)],
        topdir_name: &str,
        generated: &str,
        target_arch: &str,
        target_type: &str,
    ) -> (bool, String, Option<String>, Option<String>) {
        let scriptlets = [
            format!("%post -n {generated} -p /sbin/ldconfig"),
            format!("%postun -n {generated} -p /sbin/ldconfig"),
        ];
        generation_stub_directives(
            files,
            modes,
            tags,
            topdir_name,
            generated,
            target_arch,
            target_type,
            "on",
            &[],
            &[&scriptlets[0], &scriptlets[1]],
        )
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn generation_stub_directives(
        files: &str,
        modes: &str,
        tags: &[(&str, &str)],
        topdir_name: &str,
        generated: &str,
        target_arch: &str,
        target_type: &str,
        autoreqprov: &str,
        dependencies: &[&str],
        scriptlets: &[&str],
    ) -> (bool, String, Option<String>, Option<String>) {
        generation_stub_shaping(
            files,
            modes,
            tags,
            topdir_name,
            generated,
            target_arch,
            target_type,
            autoreqprov,
            dependencies,
            scriptlets,
            "",
            &format!("/usr/lib/baselibs-{target_type}/bin"),
            "",
            &[],
        )
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn generation_stub_shaping(
        files: &str,
        modes: &str,
        tags: &[(&str, &str)],
        topdir_name: &str,
        generated: &str,
        target_arch: &str,
        target_type: &str,
        autoreqprov: &str,
        dependencies: &[&str],
        scriptlets: &[&str],
        prefix: &str,
        configdir: &str,
        legacy_version: &str,
        rules: &[&str],
    ) -> (bool, String, Option<String>, Option<String>) {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _summary) = fixture(SPEC, None);
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        stub(
            "rpm",
            "#!/bin/sh\ncase \"$*\" in\n\
             *filesystem*) printf '%s\\n' /usr /lib /lib64 /usr/lib /usr/lib64 /usr/lib/pkgconfig /usr/lib64/pkgconfig /opt ;;\n\
             *FILENAMES*) cat \"$STUB_FILES\" ;;\n\
             *FILEMODES*) cat \"$STUB_MODES\" ;;\n\
             *FILECAPS*) printf %s \"$STUB_FILECAPS\" ;;\n\
             *FILELANGS*) printf %s \"$STUB_FILELANGS\" ;;\n\
             *FILEINODES*) printf %s \"$STUB_FILEINODES\" ;;\n\
             *PREFIXES*) printf %s \"$STUB_PREFIXES\" ;;\n\
             *'%{GIF}'*) printf %s \"$STUB_GIF\" ;;\n\
             *'%{XPM}'*) printf %s \"$STUB_XPM\" ;;\n\
             *'%{ICON}'*) printf %s \"$STUB_ICON\" ;;\n\
             *'%{NAME}'*) printf %s \"$STUB_NAME\" ;;\n\
             *'%{VERSION}'*) printf %s \"$STUB_VERSION\" ;;\n\
             *'%{RELEASE}'*) printf %s \"$STUB_RELEASE\" ;;\n\
             *'%{EPOCH}'*) printf %s \"$STUB_EPOCH\" ;;\n\
             *'%{LICENSE}'*) printf %s \"$STUB_LICENSE\" ;;\n\
             *'%{SUMMARY}'*) printf %s \"$STUB_SUMMARY\" ;;\n\
             *'%{GROUP}'*) printf %s \"$STUB_GROUP\" ;;\n\
             *'%{URL}'*) printf %s \"$STUB_URL\" ;;\n\
             *'%{DISTRIBUTION}'*) printf %s \"$STUB_DISTRIBUTION\" ;;\n\
             *'%{VENDOR}'*) printf %s \"$STUB_VENDOR\" ;;\n\
             *'%{PACKAGER}'*) printf %s \"$STUB_PACKAGER\" ;;\n\
             *'%{DISTURL}'*) printf %s \"$STUB_DISTURL\" ;;\n\
             *'%{SOURCERPM}'*) printf %s \"${STUB_SOURCERPM-demo-1-1.src.rpm}\" ;;\n\
             *BUILDTIME:date*) printf %s \"${STUB_BUILDTIME-Mon Dec 28 05:06:07 2026}\" ;;\n\
             *CHANGELOGTIME:date*) printf %s \"$STUB_CHANGELOG\" ;;\n\
             *CHANGELOGTIME*) printf %s \"$STUB_CHANGELOG_TIMES\" ;;\n\
             *'%{DESCRIPTION}'*) printf %s \"$STUB_DESCRIPTION\" ;;\n\
             *) exit 1 ;;\nesac\n",
        );
        stub(
            "rpm2cpio",
            "#!/bin/sh\nprintf archive\nexit ${STUB_RPM2CPIO_EXIT:-0}\n",
        );
        stub(
            "cpio",
            "#!/bin/sh\ncat >/dev/null\n\
             awk -F'|' '{ print $2, $1 }' \"$STUB_FILES\" | while read -r mode path; do\n\
               case \"$path\" in /*) ;; *) continue ;; esac\n\
               if [ \"$mode\" -ge 16384 ] 2>/dev/null && [ \"$mode\" -lt 24576 ]; then\n\
                 mkdir -p \".$path\" 2>/dev/null\n\
               else\n\
                 mkdir -p \".$(dirname \"$path\")\" 2>/dev/null; : > \".$path\" 2>/dev/null\n\
               fi\n\
             done\n\
             exit ${STUB_CPIO_EXIT:-0}\n",
        );
        stub(
            "rpmbuild",
            "#!/bin/sh\nfor last; do :; done\ncp \"$last\" \"$STUB_SPEC\"\n\
             cp \"$(dirname \"$last\")/files.list\" \"$STUB_FILES_LIST\"\n",
        );
        std::fs::write(dir.path().join("files"), files).unwrap();
        std::fs::write(dir.path().join("modes"), modes).unwrap();
        let topdir = dir.path().join(topdir_name);
        let captured = dir.path().join("gen.spec");
        let captured_files = dir.path().join("files.list");
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args([
                "-c",
                BASELIBS_GENERATION_SCRIPT,
                "buildcrab-baselibs",
                topdir.to_str().unwrap(),
                "demo-1-1.x86_64.rpm",
                generated,
                target_arch,
                target_type,
                autoreqprov,
                &dependencies.len().to_string(),
            ])
            .args(dependencies)
            .arg(scriptlets.len().to_string())
            .args(scriptlets)
            .arg(prefix)
            .arg(configdir)
            .arg(legacy_version)
            .arg(rules.len().to_string())
            .args(rules)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("STUB_FILES", dir.path().join("files"))
            .env("STUB_MODES", dir.path().join("modes"))
            .env("STUB_SPEC", &captured)
            .env("STUB_FILES_LIST", &captured_files)
            .env("STUB_NAME", "demo")
            .env("STUB_VERSION", "1")
            .env("STUB_RELEASE", "1")
            .env("STUB_EPOCH", "(none)")
            .env("STUB_LICENSE", "MIT")
            .env("STUB_SUMMARY", "demo")
            .env("STUB_GROUP", "(none)")
            .env("STUB_URL", "(none)")
            .env("STUB_DISTRIBUTION", "(none)")
            .env("STUB_VENDOR", "(none)")
            .env("STUB_PACKAGER", "(none)")
            .env("STUB_DISTURL", "(none)")
            .env("STUB_DESCRIPTION", "demo")
            .env("STUB_CHANGELOG", "")
            .env("STUB_CHANGELOG_TIMES", "")
            .env("STUB_FILECAPS", "\n".repeat(modes.lines().count()))
            .env("STUB_FILELANGS", "\n".repeat(modes.lines().count()))
            .env("STUB_FILEINODES", "0|0\n".repeat(modes.lines().count()))
            .env("STUB_PREFIXES", "")
            .env("STUB_GIF", "(none)")
            .env("STUB_XPM", "(none)")
            .env("STUB_ICON", "(none)");
        for (name, value) in tags {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            std::fs::read_to_string(&captured).ok(),
            std::fs::read_to_string(&captured_files).ok(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_target_type_selects_library_dirs() {
        // Both target types execute their selection branch
        // against one mixed payload, judged by the stock
        // global filter: 32bit drops every lib64 path, 64bit
        // drops only the top-tree lib library files, so the
        // lib demo/pkgconfig payload carries under 64bit too.
        // Parent directories are 0755 root minus filesystem
        // directories. Kept payload is %ghost, so no staged
        // file is needed; a *-config script outside the
        // carried trees drops as stock drops it, and inside
        // one the extension filter drops it too: stock
        // neither carries nor relocates it, so generation
        // completes carrying just the library payload.
        let mixed = "/lib64|16877||0|root|root|4294967295\n\
                     /usr/lib64|16877||0|root|root|4294967295\n\
                     /usr/lib64/demo|16877||0|root|root|4294967295\n\
                     /lib|16877||0|root|root|4294967295\n\
                     /usr/lib|16877||0|root|root|4294967295\n\
                     /usr/lib/demo|16877||0|root|root|4294967295\n\
                     /lib64/libdemo.so.1|41471|/etc/alternatives/libdemo.so.1|64|root|root|4294967256\n\
                     /usr/lib64/demo/libdemo.so.1.0|41471|libdemo.so.1|64|root|root|4294967256\n\
                     /usr/lib64/libdemo.a|33188||64|root|root|4294967256\n\
                     /lib/libdemo.so.1|41471|/etc/alternatives/libdemo.so.1|64|root|root|4294967256\n\
                     /usr/lib/demo/libdemo.so.1.0|41471|libdemo.so.1|64|root|root|4294967256\n\
                     /usr/lib/libdemo.a|33188||64|root|root|4294967256\n\
                     /usr/lib64/pkgconfig|16877||0|root|root|4294967295\n\
                     /usr/lib/pkgconfig|16877||0|root|root|4294967295\n\
                     /usr/lib64/pkgconfig/demo.pc|33188||64|root|root|4294967256\n\
                     /usr/lib/pkgconfig/demo.pc|33188||64|root|root|4294967256\n\
                     /usr/lib64/pkgconfig/libdemo.so|41471|../libdemo.so.1|64|root|root|4294967256\n\
                     /usr/lib/pkgconfig/libdemo.so|41471|../libdemo.so.1|64|root|root|4294967256\n\
                     /usr/lib64/demo-data.txt|33188||0|root|root|4294967295\n\
                     /usr/lib/demo-data.txt|33188||0|root|root|4294967295\n";
        let modes = "16877\n16877\n16877\n16877\n16877\n16877\n\
                     41471\n41471\n33188\n41471\n41471\n33188\n\
                     16877\n16877\n33188\n33188\n41471\n41471\n\
                     33188\n33188\n";
        for (generated, target_arch, target_type, expected, config) in [
            (
                "demo-64bit",
                "ppc",
                "64bit",
                vec![
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /lib64/libdemo.so.1",
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib64/demo/libdemo.so.1.0",
                    "%ghost %verify(not md5 size link mtime) %attr(644,root,root) /usr/lib64/libdemo.a",
                    "%ghost %verify(not md5 size link mtime) %attr(644,root,root) /usr/lib64/pkgconfig/demo.pc",
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib64/pkgconfig/libdemo.so",
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib/demo/libdemo.so.1.0",
                    "%ghost %verify(not md5 size link mtime) %attr(644,root,root) /usr/lib/pkgconfig/demo.pc",
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib/pkgconfig/libdemo.so",
                    "%dir %attr(755,root,root) /usr/lib64/demo",
                    "%dir %attr(755,root,root) /usr/lib/demo",
                ],
                "/usr/share/demo-config",
            ),
            (
                "demo-32bit",
                "x86_64",
                "32bit",
                vec![
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /lib/libdemo.so.1",
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib/demo/libdemo.so.1.0",
                    "%ghost %verify(not md5 size link mtime) %attr(644,root,root) /usr/lib/libdemo.a",
                    "%ghost %verify(not md5 size link mtime) %attr(644,root,root) /usr/lib/pkgconfig/demo.pc",
                    "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib/pkgconfig/libdemo.so",
                    "%dir %attr(755,root,root) /usr/lib/demo",
                ],
                "/usr/share/demo-config",
            ),
        ] {
            let files = format!("{mixed}{config}|33188||0|root|root|4294967295\n");
            let modes = format!("{modes}33188\n");
            let (ok, stderr, spec, files_list) = generation_stub_target(
                &files,
                &modes,
                &[],
                "topdir",
                generated,
                target_arch,
                target_type,
            );
            assert!(ok, "{target_type}: {stderr}");
            let spec = spec.expect("generated spec captured");
            assert!(
                spec.contains(&format!("%package -n {generated}\n")),
                "{target_type}: {spec}"
            );
            assert!(
                spec.contains(&format!("BuildArch: {target_arch}\n")),
                "{target_type}: {spec}"
            );
            // Exact line set: retained files and parent
            // directories with their %ghost/%dir/%attr
            // markers, .pc and pkgconfig payload included as
            // stock carries them, and nothing else -- no
            // dropped-tree entry, filesystem directory, data
            // file, or unselected *-config script.
            let files_list = files_list.expect("generated file list captured");
            let mut lines: Vec<&str> = files_list.lines().collect();
            lines.sort_unstable();
            let mut expected: Vec<&str> = expected;
            expected.sort_unstable();
            assert_eq!(lines, expected, "{target_type}: {files_list}");
            // The same *-config script inside the selected
            // tree drops under the extension filter, as
            // stock drops it: generation completes with the
            // same file list.
            let selected_config = if target_type == "64bit" {
                "/usr/lib64/demo-config"
            } else {
                "/usr/lib/demo-config"
            };
            let files = format!("{mixed}{selected_config}|33188||0|root|root|4294967295\n");
            let (ok, stderr, _spec, files_list) = generation_stub_target(
                &files,
                &modes,
                &[],
                "topdir",
                generated,
                target_arch,
                target_type,
            );
            assert!(ok, "{target_type}: selected *-config refused: {stderr}");
            let files_list = files_list.expect("generated file list captured");
            let mut lines: Vec<&str> = files_list.lines().collect();
            lines.sort_unstable();
            assert_eq!(lines, expected, "{target_type}: {files_list}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_topdir_domain_matches_planning() {
        // Planning accepts a ~top layout topdir (rendered
        // /~top, expansion-safe), so the script accepts the
        // same path instead of planning a step guaranteed to
        // fail after the main build. Paths outside the
        // expansion-safe domain planning validates against
        // still refuse in the script.
        let ghost = "/usr/lib/libok.so|41471|/etc/alternatives/libok.so|64|root|root|4294967256\n";
        let (ok, stderr, spec) = generation_stub_topdir(ghost, "41471\n", &[], "~top");
        assert!(ok, "~top topdir refused: {stderr}");
        assert!(spec.is_some(), "generated spec captured");
        for topdir in ["%top", "a b", "a:~top", "a$b"] {
            let (ok, stderr, _) = generation_stub_topdir(ghost, "41471\n", &[], topdir);
            assert!(!ok, "{topdir} topdir accepted");
            assert!(
                stderr.contains("path is not modelled"),
                "{topdir}: {stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_refuses_unmodelled_records_and_metadata() {
        let ghost = "/usr/lib/libok.so|41471|/etc/alternatives/libok.so|64|root|root|4294967256\n";
        // A pipe or newline in any file-list field breaks the
        // record shape; selection must never silently skip or
        // misread the payload behind it.
        for (files, modes, want) in [
            (
                format!("{ghost}/usr/lib/lib|foo.so|33188||0|root|root|4294967295\n"),
                "41471\n33188\n",
                "file record is not modelled: /usr/lib/lib|foo.so",
            ),
            (
                format!("{ghost}/usr/lib/lib\nfoo.so|33188||0|root|root|4294967295\n"),
                "41471\n33188\n",
                "file record is not modelled: /usr/lib/lib",
            ),
            (
                format!("{ghost}/usr/lib/liblink.so|41471|x|64|root|64|root|root|4294967256\n"),
                "41471\n41471\n",
                "file record is not modelled: /usr/lib/liblink.so",
            ),
            (
                "/usr/lib/libok.so|41471|/etc/alternatives/libok.so|64|x|y|root\n".to_owned(),
                "41471\n",
                "file record is not modelled: /usr/lib/libok.so",
            ),
            // Shape-valid fragments of one crafted filename:
            // the line count alone proves the newline.
            (
                format!(
                    "{ghost}/usr/lib/a|33188||0|root|root|4294967295\n\
                     /usr/lib/libfoo.so|33188||0|root|root|4294967295\n"
                ),
                "41471\n33188\n",
                "file list carries 3 records for 2 files",
            ),
        ] {
            let (ok, stderr, _spec) = generation_stub(&files, modes, &[]);
            assert!(!ok, "{files:?}: accepted");
            assert!(stderr.contains(want), "{files:?}: {stderr}");
        }
        // Dot, parent, and empty path components are
        // noncanonical: concatenated into stage/buildroot
        // paths they escape the modelled directories, for
        // files and directories alike, wherever they sit.
        for (files, modes) in [
            (
                format!("{ghost}/usr/lib/../lib/libevil.so|33188||0|root|root|4294967295\n"),
                "41471\n33188\n",
            ),
            (
                format!("{ghost}/usr/lib/./demo|16877||0|root|root|4294967295\n"),
                "41471\n16877\n",
            ),
            (
                format!("{ghost}/usr/lib/demo/..|16877||0|root|root|4294967295\n"),
                "41471\n16877\n",
            ),
            (
                format!("{ghost}/usr/lib//libevil.so|33188||0|root|root|4294967295\n"),
                "41471\n33188\n",
            ),
            (
                format!("{ghost}/etc/../etc/passwd|33188||0|root|root|4294967295\n"),
                "41471\n33188\n",
            ),
        ] {
            let (ok, stderr, _spec) = generation_stub(&files, modes, &[]);
            assert!(!ok, "{files:?}: accepted");
            assert!(
                stderr.contains("file record is not modelled"),
                "{files:?}: {stderr}"
            );
        }
        // A hidden library name and a parent-relative ghost
        // link target are canonical payload, not components
        // concatenated into a filesystem path.
        let (ok, stderr, _spec) = generation_stub(
            "/usr/lib/.libok.so|41471|../alternatives/libok.so|64|root|root|4294967256\n",
            "41471\n",
            &[],
        );
        assert!(ok, "{stderr}");
        // A dash-prefixed relative ghost target is permitted
        // by the link filter and must be created as a link,
        // not parsed as an ln option.
        let (ok, stderr, _spec, files_list) = generation_stub_target(
            "/usr/lib/libdemo.so|41471|-demo|64|root|root|4294967256\n",
            "41471\n",
            &[],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        assert!(ok, "{stderr}");
        assert!(
            files_list.as_deref().is_some_and(|list| list.contains(
                "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib/libdemo.so"
            )),
            "{files_list:?}"
        );
        // Both extraction commands are checked independently:
        // a producer failing after a complete archive and a
        // failing consumer each refuse.
        for tags in [
            vec![("STUB_RPM2CPIO_EXIT", "1")],
            vec![("STUB_CPIO_EXIT", "1")],
        ] {
            let (ok, _stderr, _spec) = generation_stub(ghost, "41471\n", &tags);
            assert!(!ok, "{tags:?}: accepted");
        }
        // Absent required tags refuse naming the tag instead
        // of generating literal "(none)"; a newline in a
        // single-line tag refuses instead of injecting spec
        // lines; a non-numeric epoch refuses.
        for (tags, want) in [
            (
                vec![("STUB_SUMMARY", "(none)")],
                "source package carries no summary",
            ),
            (
                vec![("STUB_LICENSE", "(none)")],
                "source package carries no license",
            ),
            (
                vec![("STUB_SUMMARY", "demo\nBuildArch: ppc")],
                "summary is not modelled",
            ),
            (vec![("STUB_EPOCH", "1:2")], "epoch is not modelled"),
        ] {
            let (ok, stderr, _spec) = generation_stub(ghost, "41471\n", &tags);
            assert!(!ok, "{tags:?}: accepted");
            assert!(stderr.contains(want), "{tags:?}: {stderr}");
        }
        // Absent optional tags omit and an absent description
        // is an empty body: no literal "(none)" anywhere.
        let (ok, stderr, spec) =
            generation_stub(ghost, "41471\n", &[("STUB_DESCRIPTION", "(none)")]);
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        assert!(!spec.contains("(none)"), "{spec}");
        assert!(!spec.contains("Epoch:"), "{spec}");
        assert!(!spec.contains("Group:"), "{spec}");
        assert!(!spec.contains("URL:"), "{spec}");
        assert!(spec.contains("Summary: demo"), "{spec}");
        assert!(
            spec.contains("%description -n demo-32bit\n\n%install"),
            "{spec}"
        );
        // A backslash sequence and a percent in a tag stay
        // literal in the generated spec: printf, never echo
        // (dash expands \\n into an injected spec line), and
        // % is escaped for macro expansion.
        let (ok, stderr, spec) = generation_stub(
            ghost,
            "41471\n",
            &[("STUB_SUMMARY", r"100% demo\nBuildArch: ppc")],
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        assert!(
            spec.contains(r"Summary: 100%% demo\nBuildArch: ppc"),
            "{spec}"
        );
        assert!(!spec.contains("\nBuildArch: ppc"), "{spec}");
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_metadata_shapes_judged() {
        // The three stock-vs-buildcrab metadata shapes,
        // judged per shape: SOURCERPM provenance matches
        // stock (main package is the original source
        // name/EVR, generated package its subpackage); the
        // ldconfig %post/%postun program pair and the exact
        // EVR -devel Requires deliberately diverge from
        // stock's post-only shell scriptlet and version-only
        // requires. An absent or malformed SOURCERPM
        // refuses instead of inventing provenance.
        let ghost =
            "/usr/lib/libdemo.so.1|41471|/etc/alternatives/libdemo.so.1|64|root|root|4294967256\n";
        let (ok, stderr, spec, _files) = generation_stub_directives(
            ghost,
            "41471\n",
            &[
                ("STUB_NAME", "demo-devel"),
                ("STUB_EPOCH", "2"),
                ("STUB_SOURCERPM", "demo-1-1.src.rpm"),
            ],
            "topdir",
            "demo-devel-32bit",
            "x86_64",
            "32bit",
            "on",
            &["Requires: demo-devel = <evr>"],
            &[
                "%post -n demo-devel-32bit -p /sbin/ldconfig",
                "%postun -n demo-devel-32bit -p /sbin/ldconfig",
            ],
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        for want in [
            "Name: demo\nVersion: 1\nRelease: 1\n",
            "%package -n demo-devel-32bit\nVersion: 1\nRelease: 1\nEpoch: 2\n",
            "Requires: demo-devel = 2:1-1\n",
            "%post -n demo-devel-32bit -p /sbin/ldconfig\n",
            "%postun -n demo-devel-32bit -p /sbin/ldconfig\n",
            "%files -n demo-devel-32bit -f ",
        ] {
            assert!(spec.contains(want), "missing {want:?}: {spec}");
        }
        for bad in [
            "(none)",
            "",
            "demo-1.src.rpm",
            "demo-1-1.rpm",
            "demo 1-1.src.rpm",
        ] {
            let (ok, stderr, _spec) = generation_stub(ghost, "41471\n", &[("STUB_SOURCERPM", bad)]);
            assert!(!ok, "{bad:?}: accepted");
            assert!(
                stderr.contains("SOURCERPM is not modelled"),
                "{bad:?}: {stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_renders_directive_lines() {
        // The generation script renders planning's
        // dependency and scriptlet lines with the built
        // package's EVR substituted for the placeholders,
        // and refuses a dependency line carrying spec syntax
        // or an unknown tag instead of printing it.
        let ghost =
            "/usr/lib/libdemo.so.1|41471|/etc/alternatives/libdemo.so.1|64|root|root|4294967256\n";
        let (ok, stderr, spec, _files) = generation_stub_directives(
            ghost,
            "41471\n",
            &[("STUB_EPOCH", "2")],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
            "off",
            &[
                "Provides: demo-compat = <evr>",
                "Requires: demo = <version>-<release>",
                "Suggests: sug-pkg",
            ],
            &[
                "%post -n demo-32bit",
                "/sbin/ldconfig",
                "echo post-hello <version>",
                "echo post-evr <evr>",
                "%postun -n demo-32bit -p /sbin/ldconfig",
            ],
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        for want in [
            "Autoreqprov: off\n",
            "Provides: demo-compat = 2:1-1\n",
            "Requires: demo = 1-1\n",
            "Suggests: sug-pkg\n",
            "%post -n demo-32bit\n/sbin/ldconfig\necho post-hello 1\necho post-evr 2:1-1\n",
            "%postun -n demo-32bit -p /sbin/ldconfig\n",
        ] {
            assert!(spec.contains(want), "missing {want:?}: {spec}");
        }
        for bad in ["Requires: foo = %{version}", "BuildRequires: foo"] {
            let (ok, stderr, _spec, _files) = generation_stub_directives(
                ghost,
                "41471\n",
                &[],
                "topdir",
                "demo-32bit",
                "x86_64",
                "32bit",
                "on",
                &[bad],
                &["%post -n demo-32bit -p /sbin/ldconfig"],
            );
            assert!(!ok, "{bad:?}: accepted");
            assert!(
                stderr.contains("dependency line is not modelled"),
                "{bad:?}: {stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_carries_changelog() {
        // Stock mkbaselibs copies the source changelog into
        // the generated package. Entries render with the UTC
        // date of the recorded time (rpm stores changelog
        // dates at noon UTC, so the entry time round-trips;
        // stock's localtime rendering shifts the date east
        // of UTC) and % escaped in name and text.
        let ghost = "/usr/lib/libok.so|41471|/etc/alternatives/libok.so|64|root|root|4294967256\n";
        let entries = "Wed Dec 24 12:00:00 2025\u{1e}Jane 100% Doe <jane@example.com> - 1-1\u{1e}\
                       - fix 100% thing\n- second line\u{1f}\
                       Mon Dec  1 12:00:00 2025\u{1e}John Roe <john@example.com> - 0.9-1\u{1e}- initial\u{1f}";
        let (ok, stderr, spec) = generation_stub(
            ghost,
            "41471\n",
            &[
                ("STUB_CHANGELOG", entries),
                ("STUB_CHANGELOG_TIMES", "1766577600\n1764590400\n"),
            ],
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        assert!(
            spec.contains(
                "%changelog\n\
                 * Wed Dec 24 2025 Jane 100%% Doe <jane@example.com> - 1-1\n\
                 - fix 100%% thing\n- second line\n\
                 * Mon Dec 01 2025 John Roe <john@example.com> - 0.9-1\n\
                 - initial\n"
            ),
            "{spec}"
        );
        // No source changelog, no %changelog section.
        let (ok, stderr, spec) = generation_stub(ghost, "41471\n", &[]);
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        assert!(!spec.contains("%changelog"), "{spec}");
        // Unmodelled records refuse instead of silently
        // dropping or mangling an entry: an unparsable
        // date, a newline in the entry name, a text line
        // that would reparse as a new entry, a separator
        // inside a field, and a separator in text forging
        // a well-formed extra entry (the count cross-check
        // against the separate time query catches it).
        for entries in [
            "soon\u{1e}Jane <jane@example.com>\u{1e}- fix\u{1f}",
            "Wed Dec 24 12:00:00 2025\u{1e}Jane\nBuildArch: ppc\u{1e}- fix\u{1f}",
            "Wed Dec 24 12:00:00 2025\u{1e}Jane <jane@example.com>\u{1e}* Wed Dec 24 2025 Eve <eve@example.com>\u{1f}",
            "Wed Dec 24 12:00:00 2025\u{1e}Jane\u{1e}fix\u{1e}more\u{1f}",
            "Wed Dec 24 12:00:00 2025\u{1e}Jane <jane@example.com>\u{1e}- fix\u{1f}\
             Mon Dec  1 12:00:00 2025\u{1e}Eve <eve@example.com>\u{1e}- forged\u{1f}",
            "Wed Dec 24 12:00:00 2025\u{1e}Jane <jane@example.com>\u{1e}- fix\u{1f}\u{1f}",
        ] {
            let (ok, stderr, _spec) = generation_stub(
                ghost,
                "41471\n",
                &[
                    ("STUB_CHANGELOG", entries),
                    ("STUB_CHANGELOG_TIMES", "1766577600\n"),
                ],
            );
            assert!(!ok, "{entries:?}: accepted");
            assert!(
                stderr.contains("changelog record is not modelled"),
                "{entries:?}: {stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_carries_stock_filter_and_relocates_config() {
        // Stock global filter (+.*/lib(64|ilp32)?/.*\\.(so.*|o|a|la|pc),
        // 32bit -/lib64/) carries library payload outside the
        // top library directories, and the global config rule
        // relocates *bin*-config scripts (kde-config excluded)
        // to /usr/lib/baselibs-32bit/bin. Dropping either
        // silently loses payload stock generates. Parent
        // directories are stock-shaped: 0755 root, filesystem
        // directories unowned. A relocated-name collision
        // refuses instead of stock's silent overwrite.
        let files = "/usr/lib/libdemo.so.1|33188||0|root|root|4294967295\n\
                     /opt/demo/lib/libopt.so.1|33188||0|root|root|4294967295\n\
                     /usr/libilp32/libilp.so.1|33188||0|root|root|4294967295\n\
                     /opt/demo/lib64/libwrong.so.1|33188||0|root|root|4294967295\n\
                     /usr/bin/demo-config|33261||0|root|root|4294967295\n\
                     /usr/bin/kde-config|33261||0|root|root|4294967295\n\
                     /usr/bin/demo-helper|33261||0|root|root|4294967295\n";
        let modes = "33188\n33188\n33188\n33188\n33261\n33261\n33261\n";
        let (ok, stderr, _spec, files_list) =
            generation_stub_target(files, modes, &[], "topdir", "demo-32bit", "x86_64", "32bit");
        assert!(ok, "{stderr}");
        let files_list = files_list.expect("generated file list captured");
        let mut lines: Vec<&str> = files_list.lines().collect();
        lines.sort_unstable();
        let mut expected = vec![
            "%attr(644,root,root) /opt/demo/lib/libopt.so.1",
            "%attr(644,root,root) /usr/lib/libdemo.so.1",
            "%attr(644,root,root) /usr/libilp32/libilp.so.1",
            "%attr(755,root,root) /usr/lib/baselibs-32bit/bin/demo-config",
            "%dir %attr(755,root,root) /opt/demo",
            "%dir %attr(755,root,root) /opt/demo/lib",
            "%dir %attr(755,root,root) /usr/lib/baselibs-32bit",
            "%dir %attr(755,root,root) /usr/lib/baselibs-32bit/bin",
            "%dir %attr(755,root,root) /usr/libilp32",
        ];
        expected.sort_unstable();
        assert_eq!(lines, expected, "{files_list}");
        // Config-only generation: stock generates the package
        // carrying just the relocated script.
        let (ok, stderr, _spec, files_list) = generation_stub_target(
            "/usr/bin/demo-config|33261||0|root|root|4294967295\n",
            "33261\n",
            &[],
            "topdir",
            "demo-devel-32bit",
            "x86_64",
            "32bit",
        );
        assert!(ok, "config-only: {stderr}");
        assert!(
            files_list
                .as_deref()
                .is_some_and(|list| list.contains("/usr/lib/baselibs-32bit/bin/demo-config")),
            "{files_list:?}"
        );
        // *-config shapes stock neither carries nor
        // relocates -- kde-config, a ghost bin-config, a
        // non-bin config in a library tree -- drop under
        // the extension filter; generation completes
        // carrying just the library, as stock generates.
        let (ok, stderr, _spec, files_list) = generation_stub_target(
            "/usr/lib/libdemo.so.1|33188||0|root|root|4294967295\n\
             /usr/lib/kde-config|33261||0|root|root|4294967295\n\
             /usr/lib/bin/demo-config|33261||64|root|root|4294967256\n\
             /usr/lib/demo/demo-config|33261||0|root|root|4294967295\n",
            "33188\n33261\n33261\n33261\n",
            &[],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        assert!(ok, "unrelocated *-config in lib tree: {stderr}");
        let files_list = files_list.expect("generated file list captured");
        assert_eq!(
            files_list.lines().collect::<Vec<_>>(),
            vec!["%attr(644,root,root) /usr/lib/libdemo.so.1"],
            "{files_list}"
        );
        // Two scripts relocating to one name refuse.
        let (ok, stderr, _spec, _files_list) = generation_stub_target(
            "/usr/lib/libdemo.so.1|33188||0|root|root|4294967295\n\
             /usr/bin/demo-config|33261||0|root|root|4294967295\n\
             /opt/demo/bin/demo-config|33261||0|root|root|4294967295\n",
            "33188\n33261\n33261\n",
            &[],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        assert!(!ok, "relocated collision accepted");
        assert!(stderr.contains("demo-config"), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_carries_stock_preamble() {
        // Stock mkbaselibs carries the source preamble
        // (Distribution, Vendor, Packager, and the Disturl
        // stamp as a macro define) into the generated
        // package and disables install-post processing in
        // the generated spec, so root brp scripts do not
        // reprocess the already-built payload. Dropping the
        // tags silently loses the provenance the dual-run
        // comparator compares verbatim.
        let ghost =
            "/usr/lib/libdemo.so.1|41471|/etc/alternatives/libdemo.so.1|64|root|root|4294967256\n";
        let (ok, stderr, spec) = generation_stub(
            ghost,
            "41471\n",
            &[
                ("STUB_DISTRIBUTION", "openSUSE:Factory"),
                ("STUB_VENDOR", "obs://build.opensuse.org/openSUSE:Factory"),
                ("STUB_PACKAGER", "https://bugs.opensuse.org"),
                (
                    "STUB_DISTURL",
                    "obs://build.opensuse.org/openSUSE:Factory/demo/abc123-demo-1-1",
                ),
            ],
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        for want in [
            "Distribution: openSUSE:Factory\n",
            "Vendor: obs://build.opensuse.org/openSUSE:Factory\n",
            "Packager: https://bugs.opensuse.org\n",
            "%define disturl obs://build.opensuse.org/openSUSE:Factory/demo/abc123-demo-1-1\n",
            "%define __os_install_post %{nil}\n",
        ] {
            assert!(spec.contains(want), "missing {want:?}: {spec}");
        }
        // Absent optional preamble tags omit, never literal
        // "(none)"; a newline in one refuses instead of
        // injecting spec lines.
        let (ok, stderr, spec) = generation_stub(ghost, "41471\n", &[]);
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        for absent in ["Distribution:", "Vendor:", "Packager:", "%define disturl"] {
            assert!(!spec.contains(absent), "{absent:?} present: {spec}");
        }
        assert!(
            spec.contains("%define __os_install_post %{nil}\n"),
            "{spec}"
        );
        let (ok, stderr, _spec) =
            generation_stub(ghost, "41471\n", &[("STUB_VENDOR", "demo\nBuildArch: ppc")]);
        assert!(!ok, "newline vendor accepted");
        assert!(stderr.contains("vendor is not modelled"), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_carries_file_flags_and_verify() {
        // Carried payload keeps its file-flag and verify
        // metadata exactly: every %config variant (stock
        // mkbaselibs renders either of missingok/noreplace
        // as both, silently adding the other bit -- the
        // exact carry is the deliberate divergence),
        // %doc/%license/%readme/%ghost, and %verify in both
        // the positive and the not-bit-inverted form,
        // caps included (stock drops the caps bit).
        // Relocated *-config scripts carry theirs too; a
        // dropped file's flags drop with the file.
        let files = "/usr/lib/libboth.pc|33188||25|root|root|4294967295\n\
                     /usr/lib/libnoreplace.pc|33188||17|root|root|4294967295\n\
                     /usr/lib/libmissingok.pc|33188||9|root|root|4294967295\n\
                     /usr/lib/libplain.pc|33188||1|root|root|4294967295\n\
                     /usr/lib/libdoc.so|33188||2|root|root|4294967039\n\
                     /usr/lib/liblicense.so|33188||128|root|root|256\n\
                     /usr/lib/libreadme.so|33188||256|root|root|0\n\
                     /usr/lib/libghost.so|41471|libghost.so.1|64|root|root|4294967256\n\
                     /usr/lib/libcombo.so|33188||386|root|root|3\n\
                     /usr/lib/libdropped.txt|33188||4|root|root|32768\n\
                     /usr/bin/demo-config|33261||0|root|root|4294967263\n";
        let modes = "33188\n33188\n33188\n33188\n33188\n33188\n33188\n41471\n33188\n33188\n33261\n";
        let (ok, stderr, _spec, files_list) =
            generation_stub_target(files, modes, &[], "topdir", "demo-32bit", "x86_64", "32bit");
        assert!(ok, "{stderr}");
        let files_list = files_list.expect("generated file list captured");
        let mut lines: Vec<&str> = files_list.lines().collect();
        lines.sort_unstable();
        let mut expected = vec![
            "%config(missingok noreplace) %attr(644,root,root) /usr/lib/libboth.pc",
            "%config(noreplace) %attr(644,root,root) /usr/lib/libnoreplace.pc",
            "%config(missingok) %attr(644,root,root) /usr/lib/libmissingok.pc",
            "%config %attr(644,root,root) /usr/lib/libplain.pc",
            "%doc %verify(not caps) %attr(644,root,root) /usr/lib/libdoc.so",
            "%license %verify(caps) %attr(644,root,root) /usr/lib/liblicense.so",
            "%readme %verify() %attr(644,root,root) /usr/lib/libreadme.so",
            "%ghost %verify(not md5 size link mtime) %attr(-,root,root) /usr/lib/libghost.so",
            "%doc %license %readme %verify(md5 size) %attr(644,root,root) /usr/lib/libcombo.so",
            "%verify(not mtime) %attr(755,root,root) /usr/lib/baselibs-32bit/bin/demo-config",
            "%dir %attr(755,root,root) /usr/lib/baselibs-32bit",
            "%dir %attr(755,root,root) /usr/lib/baselibs-32bit/bin",
        ];
        expected.sort_unstable();
        assert_eq!(lines, expected, "{files_list}");
        // Flag bits with no exact directive rendering --
        // icon, specfile, pubkey, artifact, an unused bit,
        // and missingok/noreplace without the config bit
        // stock would silently add -- refuse naming the
        // path and the flags instead of dropping silently
        // as stock does.
        for flags in [4, 32, 2048, 4096, 512, 8, 16] {
            let files = format!("/usr/lib/libx.so|33188||{flags}|root|root|4294967295\n");
            let (ok, stderr, _spec) = generation_stub(&files, "33188\n", &[]);
            assert!(!ok, "flags {flags}: accepted");
            assert!(
                stderr.contains(&format!(
                    "file flags are not modelled: /usr/lib/libx.so (flags {flags})"
                )),
                "flags {flags}: {stderr}"
            );
        }
        // Verify values no %verify form renders exactly --
        // a contexts bit in either form, and ghost values
        // rpmbuild's ghost adjustment cannot produce (the
        // all-bits value, a positive ghost-bit value, an
        // inverted form missing the ghost bits) -- refuse
        // naming the path and the value.
        for (flags, verify) in [
            (0, 32768u32),
            (0, 4294934527u32),
            (64, 4294967295u32),
            (64, 1u32),
            (64, 4294967039u32),
        ] {
            let files = format!("/usr/lib/libx.so|33188||{flags}|root|root|{verify}\n");
            let (ok, stderr, _spec) = generation_stub(&files, "33188\n", &[]);
            assert!(!ok, "flags {flags} verify {verify}: accepted");
            assert!(
                stderr.contains(&format!(
                    "file verify flags are not modelled: /usr/lib/libx.so (verify {verify})"
                )),
                "flags {flags} verify {verify}: {stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_carries_prefixes_icon_and_caps() {
        // Per-shape judgement for the metadata stock
        // mkbaselibs drops or mangles: every Prefixes entry
        // carries exactly (stock carries the first only and
        // silently drops the rest), a GIF/XPM icon carries
        // exactly (stock queries only the legacy ICON tag,
        // which it emits as spec text, and drops the GIF/XPM
        // tags rpmbuild actually writes), and file
        // capabilities carry on the payload file (stock
        // never queries FILECAPS, silently dropping them --
        // a deliberate divergence from that silent drop).
        let regular = "/usr/lib/demo/libdemo.so.1.0|33188||0|root|root|4294967295\n";
        let (ok, stderr, spec, files_list) = generation_stub_target(
            regular,
            "33188\n",
            &[
                ("STUB_PREFIXES", "/usr\n/opt/demo\n"),
                ("STUB_GIF", "474946383961"),
                ("STUB_FILECAPS", "cap_net_bind_service=ep\n"),
            ],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        for want in ["Prefixes: /usr /opt/demo\n", "Icon: baselibs-icon.gif\n"] {
            assert!(spec.contains(want), "missing {want:?}: {spec}");
        }
        let files_list = files_list.expect("files list captured");
        assert!(
            files_list.contains(
                "%caps(cap_net_bind_service=ep) %attr(644,root,root) \
                 /usr/lib/demo/libdemo.so.1.0"
            ),
            "{files_list}"
        );
        // The sibling shapes carry the same way: an XPM
        // icon, the root prefix, a percent in a prefix
        // (escaped for macro expansion), and capabilities
        // on a relocated *-config script.
        let (ok, stderr, spec, files_list) = generation_stub_target(
            "/usr/bin/demo-config|33261||0|root|root|4294967295\n",
            "33261\n",
            &[
                ("STUB_PREFIXES", "/\n/opt/100%demo\n"),
                ("STUB_XPM", "2f2a2058504d202a2f"),
                ("STUB_FILECAPS", "cap_chown=p\n"),
            ],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        assert!(ok, "{stderr}");
        let spec = spec.expect("generated spec captured");
        for want in ["Prefixes: / /opt/100%%demo\n", "Icon: baselibs-icon.xpm\n"] {
            assert!(spec.contains(want), "missing {want:?}: {spec}");
        }
        let files_list = files_list.expect("files list captured");
        assert!(
            files_list.contains(
                "%caps(cap_chown=p) %attr(755,root,root) \
                 /usr/lib/baselibs-32bit/bin/demo-config"
            ),
            "{files_list}"
        );
        // Unmodelled shapes refuse naming the shape instead
        // of dropping or mangling it: the legacy ICON tag
        // stock emits as spec text, two icon tags at once,
        // a non-hex or odd-length icon payload, a relative,
        // trailing-slash, or space-carrying prefix (a space
        // would split into two prefixes in the spec), a
        // capability record carrying spec syntax, a
        // capability count that does not join to the file
        // list, and capabilities on a %ghost payload.
        let ghost = "/usr/lib/libdemo.so.1|41471|libdemo.so.1.0|64|root|root|4294967256\n";
        for (files, modes, tags, want) in [
            (
                regular,
                "33188\n",
                vec![("STUB_ICON", "474946")],
                "legacy ICON tag is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_GIF", "474946"), ("STUB_XPM", "2f2a")],
                "multiple icon tags are not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_GIF", "474")],
                "icon is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_XPM", "not-hex!")],
                "icon is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_PREFIXES", "relative\n")],
                "prefix is not modelled: relative",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_PREFIXES", "/usr/\n")],
                "prefix is not modelled: /usr/",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_PREFIXES", "/opt/demo extra\n")],
                "prefix is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_PREFIXES", "/a//b\n")],
                "prefix is not modelled: /a//b",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILECAPS", "cap_x=ep) %post\n")],
                "file record is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILECAPS", "cap_chown=p\ncap_sys_admin=p\n")],
                "capability list carries 2 records for 1 files",
            ),
            (
                ghost,
                "41471\n",
                vec![("STUB_FILECAPS", "cap_net_bind_service=ep\n")],
                "capabilities on ghost payload: /usr/lib/libdemo.so.1",
            ),
        ] {
            let (ok, stderr, _spec) = generation_stub(files, modes, &tags);
            assert!(!ok, "{tags:?}: accepted");
            assert!(stderr.contains(want), "{tags:?}: {stderr}");
        }
    }

    #[test]
    fn generation_script_prefixes_icon_caps_end_to_end() {
        // End to end where the root tools exist: a source
        // package carrying two prefixes, a GIF icon, and a
        // capability-carrying library generates a package
        // carrying all three exactly.
        if !host_rpmbuild_builds_x86_64() {
            return;
        }
        for tool in ["rpmbuild", "rpm", "rpm2cpio", "cpio"] {
            if std::process::Command::new(tool)
                .arg("--version")
                .output()
                .is_err()
            {
                return;
            }
        }
        let (dir, _summary) = fixture(SPEC, None);
        let topdir = dir.path().join("topdir");
        for sub in ["SPECS", "RPMS", "BUILD", "BUILDROOT", "SOURCES", "SRPMS"] {
            std::fs::create_dir_all(topdir.join(sub)).unwrap();
        }
        let gif: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\
                           \xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\
                           \x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";
        std::fs::write(topdir.join("SOURCES/demo.gif"), gif).unwrap();
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\n\
                    License: MIT\nBuildArch: x86_64\n\
                    Prefixes: /usr /opt/demo\nIcon: demo.gif\n\n\
                    %description\ndemo\n\n%install\n\
                    mkdir -p %{buildroot}/usr/lib/demo\n\
                    echo payload > %{buildroot}/usr/lib/demo/libdemo.so.1.0\n\n\
                    %files\n\
                    %caps(cap_net_bind_service=+ep) \
                    /usr/lib/demo/libdemo.so.1.0\n";
        std::fs::write(topdir.join("SPECS/demo.spec"), spec).unwrap();
        let run = |args: &[&str]| {
            let output = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        run(&[
            "rpmbuild",
            "-bb",
            "--target",
            "x86_64",
            "--define",
            &format!("_topdir {}", topdir.display()),
            topdir.join("SPECS/demo.spec").to_str().unwrap(),
        ]);
        let source = topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm");
        run(&[
            "/bin/sh",
            "-c",
            BASELIBS_GENERATION_SCRIPT,
            "buildcrab-baselibs",
            topdir.to_str().unwrap(),
            source.to_str().unwrap(),
            "demo-32bit",
            "x86_64",
            "32bit",
            "on",
            "0",
            "2",
            "%post -n demo-32bit -p /sbin/ldconfig",
            "%postun -n demo-32bit -p /sbin/ldconfig",
            "",
            "/usr/lib/baselibs-32bit/bin",
            "",
            "0",
        ]);
        let generated = topdir.join("RPMS/x86_64/demo-32bit-1-1.x86_64.rpm");
        assert!(generated.is_file(), "generated rpm built");
        let prefixes = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "[%{PREFIXES}\n]",
            generated.to_str().unwrap(),
        ]);
        assert_eq!(prefixes, "/usr\n/opt/demo\n");
        let source_gif = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "%{GIF}",
            source.to_str().unwrap(),
        ]);
        let generated_gif = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "%{GIF}",
            generated.to_str().unwrap(),
        ]);
        assert_ne!(source_gif.trim(), "(none)");
        assert_eq!(generated_gif, source_gif);
        let caps = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "[%{FILENAMES}|%{FILECAPS}\n]",
            generated.to_str().unwrap(),
        ]);
        assert!(
            caps.contains("/usr/lib/demo/libdemo.so.1.0|cap_net_bind_service=ep"),
            "{caps}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn generation_script_carries_owner_lang_and_hardlinks() {
        // Carried payload keeps its owner and group exactly
        // as stock mkbaselibs renders them (%attr user/group,
        // relocated *-config included) instead of refusing a
        // non-root owner, hardlinked payload stays one
        // hardlink group, and file lang metadata carries
        // where stock drops FILELANGS silently -- a
        // deliberate divergence from that silent drop, like
        // file capabilities.
        let files = "/usr/lib/demo/libdemo.so.1.0|33261||0|daemon|games|4294967295\n\
                     /usr/lib/demo/libdemo.so.1|33261||0|daemon|games|4294967295\n\
                     /usr/lib/demo/liblang.so|33188||0|bin|daemon|4294967295\n\
                     /usr/bin/demo-config|33261||0|daemon|games|4294967295\n";
        let (ok, stderr, _spec, files_list) = generation_stub_target(
            files,
            "33261\n33261\n33188\n33261\n",
            &[
                ("STUB_FILELANGS", "\n\nde:fr\n\n"),
                ("STUB_FILEINODES", "7|1\n7|1\n8|1\n9|1\n"),
            ],
            "topdir",
            "demo-32bit",
            "x86_64",
            "32bit",
        );
        assert!(ok, "{stderr}");
        let files_list = files_list.expect("files list captured");
        for want in [
            "%attr(755,daemon,games) /usr/lib/demo/libdemo.so.1.0",
            "%attr(755,daemon,games) /usr/lib/demo/libdemo.so.1",
            "%lang(de:fr) %attr(644,bin,daemon) /usr/lib/demo/liblang.so",
            "%attr(755,daemon,games) /usr/lib/baselibs-32bit/bin/demo-config",
        ] {
            assert!(files_list.contains(want), "missing {want:?}: {files_list}");
        }
        // Unmodelled shapes refuse naming the shape instead
        // of injecting spec syntax or dropping metadata: an
        // owner or group carrying spec syntax, a lang value
        // carrying spec syntax or a malformed lang list, a
        // lang or inode count that does not join to the
        // file list, and a hardlink group carrying a %ghost
        // member in either order (the ghost content is not
        // in the payload, so the group cannot be recreated
        // exactly).
        let regular = "/usr/lib/demo/libdemo.so.1.0|33188||0|root|root|4294967295\n";
        for (files, modes, tags, want) in [
            (
                "/usr/lib/demo/libdemo.so.1.0|33188||0|daemon) %post|root|4294967295\n",
                "33188\n",
                vec![],
                "owner is not modelled",
            ),
            (
                "/usr/lib/demo/libdemo.so.1.0|33188||0|root|games,root|4294967295\n",
                "33188\n",
                vec![],
                "owner is not modelled",
            ),
            (
                "/usr/lib/demo/libdemo.so.1.0|33188||0|-|root|4294967295\n",
                "33188\n",
                vec![],
                "owner is not modelled",
            ),
            (
                "/usr/lib/demo/libdemo.so.1.0|33188||0|-daemon|root|4294967295\n",
                "33188\n",
                vec![],
                "owner is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILELANGS", "de) %post\n")],
                "lang is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILELANGS", "-de\n")],
                "lang is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILELANGS", "de:\n")],
                "lang is not modelled",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILELANGS", "de\nfr\n")],
                "lang list carries 2 records for 1 files",
            ),
            (
                regular,
                "33188\n",
                vec![("STUB_FILEINODES", "7|1\n8|1\n")],
                "inode list carries 2 records for 1 files",
            ),
            (
                "/usr/lib/demo/libdemo.so.1.0|33188||0|root|root|4294967295\n\
                 /usr/lib/demo/libghost.so|33188||64|root|root|4294967256\n",
                "33188\n33188\n",
                vec![("STUB_FILEINODES", "7|1\n7|1\n")],
                "hardlink group carries ghost payload",
            ),
            (
                "/usr/lib/demo/libghost.so|33188||64|root|root|4294967256\n\
                 /usr/lib/demo/libdemo.so.1.0|33188||0|root|root|4294967295\n",
                "33188\n33188\n",
                vec![("STUB_FILEINODES", "7|1\n7|1\n")],
                "hardlink group carries ghost payload",
            ),
        ] {
            let (ok, stderr, _spec) = generation_stub(files, modes, &tags);
            assert!(!ok, "{files:?} {tags:?}: accepted");
            assert!(stderr.contains(want), "{files:?} {tags:?}: {stderr}");
        }
    }

    #[test]
    fn generation_script_owner_lang_hardlink_end_to_end() {
        // End to end where the root tools exist: a source
        // package carrying a non-root-owned hardlinked
        // library pair, a %lang library, a non-root-owned
        // relocated *-config script, and a %lang %ghost
        // symlink generates a package carrying owner, group,
        // lang, and the hardlink grouping exactly.
        if !host_rpmbuild_builds_x86_64() {
            return;
        }
        for tool in ["rpmbuild", "rpm", "rpm2cpio", "cpio"] {
            if std::process::Command::new(tool)
                .arg("--version")
                .output()
                .is_err()
            {
                return;
            }
        }
        let (dir, _summary) = fixture(SPEC, None);
        let topdir = dir.path().join("topdir");
        for sub in ["SPECS", "RPMS", "BUILD", "BUILDROOT", "SOURCES", "SRPMS"] {
            std::fs::create_dir_all(topdir.join(sub)).unwrap();
        }
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\n\
                    License: MIT\nBuildArch: x86_64\n\n\
                    %description\ndemo\n\n%install\n\
                    mkdir -p %{buildroot}/usr/lib/demo %{buildroot}/usr/bin\n\
                    echo payload > %{buildroot}/usr/lib/demo/libdemo.so.1.0\n\
                    ln %{buildroot}/usr/lib/demo/libdemo.so.1.0 \
                    %{buildroot}/usr/lib/demo/libdemo.so.1\n\
                    echo lang > %{buildroot}/usr/lib/demo/liblang.so\n\
                    ln -s libdemo.so.1.0 %{buildroot}/usr/lib/libdemo.so\n\
                    printf '#!/bin/sh\\n' > %{buildroot}/usr/bin/demo-config\n\
                    chmod +x %{buildroot}/usr/bin/demo-config\n\n%files\n\
                    %attr(755,daemon,games) /usr/lib/demo/libdemo.so.1.0\n\
                    %attr(755,daemon,games) /usr/lib/demo/libdemo.so.1\n\
                    %lang(de:fr) %attr(644,bin,daemon) \
                    /usr/lib/demo/liblang.so\n\
                    %lang(de) %ghost %attr(-,daemon,games) /usr/lib/libdemo.so\n\
                    %attr(755,daemon,games) /usr/bin/demo-config\n";
        std::fs::write(topdir.join("SPECS/demo.spec"), spec).unwrap();
        let run = |args: &[&str]| {
            let output = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        run(&[
            "rpmbuild",
            "-bb",
            "--target",
            "x86_64",
            "--define",
            &format!("_topdir {}", topdir.display()),
            topdir.join("SPECS/demo.spec").to_str().unwrap(),
        ]);
        let source = topdir.join("RPMS/x86_64/demo-1-1.x86_64.rpm");
        run(&[
            "/bin/sh",
            "-c",
            BASELIBS_GENERATION_SCRIPT,
            "buildcrab-baselibs",
            topdir.to_str().unwrap(),
            source.to_str().unwrap(),
            "demo-32bit",
            "x86_64",
            "32bit",
            "on",
            "0",
            "2",
            "%post -n demo-32bit -p /sbin/ldconfig",
            "%postun -n demo-32bit -p /sbin/ldconfig",
            "",
            "/usr/lib/baselibs-32bit/bin",
            "",
            "0",
        ]);
        let generated = topdir.join("RPMS/x86_64/demo-32bit-1-1.x86_64.rpm");
        assert!(generated.is_file(), "generated rpm built");
        let owners = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "[%{FILENAMES}|%{FILEUSERNAME}|%{FILEGROUPNAME}\n]",
            generated.to_str().unwrap(),
        ]);
        for want in [
            "/usr/lib/demo/libdemo.so.1.0|daemon|games",
            "/usr/lib/demo/libdemo.so.1|daemon|games",
            "/usr/lib/demo/liblang.so|bin|daemon",
            "/usr/lib/libdemo.so|daemon|games",
            "/usr/lib/baselibs-32bit/bin/demo-config|daemon|games",
        ] {
            assert!(owners.contains(want), "missing {want:?}: {owners}");
        }
        let langs = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "[%{BASENAMES}|%{FILELANGS}\n]",
            generated.to_str().unwrap(),
        ]);
        for want in ["liblang.so|de:fr", "libdemo.so|de"] {
            assert!(langs.contains(want), "missing {want:?}: {langs}");
        }
        let inodes = run(&[
            "rpm",
            "-qp",
            "--queryformat",
            "[%{BASENAMES}|%{FILEINODES}\n]",
            generated.to_str().unwrap(),
        ]);
        let inode_of = |name: &str| {
            inodes
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name}|")))
                .unwrap_or_else(|| panic!("{name} in {inodes}"))
                .to_owned()
        };
        assert_eq!(inode_of("libdemo.so.1.0"), inode_of("libdemo.so.1"));
        assert_ne!(inode_of("libdemo.so.1.0"), inode_of("liblang.so"));
    }

    #[test]
    fn baselibs_corpus_fixture_generates_32bit_on_i586() {
        // The corpus baselibs fixture is the one baselibs
        // leg shape, harness upload and unit test alike:
        // narrowed naming generates the 32bit package for
        // x86_64 on i586, is the stock no-op on x86_64, and
        // refuses beside debuginfo generation.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/obs-harness/corpus/baselibs");
        let spec = std::fs::read_to_string(dir.join("buildcrab-baselibs.spec")).unwrap();
        let summary = parse_spec(&spec).unwrap();
        let packages = baselibs_generation(
            &dir,
            Path::new("buildcrab-baselibs.spec"),
            &summary,
            "i586",
            false,
        )
        .unwrap();
        assert_eq!(
            packages,
            [BaselibsPackage {
                source: "buildcrab-baselibs".into(),
                generated: "buildcrab-baselibs-32bit".into(),
                target_arch: "x86_64".into(),
                target_type: "32bit".into(),
                autoreqprov: true,
                dependencies: Vec::new(),
                scriptlets: vec![
                    "%post -n buildcrab-baselibs-32bit -p /sbin/ldconfig".into(),
                    "%postun -n buildcrab-baselibs-32bit -p /sbin/ldconfig".into(),
                ],
                prefix: String::new(),
                configdir: "/usr/lib/baselibs-32bit/bin".into(),
                legacy_version: String::new(),
                rules: Vec::new(),
            }]
        );
        assert!(
            baselibs_generation(
                &dir,
                Path::new("buildcrab-baselibs.spec"),
                &summary,
                "x86_64",
                false,
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            baselibs_generation(
                &dir,
                Path::new("buildcrab-baselibs.spec"),
                &summary,
                "i586",
                true,
            )
            .is_err()
        );
    }
}
