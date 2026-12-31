//! Dependency expansion: typed recipe and buildconfig inputs to
//! the job graph plus per-job buildinfo.
//!
//! The caller parses recipe text and buildconfig text into the
//! typed inputs here; expansion never parses either. Capability
//! names, EVR spellings, and EVR ordering are
//! `opensuse-spec-model`'s: a name or bound that grammar refuses
//! is refused here, never widened. Rich (boolean) dependencies,
//! transitive install closure over repository packages, and
//! non-RPM version orderings are unmodelled: the first two are
//! caller work feeding this layer, the last is refused by the
//! EVR grammar instead of guessed.
//!
//! Choice is deterministic and backtracking: requirements are
//! considered in rendered order, candidates in ranked order
//! (buildconfig `Prefer`, then a recipe in the input set over a
//! repository package, then highest satisfying provide EVR, then
//! highest package EVR, then name, exact arch over `noarch`, then
//! identity), and the first complete assignment with no conflict
//! wins. Input order never changes the output; `Prefer` order is
//! the one order that carries meaning. A package name is judged
//! by the capability grammar alone: spec-model exposes no public
//! package-name predicate, so a capability-shaped name that is
//! not a package name (`/usr/bin/foo`, `pkgconfig(foo)`) is the
//! caller's to refuse, never a charset hand-rolled here.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use opensuse_spec_model::capability::Capability;
use opensuse_spec_model::version::{Evr, compare_dependency_evr};
use serde::{Deserialize, Serialize};

use crate::graph::{Constraints, JobId, JobSpec};
use crate::{SchedulerError, validate_name};

/// Comparison a versioned capability carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionOp {
    /// `<`
    Less,
    /// `<=`
    LessEq,
    /// `=`
    Equal,
    /// `>=`
    GreaterEq,
    /// `>`
    Greater,
}

impl VersionOp {
    fn matches(self, ordering: Ordering) -> bool {
        match self {
            VersionOp::Less => ordering == Ordering::Less,
            VersionOp::LessEq => ordering != Ordering::Greater,
            VersionOp::Equal => ordering == Ordering::Equal,
            VersionOp::GreaterEq => ordering != Ordering::Less,
            VersionOp::Greater => ordering == Ordering::Greater,
        }
    }
}

impl std::fmt::Display for VersionOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VersionOp::Less => "<",
            VersionOp::LessEq => "<=",
            VersionOp::Equal => "=",
            VersionOp::GreaterEq => ">=",
            VersionOp::Greater => ">",
        })
    }
}

/// One capability reference: a name, optionally bounded by a
/// comparison and an EVR. Used for build requirements, provides,
/// and conflicts alike; the role decides which bounds are
/// modelled. A provide bound is `=` or absent, because a provide
/// names the EVR it satisfies at, not a range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRef {
    /// Capability name, as recorded.
    pub name: String,
    /// Comparison, present exactly when `evr` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<VersionOp>,
    /// EVR bound, present exactly when `op` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evr: Option<String>,
}

impl CapabilityRef {
    /// An unversioned capability reference.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            op: None,
            evr: None,
        }
    }

    /// A versioned capability reference.
    pub fn bounded(name: &str, op: VersionOp, evr: &str) -> Self {
        Self {
            name: name.to_owned(),
            op: Some(op),
            evr: Some(evr.to_owned()),
        }
    }

    fn validate(&self, field: &'static str) -> Result<(), SchedulerError> {
        if self.op.is_some() != self.evr.is_some() {
            return Err(SchedulerError::InvalidField {
                field,
                reason: "must carry a comparison and an EVR together or neither",
            });
        }
        // The shared capability grammar judges the name charset
        // and the EVR spelling; a rich dependency name or a
        // malformed bound parses as nothing and is refused.
        match Capability::parse(&self.to_string()) {
            Some(parsed)
                if parsed.name == self.name && parsed.evr.as_deref() == self.evr.as_deref() =>
            {
                Ok(())
            }
            _ => Err(SchedulerError::InvalidField {
                field,
                reason: "is not a plain capability with a valid EVR bound",
            }),
        }
    }

    fn validate_provide(&self) -> Result<(), SchedulerError> {
        self.validate("provides")?;
        if matches!(self.op, Some(op) if op != VersionOp::Equal) {
            return Err(SchedulerError::InvalidField {
                field: "provides",
                reason: "must be unversioned or bounded with =",
            });
        }
        Ok(())
    }
}

impl std::fmt::Display for CapabilityRef {
    /// `name`, or `name op evr`. A hand-built mismatched bound
    /// renders both parts as written, text validation refuses,
    /// never the bare name with the bound dropped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.op, &self.evr) {
            (Some(op), Some(evr)) => write!(f, "{} {op} {evr}", self.name),
            (Some(op), None) => write!(f, "{} {op}", self.name),
            (None, Some(evr)) => write!(f, "{} {evr}", self.name),
            (None, None) => f.write_str(&self.name),
        }
    }
}

/// One recipe to build, as typed expansion input. The implicit
/// provide `name = evr` always holds beside `provides`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipePackage {
    /// Job id this recipe expands to.
    pub id: JobId,
    /// Package name the recipe produces.
    pub name: String,
    /// Package EVR the recipe produces.
    pub evr: String,
    /// Architecture name; the input arch or `noarch`.
    pub arch: String,
    /// Higher dispatches first; ties break by job id.
    #[serde(default)]
    pub priority: i32,
    /// Worker requirements, carried onto the job.
    #[serde(default)]
    pub constraints: Constraints,
    /// Build requirements to expand.
    #[serde(default)]
    pub build_requires: Vec<CapabilityRef>,
    /// Provides beside the implicit `name = evr`.
    #[serde(default)]
    pub provides: Vec<CapabilityRef>,
    /// Capabilities this package must not be selected beside
    /// when another job build-requires it. The recipe output is
    /// not in its own selected set, so these never block the
    /// recipe's own build dependencies.
    #[serde(default)]
    pub conflicts: Vec<CapabilityRef>,
}

/// One already-built package a requirement can be satisfied from.
/// The implicit provide `name = evr` always holds beside
/// `provides`. Its own requirements are not expanded: transitive
/// install closure is caller work, not modelled here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryPackage {
    /// Package name.
    pub name: String,
    /// Package EVR.
    pub evr: String,
    /// Architecture name; the input arch or `noarch` to be
    /// eligible, anything else is never chosen.
    pub arch: String,
    /// Provides beside the implicit `name = evr`.
    #[serde(default)]
    pub provides: Vec<CapabilityRef>,
    /// Capabilities this package must not be selected beside.
    #[serde(default)]
    pub conflicts: Vec<CapabilityRef>,
}

/// Buildconfig `Substitute: package replacement…`: a build
/// requirement on `package` is rewritten to requirements on
/// every replacement, carrying the original bound. Rewriting
/// repeats on replacements; a cycle is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Substitute {
    /// Capability name replaced.
    pub package: String,
    /// Capability names required instead, all of them.
    pub replacements: Vec<String>,
}

/// Buildconfig solver hints expansion consumes. Hints are
/// judged whole, used or not: a substitute cycle, a duplicated
/// `Prefer` name, or a duplicated name inside one replacement
/// list or `Conflict` group is refused. The remaining
/// buildconfig directives are root-preparation and macro policy
/// for the caller, not expansion input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionHints {
    /// Requirement rewrites, at most one per package name.
    #[serde(default)]
    pub substitutes: Vec<Substitute>,
    /// Package names preferred as providers, earlier first.
    /// Preference beats EVR; it never overrides a bound or a
    /// conflict.
    #[serde(default)]
    pub prefer: Vec<String>,
    /// Buildconfig `Conflict:` groups: at most one package name
    /// of a group in one job's selected set. The recipe output
    /// is not in the selected set, so a bootstrap recipe may
    /// build-require its own name.
    #[serde(default)]
    pub conflict_groups: Vec<Vec<String>>,
}

/// Everything one expansion round consumes: one target arch, the
/// recipes to build for it, the repository they may draw build
/// dependencies from, and the buildconfig hints. Multi-arch
/// expansion is one round per arch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionInput {
    /// Target build architecture name; `noarch` is refused,
    /// because a `noarch` recipe draws build-arch dependencies
    /// and a round with no build arch has nothing to draw from.
    pub arch: String,
    /// Recipes to expand into jobs.
    pub recipes: Vec<RecipePackage>,
    /// Already-built packages requirements may draw from.
    #[serde(default)]
    pub repository: Vec<RepositoryPackage>,
    /// Buildconfig solver hints.
    #[serde(default)]
    pub hints: ExpansionHints,
}

/// One selected build dependency in a job's buildinfo.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildDependency {
    /// Selected package name.
    pub name: String,
    /// Selected package EVR.
    pub evr: String,
    /// Selected package architecture.
    pub arch: String,
    /// The job that builds it, when it is a recipe in the input
    /// set; `None` for a repository package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobId>,
}

/// Per-job buildinfo: the package built and the exact build
/// dependencies expansion selected for it, sorted by name, EVR,
/// arch. Format writers (OBS buildinfo XML and friends) consume
/// this model outside the crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInfo {
    /// Job this buildinfo belongs to.
    pub job: JobId,
    /// Package name built.
    pub package: String,
    /// Package EVR built.
    pub evr: String,
    /// Architecture built for.
    pub arch: String,
    /// Selected build dependencies, sorted.
    pub build_dependencies: Vec<BuildDependency>,
}

impl BuildInfo {
    fn validate(&self) -> Result<(), SchedulerError> {
        validate_package("package", &self.package, &self.evr)?;
        validate_name("arch", &self.arch)?;
        // One install set carries one EVR of a name per arch,
        // and one job builds one package: a hand-built or
        // deserialised buildinfo naming either twice is refused
        // the way a publish set refuses duplicate artifacts.
        let mut names = BTreeSet::new();
        let mut jobs = BTreeSet::new();
        for dep in &self.build_dependencies {
            validate_package("name", &dep.name, &dep.evr)?;
            validate_name("arch", &dep.arch)?;
            if !names.insert((&dep.name, &dep.arch)) {
                return Err(SchedulerError::DuplicatePackage {
                    name: dep.name.clone(),
                    evr: dep.evr.clone(),
                    arch: dep.arch.clone(),
                });
            }
            if let Some(job) = &dep.job
                && !jobs.insert(job)
            {
                return Err(SchedulerError::DuplicateJob { job: job.clone() });
            }
        }
        Ok(())
    }

    /// Deterministic text form: a `package evr arch` line, then
    /// one `bdep name evr arch` line per build dependency sorted
    /// by name, EVR, arch. Input order never changes the output,
    /// so the text is safe to hash or diff.
    pub fn canonical_text(&self) -> Result<String, SchedulerError> {
        self.validate()?;
        let mut deps: Vec<&BuildDependency> = self.build_dependencies.iter().collect();
        deps.sort();
        let mut text = format!("{} {} {}\n", self.package, self.evr, self.arch);
        for dep in deps {
            text.push_str(&format!("bdep {} {} {}\n", dep.name, dep.evr, dep.arch));
        }
        Ok(text)
    }
}

/// Why one requirement has no usable provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsatisfiableReason {
    /// No eligible package provides the name at all.
    NoProvider,
    /// Packages provide the name, none at an EVR the bound
    /// accepts. An unversioned provide never satisfies a
    /// versioned requirement.
    NoProviderSatisfiesBound,
    /// Providers satisfy the bound, but every complete
    /// assignment conflicts; names the packages the deepest
    /// dead end conflicted with.
    ConflictingProviders {
        /// Package names in conflict at the dead end.
        conflicts_with: BTreeSet<String>,
    },
}

/// One requirement expansion could not satisfy, named as
/// rendered after substitution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsatisfiableRequirement {
    /// The requirement as rendered, `name` or `name op evr`.
    pub requirement: String,
    /// The original requirement name a substitute rewrote, when
    /// substitution produced this requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub substituted_from: Option<String>,
    /// Why no provider is usable.
    pub reason: UnsatisfiableReason,
}

/// The expansion result. Every recipe appears exactly once:
/// either as a job with buildinfo, or in `unsatisfiable` naming
/// every requirement with no provider or no bound-satisfying
/// provider, plus the deepest dead-end requirement when the
/// remaining requirements conflict in every assignment. An
/// unsatisfiable recipe is not a job, so it cannot dispatch; a job depending on it keeps the
/// dependency edge, so `solve` classifies it `unresolvable`
/// rather than ready without its build dependency.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expansion {
    /// Expanded jobs, sorted by job id, dependencies naming the
    /// selected recipe providers.
    pub jobs: Vec<JobSpec>,
    /// Buildinfo per expanded job.
    pub buildinfo: BTreeMap<JobId, BuildInfo>,
    /// Recipes that did not expand, naming why.
    pub unsatisfiable: BTreeMap<JobId, BTreeSet<UnsatisfiableRequirement>>,
}

/// Search nodes one job's backtracking may visit before
/// expansion refuses instead of searching without bound.
const MAX_SEARCH_NODES: usize = 100_000;

/// A provider a requirement can select: a recipe in the input
/// set or a repository package, with its provides and conflicts
/// normalised to include the implicit `name = evr`.
#[derive(Debug, Clone)]
struct Provider {
    name: String,
    evr: String,
    arch: String,
    job: Option<JobId>,
    provides: Vec<CapabilityRef>,
    conflicts: Vec<CapabilityRef>,
}

impl Provider {
    fn identity(&self) -> String {
        match &self.job {
            Some(job) => format!("job:{job}"),
            None => format!("repo:{} {} {}", self.name, self.evr, self.arch),
        }
    }
}

/// One ranked candidate for one requirement, naming its
/// provider by index into the round's provider list so search
/// never clones a provider.
#[derive(Debug, Clone)]
struct Candidate {
    provider: usize,
    /// EVR of the satisfying provide; `None` for an unversioned
    /// provide.
    provide_evr: Option<String>,
}

/// One requirement after substitution, with its candidates.
struct Requirement {
    rendered: String,
    substituted_from: Option<String>,
    candidates: Vec<Candidate>,
}

fn validate_package(
    name_field: &'static str,
    name: &str,
    evr: &str,
) -> Result<Evr, SchedulerError> {
    CapabilityRef::new(name).validate(name_field)?;
    Evr::parse(evr).ok_or(SchedulerError::InvalidField {
        field: "evr",
        reason: "is not an EVR spelling",
    })
}

fn validate_provides_conflicts(
    provides: &[CapabilityRef],
    conflicts: &[CapabilityRef],
) -> Result<(), SchedulerError> {
    for provide in provides {
        provide.validate_provide()?;
    }
    for conflict in conflicts {
        conflict.validate("conflicts")?;
    }
    Ok(())
}

fn normalised_provides(name: &str, evr: &str, provides: &[CapabilityRef]) -> Vec<CapabilityRef> {
    let mut all: Vec<CapabilityRef> = provides.to_vec();
    let implicit = CapabilityRef::bounded(name, VersionOp::Equal, evr);
    if !all.contains(&implicit) {
        all.push(implicit);
    }
    all.sort();
    all.dedup();
    all
}

fn validate_input(input: &ExpansionInput) -> Result<(), SchedulerError> {
    validate_name("arch", &input.arch)?;
    if input.arch == "noarch" {
        return Err(SchedulerError::InvalidField {
            field: "arch",
            reason: "must be a build architecture, not noarch",
        });
    }
    // Duplicate identity is judged on the parsed EVR, so an
    // epoch spelled out (`0:1.0-1`) duplicates the same EVR
    // without it (`1.0-1`) instead of winning by spelling. A
    // recipe and a repository package may share an identity:
    // that is the bootstrap shape, ranked recipe first.
    let mut job_ids = BTreeSet::new();
    let mut recipe_packages = BTreeSet::new();
    for recipe in &input.recipes {
        if !job_ids.insert(&recipe.id) {
            return Err(SchedulerError::DuplicateJob {
                job: recipe.id.clone(),
            });
        }
        let evr = validate_package("name", &recipe.name, &recipe.evr)?;
        validate_name("arch", &recipe.arch)?;
        if recipe.arch != input.arch && recipe.arch != "noarch" {
            return Err(SchedulerError::InvalidField {
                field: "arch",
                reason: "is neither the input arch nor noarch",
            });
        }
        if !recipe_packages.insert((&recipe.name, evr, &recipe.arch)) {
            return Err(SchedulerError::DuplicatePackage {
                name: recipe.name.clone(),
                evr: recipe.evr.clone(),
                arch: recipe.arch.clone(),
            });
        }
        for requirement in &recipe.build_requires {
            requirement.validate("build_requires")?;
        }
        validate_provides_conflicts(&recipe.provides, &recipe.conflicts)?;
        for capability in &recipe.constraints.capabilities {
            validate_name("capabilities", capability)?;
        }
    }
    let mut repository = BTreeSet::new();
    for package in &input.repository {
        let evr = validate_package("name", &package.name, &package.evr)?;
        validate_name("arch", &package.arch)?;
        if !repository.insert((&package.name, evr, &package.arch)) {
            return Err(SchedulerError::DuplicatePackage {
                name: package.name.clone(),
                evr: package.evr.clone(),
                arch: package.arch.clone(),
            });
        }
        validate_provides_conflicts(&package.provides, &package.conflicts)?;
    }
    let mut substitute_keys = BTreeSet::new();
    for substitute in &input.hints.substitutes {
        CapabilityRef::new(&substitute.package).validate("package")?;
        if !substitute_keys.insert(&substitute.package) {
            return Err(SchedulerError::DuplicateSubstitute {
                package: substitute.package.clone(),
            });
        }
        if substitute.replacements.is_empty() {
            return Err(SchedulerError::EmptyField {
                field: "replacements",
            });
        }
        let mut replacements = BTreeSet::new();
        for replacement in &substitute.replacements {
            CapabilityRef::new(replacement).validate("replacements")?;
            if !replacements.insert(replacement) {
                return Err(SchedulerError::InvalidField {
                    field: "replacements",
                    reason: "names a package twice",
                });
            }
        }
    }
    // The substitute graph is judged whole: a cycle no recipe
    // reaches is still inconsistent input.
    let substitutes: BTreeMap<&str, &Substitute> = input
        .hints
        .substitutes
        .iter()
        .map(|s| (s.package.as_str(), s))
        .collect();
    validate_substitute_acyclic(&substitutes)?;
    let mut preferred_names = BTreeSet::new();
    for preferred in &input.hints.prefer {
        CapabilityRef::new(preferred).validate("prefer")?;
        if !preferred_names.insert(preferred) {
            return Err(SchedulerError::InvalidField {
                field: "prefer",
                reason: "names a package twice",
            });
        }
    }
    for group in &input.hints.conflict_groups {
        if group.len() < 2 {
            return Err(SchedulerError::InvalidField {
                field: "conflict_groups",
                reason: "must name at least two packages",
            });
        }
        let mut names = BTreeSet::new();
        for name in group {
            CapabilityRef::new(name).validate("conflict_groups")?;
            if !names.insert(name) {
                return Err(SchedulerError::InvalidField {
                    field: "conflict_groups",
                    reason: "names a package twice",
                });
            }
        }
    }
    Ok(())
}

/// Refuse a substitute cycle anywhere in the graph, reached by
/// a recipe or not. One marked walk over every root, sharing
/// the done set, so the check costs the graph size once.
fn validate_substitute_acyclic(
    substitutes: &BTreeMap<&str, &Substitute>,
) -> Result<(), SchedulerError> {
    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    for root in substitutes.keys() {
        if done.contains(root) {
            continue;
        }
        let mut pending: Vec<(&str, bool)> = vec![(root, false)];
        while let Some((name, finishing)) = pending.pop() {
            if finishing {
                visiting.remove(name);
                done.insert(name);
                continue;
            }
            if done.contains(name) {
                continue;
            }
            if visiting.contains(name) {
                return Err(SchedulerError::InvalidField {
                    field: "substitutes",
                    reason: "rewrites a package back to itself",
                });
            }
            match substitutes.get(name) {
                None => {
                    done.insert(name);
                }
                Some(substitute) => {
                    visiting.insert(name);
                    pending.push((name, true));
                    for replacement in &substitute.replacements {
                        pending.push((replacement.as_str(), false));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Leaf names one substitute root rewrites to: names with no
/// substitute of their own. The walk marks each name visiting
/// or done, so a shared subtree under a diamond of substitutes
/// is walked once, never once per path to it, and a name
/// reached again while visiting is a cycle, refused.
fn substitute_leaf_names(
    root: &str,
    substitutes: &BTreeMap<&str, &Substitute>,
) -> Result<BTreeSet<String>, SchedulerError> {
    let mut leaves = BTreeSet::new();
    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    // `(name, finishing)`: a finishing entry closes the visit
    // its opening entry started, after every replacement.
    let mut pending: Vec<(&str, bool)> = vec![(root, false)];
    while let Some((name, finishing)) = pending.pop() {
        if finishing {
            visiting.remove(name);
            done.insert(name);
            continue;
        }
        if done.contains(name) {
            continue;
        }
        if visiting.contains(name) {
            return Err(SchedulerError::InvalidField {
                field: "substitutes",
                reason: "rewrites a package back to itself",
            });
        }
        match substitutes.get(name) {
            None => {
                leaves.insert(name.to_owned());
                done.insert(name);
            }
            Some(substitute) => {
                visiting.insert(name);
                pending.push((name, true));
                for replacement in &substitute.replacements {
                    pending.push((replacement.as_str(), false));
                }
            }
        }
    }
    Ok(leaves)
}

/// Rewrite one recipe's requirements through the substitutes.
/// Every replacement is required, carrying the original bound;
/// rewriting repeats until no name matches. Leaf sets are
/// cached per substitute root across the round, so recipes
/// requiring the same substituted name share one walk.
fn substituted_requirements(
    recipe: &RecipePackage,
    substitutes: &BTreeMap<&str, &Substitute>,
    leaf_cache: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<Vec<(CapabilityRef, Option<String>)>, SchedulerError> {
    let mut expanded = Vec::new();
    for original in &recipe.build_requires {
        if !substitutes.contains_key(original.name.as_str()) {
            expanded.push((original.clone(), None));
            continue;
        }
        if !leaf_cache.contains_key(&original.name) {
            let leaves = substitute_leaf_names(&original.name, substitutes)?;
            leaf_cache.insert(original.name.clone(), leaves);
        }
        for leaf in &leaf_cache[&original.name] {
            expanded.push((
                CapabilityRef {
                    name: leaf.clone(),
                    op: original.op,
                    evr: original.evr.clone(),
                },
                Some(original.name.clone()),
            ));
        }
    }
    expanded.sort_by(|a, b| a.0.to_string().cmp(&b.0.to_string()).then(a.1.cmp(&b.1)));
    expanded.dedup();
    Ok(expanded)
}

/// Whether a provide satisfies a requirement bound. The EVR
/// reading is dependency overlap: an unnamed release on either
/// side overlaps instead of comparing as empty, an unnamed epoch
/// reads as 0. An unversioned provide satisfies only an
/// unversioned requirement.
fn provide_satisfies(provide: &CapabilityRef, requirement: &CapabilityRef) -> bool {
    match (&provide.evr, requirement.op, &requirement.evr) {
        (_, None, None) => true,
        (Some(provide_evr), Some(op), Some(bound)) => {
            compare_dependency_evr(provide_evr, bound).is_some_and(|ord| op.matches(ord))
        }
        _ => false,
    }
}

/// Whether a conflict capability matches a provide. A versioned
/// conflict against an unversioned provide matches: the provide
/// names no EVR that could clear the bound, so the pair is
/// refused rather than assumed compatible.
fn conflict_matches(conflict: &CapabilityRef, provide: &CapabilityRef) -> bool {
    if conflict.name != provide.name {
        return false;
    }
    match (&provide.evr, conflict.op, &conflict.evr) {
        (_, None, None) => true,
        (None, Some(_), Some(_)) => true,
        (Some(provide_evr), Some(op), Some(bound)) => {
            compare_dependency_evr(provide_evr, bound).is_some_and(|ord| op.matches(ord))
        }
        _ => false,
    }
}

fn candidates_for(
    requirement: &CapabilityRef,
    recipe: &RecipePackage,
    input_arch: &str,
    providers: &[Provider],
    providers_by_name: &BTreeMap<&str, Vec<usize>>,
    prefer_rank: &BTreeMap<&str, usize>,
) -> (Vec<Candidate>, bool) {
    let mut candidates = Vec::new();
    let mut name_provided = false;
    // Only providers of this capability name are visited: the
    // index is built once per round, so lookup costs what the
    // name's provider set costs, not what the repository costs.
    let Some(indices) = providers_by_name.get(requirement.name.as_str()) else {
        return (candidates, name_provided);
    };
    for &index in indices {
        let provider = &providers[index];
        if provider.job.as_ref() == Some(&recipe.id) {
            continue;
        }
        // Eligibility is against the build arch, not the recipe
        // output arch: a noarch recipe builds with arch tools.
        if provider.arch != input_arch && provider.arch != "noarch" {
            continue;
        }
        let mut best: Option<Option<String>> = None;
        for provide in &provider.provides {
            if provide.name != requirement.name {
                continue;
            }
            name_provided = true;
            if !provide_satisfies(provide, requirement) {
                continue;
            }
            let better = match (&best, &provide.evr) {
                (None, _) => true,
                (Some(None), Some(_)) => true,
                (Some(Some(current)), Some(new)) => {
                    Evr::parse(new).cmp(&Evr::parse(current)) == Ordering::Greater
                }
                _ => false,
            };
            if better {
                best = Some(provide.evr.clone());
            }
        }
        if let Some(provide_evr) = best {
            candidates.push(Candidate {
                provider: index,
                provide_evr,
            });
        }
    }
    candidates.sort_by(|a, b| {
        let provider = |c: &Candidate| &providers[c.provider];
        let rank = |c: &Candidate| prefer_rank.get(provider(c).name.as_str()).copied();
        match (rank(a), rank(b)) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
        .then_with(|| provider(b).job.is_some().cmp(&provider(a).job.is_some()))
        .then_with(|| {
            let evr = |c: &Candidate| c.provide_evr.as_deref().and_then(Evr::parse);
            evr(b).cmp(&evr(a))
        })
        .then_with(|| Evr::parse(&provider(b).evr).cmp(&Evr::parse(&provider(a).evr)))
        .then_with(|| provider(a).name.cmp(&provider(b).name))
        .then_with(|| (provider(a).arch == "noarch").cmp(&(provider(b).arch == "noarch")))
        .then_with(|| provider(a).identity().cmp(&provider(b).identity()))
    });
    (candidates, name_provided)
}

/// Package names a candidate conflicts with in the
/// already-selected set. Empty means compatible. The same
/// provider selected twice is compatible with itself; two
/// providers of one package name are not, because one install
/// set carries one EVR of a name. A candidate whose conflicts
/// match its own provides is never compatible: an unversioned
/// self-conflict makes the package uninstallable, while the
/// idiomatic versioned form (`Conflicts: foo < 2` in `foo 2`)
/// matches no provide it carries and stays selectable. The
/// recipe output is not in the set, so it never conflicts with
/// a build dependency of its own job.
fn conflicts_with(
    candidate: &Provider,
    selected: &[&Provider],
    conflict_groups: &[Vec<String>],
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if candidate
        .conflicts
        .iter()
        .any(|c| candidate.provides.iter().any(|p| conflict_matches(c, p)))
    {
        names.insert(candidate.name.clone());
    }
    for provider in selected {
        if provider.identity() == candidate.identity() {
            continue;
        }
        if provider.name == candidate.name
            || candidate
                .conflicts
                .iter()
                .any(|c| provider.provides.iter().any(|p| conflict_matches(c, p)))
            || provider
                .conflicts
                .iter()
                .any(|c| candidate.provides.iter().any(|p| conflict_matches(c, p)))
        {
            names.insert(provider.name.clone());
        }
    }
    let present: BTreeSet<&str> = selected.iter().map(|p| p.name.as_str()).collect();
    for group in conflict_groups {
        if group.iter().any(|name| name == &candidate.name) {
            for name in group {
                if name != &candidate.name && present.contains(name.as_str()) {
                    names.insert(name.clone());
                }
            }
        }
    }
    names
}

/// Outcome of one job's provider search.
enum Assignment {
    /// One selected provider index per requirement, in
    /// requirement order.
    Complete(Vec<usize>),
    /// No complete assignment; the deepest dead end reached.
    DeadEnd {
        /// Requirement index at the dead end.
        depth: usize,
        /// Package names that requirement conflicted with.
        conflicts_with: BTreeSet<String>,
    },
}

/// First complete conflict-free assignment in ranked candidate
/// order, by iterative backtracking so requirement count never
/// bounds the stack. On failure, the deepest dead end: the
/// requirement index reached and the names it conflicted with.
fn assign(
    requirements: &[Requirement],
    providers: &[Provider],
    recipe: &RecipePackage,
    conflict_groups: &[Vec<String>],
) -> Result<Assignment, SchedulerError> {
    let mut chosen: Vec<Option<usize>> = vec![None; requirements.len()];
    let mut next_candidate = vec![0usize; requirements.len()];
    let mut depth = 0usize;
    let mut nodes = 0usize;
    let mut deepest: (usize, BTreeSet<String>) = (0, BTreeSet::new());
    loop {
        if depth == requirements.len() {
            return Ok(Assignment::Complete(
                chosen
                    .into_iter()
                    .map(|provider| provider.expect("complete assignment"))
                    .collect(),
            ));
        }
        let mut advanced = false;
        while next_candidate[depth] < requirements[depth].candidates.len() {
            nodes += 1;
            if nodes > MAX_SEARCH_NODES {
                return Err(SchedulerError::ExpansionSearchExhausted {
                    job: recipe.id.clone(),
                });
            }
            let candidate = &requirements[depth].candidates[next_candidate[depth]];
            next_candidate[depth] += 1;
            let selected: Vec<&Provider> = chosen[..depth]
                .iter()
                .flatten()
                .map(|&index| &providers[index])
                .collect();
            let conflicts =
                conflicts_with(&providers[candidate.provider], &selected, conflict_groups);
            if conflicts.is_empty() {
                chosen[depth] = Some(candidate.provider);
                depth += 1;
                advanced = true;
                break;
            }
            if depth >= deepest.0 {
                deepest = (depth, conflicts);
            }
        }
        if advanced {
            continue;
        }
        next_candidate[depth] = 0;
        chosen[depth] = None;
        if depth == 0 {
            return Ok(Assignment::DeadEnd {
                depth: deepest.0,
                conflicts_with: deepest.1,
            });
        }
        depth -= 1;
        chosen[depth] = None;
    }
}

/// Expand typed recipe and buildconfig inputs into the job graph
/// plus per-job buildinfo. A recipe whose requirements cannot
/// all be satisfied is named in `unsatisfiable`: every
/// requirement with no provider or no bound-satisfying provider,
/// plus the deepest dead-end requirement when the remaining
/// requirements conflict in every assignment. The rest of the
/// graph still expands. Malformed or inconsistent input is
/// refused whole.
pub fn expand(input: &ExpansionInput) -> Result<Expansion, SchedulerError> {
    validate_input(input)?;
    let substitutes: BTreeMap<&str, &Substitute> = input
        .hints
        .substitutes
        .iter()
        .map(|s| (s.package.as_str(), s))
        .collect();
    let prefer_rank: BTreeMap<&str, usize> = input
        .hints
        .prefer
        .iter()
        .enumerate()
        .map(|(rank, name)| (name.as_str(), rank))
        .collect();
    let mut providers: Vec<Provider> = Vec::new();
    for recipe in &input.recipes {
        providers.push(Provider {
            name: recipe.name.clone(),
            evr: recipe.evr.clone(),
            arch: recipe.arch.clone(),
            job: Some(recipe.id.clone()),
            provides: normalised_provides(&recipe.name, &recipe.evr, &recipe.provides),
            conflicts: recipe.conflicts.clone(),
        });
    }
    for package in &input.repository {
        providers.push(Provider {
            name: package.name.clone(),
            evr: package.evr.clone(),
            arch: package.arch.clone(),
            job: None,
            provides: normalised_provides(&package.name, &package.evr, &package.provides),
            conflicts: package.conflicts.clone(),
        });
    }
    let mut providers_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, provider) in providers.iter().enumerate() {
        for provide in &provider.provides {
            let indices = providers_by_name.entry(provide.name.as_str()).or_default();
            if indices.last() != Some(&index) {
                indices.push(index);
            }
        }
    }

    let mut recipes: Vec<&RecipePackage> = input.recipes.iter().collect();
    recipes.sort_by(|a, b| a.id.cmp(&b.id));
    let mut leaf_cache: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut expansion = Expansion::default();
    for recipe in recipes {
        let rewritten = substituted_requirements(recipe, &substitutes, &mut leaf_cache)?;
        let mut requirements = Vec::new();
        let mut unsatisfiable = BTreeSet::new();
        for (requirement, substituted_from) in &rewritten {
            let (candidates, name_provided) = candidates_for(
                requirement,
                recipe,
                &input.arch,
                &providers,
                &providers_by_name,
                &prefer_rank,
            );
            if candidates.is_empty() {
                unsatisfiable.insert(UnsatisfiableRequirement {
                    requirement: requirement.to_string(),
                    substituted_from: substituted_from.clone(),
                    reason: if name_provided {
                        UnsatisfiableReason::NoProviderSatisfiesBound
                    } else {
                        UnsatisfiableReason::NoProvider
                    },
                });
            } else {
                requirements.push(Requirement {
                    rendered: requirement.to_string(),
                    substituted_from: substituted_from.clone(),
                    candidates,
                });
            }
        }
        // The satisfiable subset still searches, so a conflict
        // failure is named beside the no-provider failures
        // instead of masked by them.
        match assign(
            &requirements,
            &providers,
            recipe,
            &input.hints.conflict_groups,
        )? {
            Assignment::DeadEnd {
                depth,
                conflicts_with,
            } => {
                let requirement = &requirements[depth];
                unsatisfiable.insert(UnsatisfiableRequirement {
                    requirement: requirement.rendered.clone(),
                    substituted_from: requirement.substituted_from.clone(),
                    reason: UnsatisfiableReason::ConflictingProviders { conflicts_with },
                });
                expansion
                    .unsatisfiable
                    .insert(recipe.id.clone(), unsatisfiable);
            }
            Assignment::Complete(_) if !unsatisfiable.is_empty() => {
                expansion
                    .unsatisfiable
                    .insert(recipe.id.clone(), unsatisfiable);
            }
            Assignment::Complete(selected) => {
                let mut build_dependencies: Vec<BuildDependency> = selected
                    .iter()
                    .map(|&index| {
                        let provider = &providers[index];
                        BuildDependency {
                            name: provider.name.clone(),
                            evr: provider.evr.clone(),
                            arch: provider.arch.clone(),
                            job: provider.job.clone(),
                        }
                    })
                    .collect();
                build_dependencies.sort();
                build_dependencies.dedup();
                let depends_on: BTreeSet<JobId> = selected
                    .iter()
                    .filter_map(|&index| providers[index].job.clone())
                    .collect();
                expansion.jobs.push(JobSpec {
                    id: recipe.id.clone(),
                    arch: recipe.arch.clone(),
                    priority: recipe.priority,
                    depends_on,
                    constraints: recipe.constraints.clone(),
                });
                expansion.buildinfo.insert(
                    recipe.id.clone(),
                    BuildInfo {
                        job: recipe.id.clone(),
                        package: recipe.name.clone(),
                        evr: recipe.evr.clone(),
                        arch: recipe.arch.clone(),
                        build_dependencies,
                    },
                );
            }
        }
    }
    Ok(expansion)
}
