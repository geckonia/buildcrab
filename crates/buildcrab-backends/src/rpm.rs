//! RPM/spec recipe backend.
//!
//! Detection claims `*.spec` recipes. Declaration parses the spec
//! with the `rpm-spec` crate (macros preserved, never expanded);
//! the build command delegates expansion, Lua, and building to
//! `rpmbuild` inside the prepared root. Distro differences are
//! macro data in [`config::RpmConfig`], not code branches.
//! Constructs declaration cannot represent fail closed as
//! [`BackendError::Unsupported`] naming the construct.
//!
//! Embedded shell is an explicit allowlist, not a default:
//! the stock hook runner (hooks are root scripts by
//! definition), `genbuildreqs::PROBE_SCRIPT` (typed
//! static/probe argv slices orchestrated in-root; the
//! filter/diff/publish judgement needs a composable
//! executor subcommand operation to move host-side
//! without weakening its parent-binding and exit-11
//! semantics), `baselibs::BASELIBS_GENERATION_SCRIPT`
//! (payload transform over root `rpm`/`rpm2cpio`/`cpio`/
//! `rpmbuild`; plan-time validation is typed, the
//! in-root generation is not), and
//! `modulemd::MODULEMD_STAMP_SCRIPT` (template and
//! validation are typed host-side; the stamp scans the
//! final RPM tree in-root). Everything else in the rpm
//! plan is typed argv or a declared capture. A new
//! `/bin/sh` step outside this list is a design change,
//! not a convenience.

#[cfg(feature = "rpm")]
pub mod artifacts;
#[cfg(feature = "rpm")]
pub mod baselibs;
#[cfg(feature = "rpm")]
pub mod build;
#[cfg(feature = "obs-conversion")]
pub mod buildconfig;
#[cfg(feature = "rpm")]
pub mod changelog;
#[cfg(feature = "obs-conversion")]
pub mod changes;
#[cfg(feature = "obs-conversion")]
pub mod config;
#[cfg(feature = "rpm")]
pub mod failure;
#[cfg(feature = "rpm")]
pub mod genbuildreqs;
#[cfg(feature = "rpm")]
pub(crate) mod macro_families;
#[cfg(feature = "rpm")]
pub mod modulemd;
#[cfg(feature = "obs-conversion")]
pub mod obs_conversion;
#[cfg(feature = "rpm")]
pub mod plan;
#[cfg(feature = "rpm")]
pub(crate) mod scan;
#[cfg(feature = "rpm")]
pub mod spec;

#[cfg(feature = "rpm")]
use std::collections::BTreeMap;
#[cfg(feature = "rpm")]
use std::path::{Component, Path, PathBuf};
#[cfg(feature = "rpm")]
use std::sync::Arc;

#[cfg(feature = "rpm")]
use buildcrab_core::artifacts::ArtifactSpec;
#[cfg(feature = "rpm")]
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Claimed, ConfigFile, Declaration, Dependency,
    FailureClassification, Input, InputSource, Output, PlanContext, RecipeBackend, StagingEntry,
    StagingSource, recipe_inside_sources, validate_dependency_flags, validate_request_fields,
};
#[cfg(feature = "rpm")]
use buildcrab_core::contract::{BuildRequest, ErrorKind, ExecutionMode, Stage as ContractStage};
#[cfg(feature = "rpm")]
use buildcrab_core::install::{InstallPlan, MissingProgram, OutputCapture, Step};
#[cfg(feature = "rpm")]
use buildcrab_core::metrics::Metrics;
#[cfg(feature = "rpm")]
use buildcrab_core::runner::{PosixPath, StepText};

#[cfg(feature = "rpm")]
use super::{
    BuildflagContext, BuildflagPolicy, package_identity, release_template_matches,
    validate_buildflags, validate_declared_source_url, validate_metadata,
};

#[cfg(feature = "rpm")]
pub use artifacts::{
    ArtifactKind, ArtifactReport, ExpectedArtifact, FoundArtifact, RpmFileName, discover_artifacts,
    expected_artifacts, parse_rpm_file_name, scan_artifacts,
};
#[cfg(feature = "rpm")]
pub use baselibs::{
    BASELIBS_GENERATION_SCRIPT, BaselibsPackage, baselibs_generation, validate_baselibs_internal,
    validate_baselibs_internal_recipe,
};
#[cfg(feature = "rpm")]
pub use build::{RpmbuildInvocation, is_spec_recipe, rpmbuild_command, rpmbuild_command_for_stage};
#[cfg(feature = "obs-conversion")]
pub use buildconfig::{
    BuildConfig, SolverHints, Substitute, apply_buildconfig, parse_buildconfig,
    parse_buildconfig_for_arch,
};
#[cfg(feature = "rpm")]
pub use changelog::stamp_changelog;
#[cfg(feature = "obs-conversion")]
pub use changes::escape_changelog_percent;
#[cfg(feature = "obs-conversion")]
pub use config::{BuildMode, MacroDefine, MacroSet, RpmConfig, Stage, Verbosity};
#[cfg(feature = "rpm")]
pub use failure::{FailureKind, RpmbuildFailure, RpmbuildOutcome, classify_rpmbuild};
#[cfg(feature = "rpm")]
pub use macro_families::MacroFamilyInputs;
#[cfg(feature = "rpm")]
pub use plan::{StagedInput, StagedKind, StagedReport, StagingPlan, TopdirLayout, staging_plan};
#[cfg(feature = "rpm")]
pub use spec::{
    SpecInput, SpecPackage, SpecSummary, parse_spec, parse_spec_for_arch,
    parse_spec_with_macro_inputs,
};

#[cfg(feature = "rpm")]
/// Read the spec source as UTF-8 text, refusing legacy
/// bytes. Stock evidence: rpm itself refuses non-UTF-8
/// Summary/Description/Changelog text (`invalid utf-8
/// encoding`), so transcoding a legacy-encoded spec would
/// accept what stock refuses; and legacy bytes rpm tolerates
/// in comments, shell sections, or `%files` paths are byte
/// content a transcode would rewrite. The whole-file refusal
/// is therefore stricter than stock only where stock is
/// byte-transparent, and no guessed decode is adopted.
fn read_spec_source(path: &Path) -> Result<String, BackendError> {
    std::fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            BackendError::InvalidRecipe(format!(
                "cannot read recipe as UTF-8 text: {error}; refusing"
            ))
        } else {
            BackendError::InvalidRecipe(format!("cannot read recipe: {error}"))
        }
    })
}

#[cfg(feature = "rpm")]
/// The rpm/spec backend.
#[derive(Debug)]
pub struct RpmBackend {
    config: RpmConfig,
    metrics: Arc<Metrics>,
}

#[cfg(feature = "rpm")]
impl Default for RpmBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "rpm")]
impl RpmBackend {
    pub fn new() -> Self {
        Self::with_config(RpmConfig::default())
    }

    pub fn with_config(config: RpmConfig) -> Self {
        Self {
            config,
            metrics: Metrics::new(),
        }
    }

    pub fn with_metrics(config: RpmConfig, metrics: Arc<Metrics>) -> Self {
        Self { config, metrics }
    }

    pub fn config(&self) -> &RpmConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// `rpmbuild` invocation for one explicit stage (for
    /// example [`Stage::BuildRequires`] when the spec
    /// declares dynamic build-requires): the command plus
    /// the config files to stage into the root before it
    /// runs. Running the command without staging them
    /// loses the configured macro definitions.
    pub fn stage_command(
        &self,
        request: &BuildRequest,
        stage: Stage,
    ) -> Result<RpmbuildInvocation, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.stage_command");
        let result = rpmbuild_command_for_stage(&self.config, request, stage);
        self.metrics.increment(&format!(
            "backend.rpm.stage_command.{}.{}",
            stage.name(),
            if result.is_ok() { "ok" } else { "error" }
        ));
        result
    }

    /// Topdir layout for this backend's configuration.
    pub fn layout(&self) -> TopdirLayout {
        TopdirLayout::from_config(&self.config)
    }

    /// Source staging plan for a parsed spec.
    pub fn staging_plan(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<StagingPlan, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.staging_plan");
        let result = staging_plan(&self.config, request, summary);
        self.metrics.increment(match &result {
            Ok(plan) if plan.unresolved().is_empty() => "backend.rpm.staging_plan.ok",
            Ok(_) => "backend.rpm.staging_plan.unresolved",
            Err(_) => "backend.rpm.staging_plan.error",
        });
        result
    }

    /// Artifacts the configured stage produces for a parsed spec.
    pub fn expected_artifacts(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<Vec<ExpectedArtifact>, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.expected_artifacts");
        let result = expected_artifacts(&self.config, request, summary);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.expected_artifacts.ok",
            Err(_) => "backend.rpm.expected_artifacts.error",
        });
        result
    }

    /// Compare expected artifacts with files present under the
    /// topdir, recording the outcome.
    pub fn discover_artifacts(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
        present: &[PathBuf],
    ) -> Result<ArtifactReport, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.artifacts");
        let result = discover_artifacts(&self.config, request, summary, present);
        self.metrics.increment(match &result {
            Ok(report) if report.is_complete() => "backend.rpm.artifacts.complete",
            Ok(_) => "backend.rpm.artifacts.incomplete",
            Err(_) => "backend.rpm.artifacts.error",
        });
        result
    }

    /// Classify one `rpmbuild` run, recording the outcome kind.
    pub fn classify_rpmbuild(&self, exit_code: Option<i32>, output: &str) -> RpmbuildOutcome {
        let _timer = self.metrics.timer("backend.rpm.classify_rpmbuild");
        let outcome = classify_rpmbuild(exit_code, output);
        self.metrics.increment(&match &outcome {
            RpmbuildOutcome::Success => "backend.rpm.rpmbuild.success".to_owned(),
            RpmbuildOutcome::Failed(failure) => {
                format!("backend.rpm.rpmbuild.{}", failure.kind.as_str())
            }
        });
        outcome
    }

    /// Parse buildconfig text, recording the outcome. Applying
    /// it is the caller's choice via [`apply_buildconfig`].
    pub fn parse_buildconfig(&self, text: &str) -> Result<BuildConfig, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.buildconfig");
        let result = parse_buildconfig(text);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.buildconfig.ok",
            Err(_) => "backend.rpm.buildconfig.error",
        });
        result
    }

    /// Declaration for an already-parsed spec summary. Input
    /// values stay unexpanded apart from the modelled
    /// `%{name}`/`%{version}` URL segments; parser warnings,
    /// unsafe input paths, and arch restrictions the request
    /// violates or the summary cannot verify fail loudly
    /// instead of being dropped.
    pub fn declaration(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<Declaration, BackendError> {
        self.declaration_with_derivations(request, summary)
            .map(|(declaration, _generated, _modulemd)| declaration)
    }

    /// Declaration plus the baselibs packages and modulemd
    /// sidecar it declares. The derivations run inside the
    /// metered declaration: reading and parsing the config
    /// and sidecar is part of the work the declaration
    /// timer measures, and a refused one counts as a
    /// declaration failure like any other.
    fn declaration_with_derivations(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
    ) -> Result<
        (
            Declaration,
            baselibs::BaselibsDerivation,
            Option<modulemd::ModulemdSidecar>,
        ),
        BackendError,
    > {
        self.metered_declaration(|| {
            let derivation = baselibs::baselibs_generation_for_request(request, summary)?;
            let source_package = summary
                .expanded_package_name(&summary.name)
                .unwrap_or_else(|_| summary.name.clone());
            let generated_target_arches: Vec<String> = derivation
                .packages
                .iter()
                .map(|package| package.target_arch.clone())
                .collect();
            let sidecar = modulemd::modulemd_for_request(
                request,
                &source_package,
                self.config.effective_stage().produces_source(),
                &generated_target_arches,
            )?;
            let declaration =
                self.declaration_inner(request, summary, &derivation, sidecar.as_ref())?;
            Ok((declaration, derivation, sidecar))
        })
    }

    /// Declaration from packages an earlier metered
    /// declaration already derived (the changelog-stamped
    /// recheck in planning reuses the plan's derivation, so
    /// no derivation work sits outside this timer either).
    fn declaration_from_derivations(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
        derivation: &baselibs::BaselibsDerivation,
        sidecar: Option<&modulemd::ModulemdSidecar>,
    ) -> Result<Declaration, BackendError> {
        self.metered_declaration(|| self.declaration_inner(request, summary, derivation, sidecar))
    }

    /// The one declaration meter. The work arrives as a
    /// closure and the timer starts before it runs, so no
    /// caller can do declaration work first and hand only
    /// its result to the meter.
    fn metered_declaration<T>(
        &self,
        work: impl FnOnce() -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.declaration");
        let result = work();
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.declaration.ok",
            Err(_) => "backend.rpm.declaration.error",
        });
        result
    }

    fn declaration_inner(
        &self,
        request: &BuildRequest,
        summary: &SpecSummary,
        derivation: &baselibs::BaselibsDerivation,
        sidecar: Option<&modulemd::ModulemdSidecar>,
    ) -> Result<Declaration, BackendError> {
        let generated = &derivation.packages;
        validate_declaration(request, summary, &self.config)?;
        // Dynamic build-requires declares the static set; the
        // generated set is probed in the plan and, when the root
        // does not satisfy it, reported as a typed
        // generated-build-requires verdict for re-resolution.
        if summary.dynamic_build_requires {
            self.metrics
                .increment("backend.rpm.declare.dynamic_build_requires");
        }
        let mut inputs = vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }];
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for input in &summary.inputs {
            let source = input_source(request.sources(), summary, &input.value)?;
            let count = seen.entry(input.label.clone()).or_default();
            *count += 1;
            let name = if *count == 1 {
                input.label.clone()
            } else {
                // Conditional branches may declare the same
                // label; the union keeps both.
                format!("{}#{count}", input.label)
            };
            inputs.push(Input { name, source });
        }

        // Every config the baselibs derivation consumed is a
        // declared input: retargeting one changes the
        // generated outputs (name, architecture) without
        // touching the spec. A config already named as a
        // Source/Patch entry is the same file declared once,
        // never duplicated: identity is physical, so a
        // Source naming the config through a symlinked
        // directory dedupes against the consumed config's
        // physical spelling, not only an identical spelling.
        // The recipe input is source-tree-relative where the
        // other file inputs already carry the sources prefix,
        // so it joins the sources before resolving. A path
        // that cannot resolve (a symlink loop) names no
        // existing config file and simply never dedupes.
        // The recipe input is the first by construction; its
        // join keys on that position, never on the name a
        // summary input could also carry.
        let physical_identity = |(position, input): (usize, &Input)| -> Option<PathBuf> {
            let InputSource::File(path) = &input.source else {
                return None;
            };
            let joined = if position == 0 && !path.is_absolute() {
                request.sources().join(path)
            } else {
                path.clone()
            };
            buildcrab_core::physical_path(&joined).ok()
        };
        let mut declared: Vec<PathBuf> = inputs
            .iter()
            .enumerate()
            .filter_map(physical_identity)
            .collect();
        for config in &derivation.configs {
            let source = InputSource::File(request.sources().join(config));
            let identity =
                buildcrab_core::physical_path(request.sources().join(config).as_path()).ok();
            if let Some(identity) = &identity
                && declared.contains(identity)
            {
                continue;
            }
            if let Some(identity) = identity {
                declared.push(identity);
            }
            inputs.push(Input {
                name: format!("baselibs:{}", config.display()),
                source,
            });
        }
        // The modulemd sidecar is a declared input like the
        // baselibs configs: its content decides the module
        // artifact, and a sidecar already named as a
        // Source/Patch entry dedupes physically.
        if let Some(sidecar) = sidecar {
            let joined = if sidecar.input_path.is_absolute() {
                sidecar.input_path.clone()
            } else {
                request.sources().join(&sidecar.input_path)
            };
            let identity = buildcrab_core::physical_path(&joined).ok();
            if !identity
                .as_ref()
                .is_some_and(|identity| declared.contains(identity))
            {
                inputs.push(Input {
                    name: format!("modulemd:{}", sidecar.file_name),
                    source: InputSource::File(sidecar.input_path.clone()),
                });
            }
        }

        // Input names are unique within a declaration: the
        // recipe, the summary union, and the consumed configs
        // are generated in three places, so the assembled set
        // is judged once here rather than trusted per source.
        let mut input_names: Vec<&str> = Vec::new();
        for input in &inputs {
            if input_names.contains(&input.name.as_str()) {
                return Err(BackendError::InvalidRecipe(
                    "declaration repeats an input name".into(),
                ));
            }
            input_names.push(&input.name);
        }
        baselibs::refuse_generated_without_binary_stage(
            generated,
            self.config.effective_stage().produces_binary(),
        )?;
        let mut outputs: Vec<Output> = Vec::new();
        // Modelled flavor names declare the package rpmbuild
        // writes; a name outside the modelled forms keeps its
        // declared form here and refuses at artifact
        // derivation, where exact names are predicted.
        let declared_name = |name: &str| {
            summary
                .expanded_package_name(name)
                .unwrap_or_else(|_| name.to_owned())
        };
        if self.config.effective_stage().produces_binary() {
            for name in summary.package_names() {
                outputs.push(Output {
                    name: declared_name(name),
                    kind: "rpm".into(),
                    name_is_placeholder: false,
                });
            }
            outputs.extend(generated.iter().map(|package| Output {
                name: package.generated.clone(),
                kind: "rpm".into(),
                name_is_placeholder: false,
            }));
            // Debug packages are not declared outputs: they
            // exist only for packages carrying debuginfo, so a
            // data/noarch subpackage produces none and a
            // declared output would fail a successful build.
            // The plan's exact optional specs collect the debug
            // packages rpmbuild writes.
        }
        if self.config.effective_stage().produces_source() {
            outputs.push(Output {
                name: declared_name(&summary.name),
                kind: "srpm".into(),
                name_is_placeholder: false,
            });
        }
        if self.config.effective_stage().produces_binary() {
            outputs.push(Output {
                name: "rpmlint.log".into(),
                kind: "rpmlint".into(),
                name_is_placeholder: false,
            });
            outputs.push(Output {
                name: "rpmcrab.json".into(),
                kind: "rpmcrab".into(),
                name_is_placeholder: false,
            });
        }
        if sidecar.is_some() {
            outputs.push(Output {
                name: "_modulemd.yaml".into(),
                kind: "modulemd".into(),
                name_is_placeholder: false,
            });
        }
        if summary.dynamic_build_requires {
            outputs.push(Output {
                name: "_generated_buildreqs".into(),
                kind: "generated-buildreqs".into(),
                name_is_placeholder: false,
            });
        }
        let mut declaration = Declaration {
            inputs,
            dependencies: dedup_dependencies(&summary.build_requires),
            conflicts: dedup_dependencies(&summary.build_conflicts),
            outputs,
            ..Default::default()
        };
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;
        Ok(declaration)
    }

    fn plan_inner(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(BackendError::Unsupported(format!(
                "rpm supports engine-root only, not {}",
                context.mode().name()
            )));
        }
        validate_request_fields(request, self.supported_request_fields())?;
        // vminstall/installonly install into the engine root:
        // the container root is the VM image equivalent, and
        // the scheduler lists base-system packages (grep,
        // util-linux) as vminstall only.
        validate_dependency_flags(
            request,
            &[
                "preinstall",
                "runscripts",
                "noinstall",
                "vminstall",
                "installonly",
            ],
        )?;

        // Effective config: backend config, topdir from the
        // request layout, distro macros, caller defines/features.
        let mut config = self.config.clone();
        config.set_topdir(topdir_from_layout(request)?)?;
        // Distro settings, defines, release, and features are
        // applied through the shared value validation: see
        // `apply_request_values`.
        let (distro_optflags, effective_release) = apply_request_values(&mut config, request)?;
        let effective_release = effective_release.as_deref();
        if request.checks() == Some(false) {
            config.set_nocheck(true);
        }
        if let Some(jobs) = request.jobs() {
            config.set_jobs(Some(jobs));
        }
        // Metadata stamps are applied in `apply_request_values`
        // above (disturl/vcs macros, host-arch refusal);
        // incarnation/buildtime/disturl/release render into
        // the stock `.buildenv` config file below and the
        // package stamp substitutes `@OBS_PACKAGE@` in the
        // recipe.
        // A dangling distro continuation would swallow the
        // plan's own appended macro lines into its body;
        // refuse it before appending anything.
        config.macros().validate_rpmmacros()?;
        if request
            .required_capabilities()
            .iter()
            .any(|capability| capability == "debuginfo")
        {
            // The stock debuginfo insertion macros, as the
            // stock rpmmacros carries them: %prep/%package
            // expand the debug-package insertion once, and
            // _build_create_debug arms it. The staged spec
            // stays byte-identical to stock staging; no
            // %debug_package line is inserted into it.
            // Without the capability the caller undefines
            // _enable_debug_packages instead (OBS adapter).
            config.macros_mut().define("_build_create_debug", "1")?;
            config.macros_mut().verbatim_lines([
                "%prep %{?!__debug_package:%{?_build_create_debug:%?_build_insert_debug_package}}%%prep",
                "%package %{?!__debug_package:%{?_build_create_debug:%?_build_insert_debug_package}}%%package",
                // Backslash-continued, as stock writes it:
                // the single-line form does not declare the
                // debuginfo subpackages (corpus shape:
                // debug files generated, then unpackaged).
                "%_build_insert_debug_package \\",
                "%global __debug_package 1 \\",
                "%undefine _enable_debug_packages \\",
                "%debug_package",
            ])?;
        } else {
            config
                .macros_mut()
                .verbatim_line("%undefine _enable_debug_packages")?;
        }

        build::validate_recipe_path(request.recipe())?;
        let path = recipe_inside_sources(request)?;
        let raw_source = read_spec_source(&path)?;
        let source = substitute_recipe_tokens(&raw_source, request)?;
        // Caller and distro macros override arch-family
        // names exactly as spec definitions do: the scan
        // judges conditional certainty against them, never
        // by the standard expansion of an overridden name.
        let overridden = macro_override_names(request, &config)?;
        let family_inputs = macro_family_inputs(request, &config)?;
        let summary = spec::parse_spec_for_arch_and_inputs(
            &source,
            Some(request.arch()),
            &overridden,
            &family_inputs,
        )?;
        // The scheduler release stamps the build, as stock
        // obs-build stamps it: defining the %release macro
        // alone does not move the spec Release tag, so a
        // differing effective release rewrites the staged
        // spec's main Release line and the summary (hence
        // the expected artifact names) is re-derived from
        // the stamped spec.
        let (source, summary) = match effective_release {
            Some(release) if release != summary.release => {
                let stamped = stamp_release(&source, release)?;
                let stamped_summary = spec::parse_spec_for_arch_and_inputs(
                    &stamped,
                    Some(request.arch()),
                    &overridden,
                    &family_inputs,
                )?;
                if stamped_summary.release != release
                    || stamped_summary.name != summary.name
                    || stamped_summary.version != summary.version
                {
                    return Err(BackendError::Unsupported(
                        "stamping the release changed the spec identity; refusing".into(),
                    ));
                }
                (stamped, stamped_summary)
            }
            _ => (source, summary),
        };
        if let Some(epoch) = request.source_date_epoch() {
            validate_spec_reproducible_profile(&source, epoch)?;
        }
        // Internal baselibs: the modelled generation plan, or
        // a refusal naming what is outside it — never a build
        // without the baselibs packages stock would create.
        // Generation derives from built binary packages, so a
        // stage producing none refuses when naming applies.
        // The derivation runs inside the metered
        // declaration, and declaration_inner refuses
        // generation without a binary stage; planning adds
        // no unmetered refusal of its own before it.
        let (declaration, baselibs_derivation, modulemd_sidecar) =
            self.declaration_with_derivations(request, &summary)?;
        let baselibs_packages = &baselibs_derivation.packages;

        // Staging from the topdir plan; a macro-bearing
        // destination cannot be staged literally.
        let staging_plan = staging_plan(&config, request, &summary)?;
        let mut staging = Vec::new();
        let mut recipe_destination = None;
        for entry in &staging_plan.entries {
            let destination = entry.destination.clone().ok_or_else(|| {
                BackendError::Unsupported(format!(
                    "staging destination for {} carries macros; cannot stage literally",
                    entry.label
                ))
            })?;
            if entry.kind == StagedKind::Recipe {
                recipe_destination = Some(destination.clone());
            }
            let source = match &entry.origin {
                // A relative origin is already source-tree-relative.
                // An absolute origin must name a file inside the
                // source tree and is reduced to that form; one
                // outside is refused, never staged as given.
                InputSource::File(path) if !path.is_absolute() => StagingSource::File(path.clone()),
                InputSource::File(path) => StagingSource::File(
                    path.strip_prefix(request.sources())
                        .map(Path::to_owned)
                        .map_err(|_| {
                            BackendError::Unsupported(
                                "staging source file is outside the source tree".into(),
                            )
                        })?,
                ),
                InputSource::Url(url) => StagingSource::Materialized(url.clone()),
                InputSource::Generated => {
                    return Err(BackendError::Unsupported(format!(
                        "generated input {} cannot be staged",
                        entry.label
                    )));
                }
            };
            staging.push(StagingEntry {
                label: entry.label.clone(),
                source,
                destination,
            });
        }
        let recipe_destination = recipe_destination
            .ok_or_else(|| BackendError::Unsupported("staging plan carries no recipe".into()))?;

        // Install: rpm into the root, the shared cumulated
        // closure shape (see rpm_closure_install_steps).
        let install_steps = super::rpm_closure_install_steps(request, request.source_date_epoch())?;
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;

        // Build: rpmbuild on the staged recipe; the request
        // recipe path is replaced by its staged destination.
        let staged_request = request
            .clone()
            .with_recipe(recipe_destination.clone())
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        // The _topdir macro must be absolute when rpmbuild
        // runs — it cds into the build directory, where a
        // relative _topdir breaks %{SOURCE0} expansion — but
        // absolute in the executor namespace, not the host
        // layout root. The config topdir stays root-relative
        // here; the command carries it as a root-relative path
        // for the executor to resolve.
        // Stock obs-build runs rpmbuild through
        // `su - <build user>`: the root profile is sourced
        // first and distro build policy travels in it
        // (SUSE_ZNOW/SUSE_ASNEEDED). Declare the login shell
        // so the executor reproduces that environment.
        let invocation = rpmbuild_command(&config, &staged_request)?;
        let mut build_step =
            Step::build("rpmbuild", invocation.command.clone()).with_login_shell(true);
        // Stock obs-build derives SOURCE_DATE_EPOCH from the
        // latest .changes entry and clamps file mtimes to
        // epoch+1; the caller carries that epoch in the
        // request. Without it rpmbuild stamps build time
        // into payload digests and build-id, and the same
        // source builds differently in each arm.
        // The epoch environment is shared by every step
        // in the plan: the baselibs generation step below
        // runs a second rpmbuild for the generated
        // packages, and their payload digests stamp build
        // time exactly as the source package's would
        // without it; the rpmcrab log capture and the
        // modulemd stamp write declared OTHER artifacts
        // and pin their mode/mtime from the same
        // environment; the hook steps mutate the root or
        // the artifact list, so stock scripts and checks
        // see the canonical profile instead of ambient
        // values. The genbuildreqs probe inherits it
        // through the rpmbuild step environment below.
        let epoch_env = match request.source_date_epoch() {
            Some(epoch) => {
                let mtime = epoch.checked_add(1).ok_or_else(|| {
                    BackendError::Unsupported("source_date_epoch has no mtime successor".into())
                })?;
                let mut env: std::collections::BTreeMap<String, StepText> =
                    buildcrab_core::reproducible::canonical_build_environment(epoch)
                        .map_err(|error| BackendError::Unsupported(error.to_string()))?
                        .into_iter()
                        .map(|(key, value)| (key, value.into()))
                        .collect();
                env.insert("SOURCE_DATE_EPOCH_MTIME".into(), mtime.to_string().into());
                Some(env)
            }
            None => None,
        };
        if let Some(env) = &epoch_env {
            build_step = build_step.with_env(env.clone());
        }

        // Artifacts: exact expected paths only, generated
        // baselibs packages included. A summary whose expected
        // names cannot be derived fails closed; no glob
        // fallback collects whatever packages are present. The
        // validated list is derived once and reused by the
        // artifact specs, the rpmcrab file list, and the
        // baselibs source lookup below.
        let artifacts = artifacts::expected_artifacts_with_baselibs(
            &config,
            request,
            &summary,
            baselibs_packages,
        )?;
        let mut specs = Vec::new();
        for artifact in &artifacts {
            let kind = match artifact.kind {
                ArtifactKind::Binary => "rpm",
                ArtifactKind::Source => "srpm",
                ArtifactKind::DebugInfo => "debuginfo",
                ArtifactKind::DebugSource => "debugsource",
            };
            specs.push(
                ArtifactSpec::new(
                    kind,
                    format!(
                        "{}/{}",
                        buildcrab_core::backend::posix_path(&artifact.directory)?,
                        artifact.file_name
                    ),
                )
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            );
            // Debug packages are produced only for packages
            // carrying debuginfo; exact optional specs collect
            // them when rpmbuild writes them and never glob.
            if artifact.kind == ArtifactKind::Binary
                && artifact.arch != "noarch"
                && request
                    .required_capabilities()
                    .iter()
                    .any(|capability| capability == "debuginfo")
            {
                for kind in ["debuginfo", "debugsource"] {
                    let file_name = artifact.file_name.replacen(
                        &format!("{}-", artifact.package),
                        &format!("{}-{kind}-", artifact.package),
                        1,
                    );
                    specs.push(
                        ArtifactSpec::new(
                            kind,
                            format!(
                                "{}/{}",
                                buildcrab_core::backend::posix_path(&artifact.directory)?,
                                file_name
                            ),
                        )
                        .map_err(|error| BackendError::Unsupported(error.to_string()))?
                        .optional(),
                    );
                }
            }
        }

        // A stamped changelog replaces the staged recipe with
        // the same spec carrying the changelog section; the
        // stamped spec must still parse to the same declaration,
        // so stamping can never change what is built beyond the
        // changelog itself.
        let mut config_files = Vec::new();
        // A recipe the plan rewrote (changelog stamped, or
        // `@OBS_PACKAGE@` substituted) travels as a config file
        // at the recipe destination, never as the staged
        // original beside it.
        let recipe_contents = if let Some(changelog) = request.changelog() {
            let stamped = changelog::stamp_changelog(&source, changelog)?;
            let stamped_summary = spec::parse_spec_for_arch_and_inputs(
                &stamped,
                Some(request.arch()),
                &overridden,
                &family_inputs,
            )?;
            let stamped_declaration = self.declaration_from_derivations(
                request,
                &stamped_summary,
                &baselibs_derivation,
                modulemd_sidecar.as_ref(),
            )?;
            if stamped_declaration != declaration {
                return Err(BackendError::Unsupported(
                    "stamping the changelog changed the spec declaration; refusing".into(),
                ));
            }
            Some(stamped)
        } else if source != raw_source {
            Some(source.clone())
        } else {
            None
        };
        if let Some(contents) = recipe_contents {
            staging.retain(|entry| entry.destination != recipe_destination);
            config_files.push(ConfigFile {
                path: recipe_destination.clone(),
                contents,
                mode: 0o644,
            });
        }
        // Macro transport rides the invocation's staged
        // config files (the stock rpmmacros file in the
        // build user's home; see `rpmbuild_command`).
        // Optflags ride ~/.rpmrc in stock queryconfig form
        // for the same platform-reload reason.
        config_files.extend(invocation.config_files.iter().cloned());
        if let Some(optflags) = &distro_optflags {
            // Stock queryconfig appends ` -g` to the
            // optflags line under BUILD_DEBUG; without
            // it the compiler line differs from stock
            // by one -g and the binary payload with it.
            let debug = if request
                .required_capabilities()
                .iter()
                .any(|capability| capability == "debuginfo")
            {
                " -g"
            } else {
                ""
            };
            config_files.push(ConfigFile {
                path: request.root_layout().home().join(".rpmrc"),
                contents: format!("optflags: {optflags}{debug}\n"),
                mode: 0o644,
            });
        }
        if request.metadata().has_buildenv_stamps() || effective_release.is_some() {
            config_files.push(ConfigFile {
                path: PathBuf::from(".buildenv"),
                contents: buildcrab_core::contract::render_buildenv(
                    request.metadata(),
                    effective_release,
                ),
                mode: 0o644,
            });
        }

        // rpmcrab over the produced packages (debuginfo and
        // debugsource excluded, as stock; baselibs-generated
        // packages too, stock creates them after the lint),
        // machine records in OTHER/rpmcrab.json and the
        // human report rendered from them in
        // OTHER/rpmlint.log. rpmcrab is the preferred
        // validator. Absence is enforced where the distro
        // provisions rpmcrab; on old distros carrying no
        // rpmcrab package (SLE 12-era, where nobody
        // backports it) a fallback step runs the root's
        // rpmlint instead, so the build is validated by
        // default rather than not at all (see
        // `rpmcrab_missing_program`). The fallback runs
        // only where rpmcrab is absent, never beside or
        // instead of a present-but-broken rpmcrab, which
        // fails explicitly in every executor. The log keeps the stock
        // `rpmlint.log` name, artifact kind, and step id:
        // OBS collection, `_statistics` TIME_rpmlint, and
        // build summaries key on them.
        let layout = TopdirLayout::from_config(&config);
        // (path, executor-absolute, legacyversion glob):
        // a relative layout path travels root-relative
        // for the executor to resolve against the
        // prepared root or mount point;
        // the glob shape is the artifact's declared
        // legacyversion pattern, never inferred from an
        // incidental asterisk in a file name.
        let mut lint_files: Vec<(String, bool, bool)> = Vec::new();
        for artifact in &artifacts {
            if artifact.kind == ArtifactKind::Binary
                && (artifact.package.ends_with("-debuginfo")
                    || artifact.package.ends_with("-debugsource")
                    || baselibs_packages
                        .iter()
                        .any(|package| package.generated == artifact.package))
            {
                continue;
            }
            let (file, absolute) = executor_join(&artifact.directory, &artifact.file_name)?;
            lint_files.push((file, absolute, artifact.legacy_version.is_some()));
        }
        let other = layout.other.clone();
        let (lint_log, _) = executor_join(&other, "rpmlint.log")?;
        let (lint_json, _) = executor_join(&other, "rpmcrab.json")?;
        // rpmlint.log and rpmcrab.json are declared
        // outputs, so the specs are required and the step
        // always writes both: the executor capture
        // publishes the machine document verbatim and
        // renders the log from its records and typed
        // verdict summary (or publishes the absent/broken
        // note and its status document), with the
        // canonical mode/mtime pin, whatever the lint
        // verdict.
        specs.push(
            ArtifactSpec::new("rpmlint", lint_log.trim_start_matches('/').to_owned())
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        );
        specs.push(
            ArtifactSpec::new("rpmcrab", lint_json.trim_start_matches('/').to_owned())
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        );
        // Paths travel as argv values the executor resolves
        // (root-relative, or already executor-absolute for an
        // absolute layout), so no literal /OTHER path is
        // baked in for a container executor whose root is a
        // mount point.
        let step_path = |path: &str, absolute: bool| -> Result<StepText, BackendError> {
            if absolute {
                Ok(StepText::literal(path.to_owned()))
            } else {
                PosixPath::new(path.to_owned())
                    .map(StepText::root_path)
                    .map_err(|error| BackendError::Unsupported(error.to_string()))
            }
        };
        // Stock hook directories, one runner for every
        // phase: finalize-system root setup before the
        // first rpmbuild command (the genbuildreqs probe
        // included), post-mkbaselibs-checks after baselibs
        // generation, and the post-build checks after
        // packaging. Scripts run in name order, failing
        // the build on the first failure; only regular
        // executable files run (a subdirectory is
        // searchable but never a hook; -f still allows a
        // symlink to an executable). Absent directories
        // are no hooks, as stock's glob over an absent
        // directory runs none. The scripts read the stock
        // build environment: TOPDIR (argv,
        // executor-resolved), BUILD_ROOT=/ and HOME=/root
        // as stock exports them into the chroot, and
        // /.build.packages naming the topdir. Only the
        // post-build checks carry the running marker the
        // comparator judges; finalize and mkbaselibs
        // cleanup are setup/mutation, not verdicts. Every
        // hook carries the shared epoch environment like
        // the writer steps: finalize-system mutates the
        // root the build then packages, the mkbaselibs
        // cleanup mutates the artifact list, and a stock
        // check stamping time, hostname, or locale into
        // the root or its output must see the canonical
        // profile, never ambient values.
        let hook_step =
            |id: &'static str, dirs: &'static str, announce: bool| -> Result<Step, BackendError> {
                let announce = if announce {
                    "echo \"... running ${script##*/}\"; "
                } else {
                    ""
                };
                let script = format!(
                    "TOPDIR=$1; PNAME=$2; export TOPDIR PNAME; \
                 for dir in {dirs}; do \
                 [ -d \"$dir\" ] || continue; \
                 rm -f /.build.packages; \
                 ln -s \"${{TOPDIR#/}}\" /.build.packages || \
                 ln -s . /.build.packages || exit 1; \
                 break; done; \
                 for dir in {dirs}; do \
                 [ -d \"$dir\" ] || continue; \
                 for script in \"$dir\"/*; do \
                 [ -f \"$script\" ] && [ -x \"$script\" ] \
                 || continue; \
                 {announce}\
                 BUILD_ROOT=/ HOME=/root \"$script\" || exit 1; \
                 done; done"
                );
                let (topdir_text, topdir_absolute) = build::executor_path_text(&layout.topdir)?;
                // Stock runs the hooks as root in the chroot;
                // several checks chroot and install, which the
                // build user cannot.
                let mut step = Step::build(
                    id,
                    BuildCommand::new_typed(
                        "/bin/sh",
                        vec![
                            StepText::literal("-c"),
                            StepText::literal(script),
                            StepText::literal(format!("buildcrab-{id}")),
                            step_path(&topdir_text, topdir_absolute)?,
                            StepText::literal(
                                summary
                                    .expanded_package_name(&summary.name)
                                    .unwrap_or_else(|_| summary.name.clone()),
                            ),
                        ],
                    )?,
                )
                .with_run_as(buildcrab_core::runner::RunAs::Root);
                if let Some(env) = &epoch_env {
                    step = step.with_env(env.clone());
                }
                Ok(step)
            };
        // Typed rpmcrab argv, never a shell script: one
        // machine-format run whose records and typed
        // verdict summary publish as rpmcrab.json and
        // render the rpmlint.log report, framed in the
        // build log with the stock report header.
        // Baselibs-generated packages (legacyversion
        // included) are excluded above, as stock creates
        // them after the lint; a legacyversion pattern
        // reaching argv would travel as its declared
        // dated-release glob, expanded in-root by the
        // executor, never inferred from an asterisk in
        // an ordinary file name. With no
        // binary packages rpmcrab still runs and reports
        // the empty session, so both artifacts are always
        // a real lint report or the absent/broken note.
        // One file argv for both validators: the
        // fallback judges the same package set in the
        // same declared-glob shape, never a second
        // construction that can drift (an asterisk in
        // an ordinary file name is not a glob).
        let mut lint_file_args = Vec::new();
        for (file, absolute, legacy_glob) in &lint_files {
            if *legacy_glob {
                lint_file_args.push(
                    PosixPath::new(file.clone())
                        .and_then(StepText::root_glob)
                        .map_err(|error| BackendError::Unsupported(error.to_string()))?,
                );
            } else {
                lint_file_args.push(step_path(file, *absolute)?);
            }
        }
        let mut rpmcrab_args = vec![
            StepText::literal("--info"),
            StepText::literal("--format"),
            StepText::literal("json"),
        ];
        rpmcrab_args.extend(lint_file_args.iter().cloned());
        let capture = OutputCapture::new(
            PosixPath::new(lint_log.clone())
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        )
        .with_frame("\nRPMLINT report:\n===============\n", "\n")
        .with_rpmcrab_json(
            PosixPath::new(lint_json.clone())
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        );
        let missing = rpmcrab_missing_program(&config, request);
        let fallback = matches!(missing, MissingProgram::Skip(_));
        let capture = match missing {
            MissingProgram::Skip(note) => capture.with_missing_program_note(note),
            MissingProgram::Fail(note) => capture.with_missing_program_failure(note),
        };
        // The capture carries the shared epoch environment
        // like rpmbuild, baselibs, and the modulemd stamp,
        // so a declared source_date_epoch reaches the log
        // pin instead of ambient metadata. The step id stays
        // `rpmlint` for the OBS timing contract above.
        let mut lint_step = Step::build(
            "rpmlint",
            BuildCommand::new_typed("/usr/bin/rpmcrab", rpmcrab_args)?,
        )
        .with_output_capture(capture);
        if let Some(env) = &epoch_env {
            lint_step = lint_step.with_env(env.clone());
        }
        // Old-distro fallback: the root's rpmlint over
        // the same packages, publishing the same two
        // artifacts with `validator: rpmlint` in the
        // machine record. It runs only where rpmcrab is
        // absent (the executors skip it whole otherwise,
        // capture files untouched), the raw log and
        // rpmlint's exit verdict are recorded — the
        // report is never parsed — and the build
        // proceeds (`AllowExit`: rpmlint's exit is
        // evidence, not a gate, but an executor error is
        // indeterminate and fails — the container
        // presence probe cannot prove rpmcrab absent, or
        // rpmlint itself cannot be judged — never
        // leaving the primary skip record with no
        // verdict); both tools absent
        // publishes the explicit no-validator note.
        // New distros provision rpmcrab and get no
        // fallback step: absence there stays the
        // enforced failure.
        let fallback_step = if fallback && !lint_files.is_empty() {
            let rpmlint_args = lint_file_args.clone();
            let capture = OutputCapture::new(
                PosixPath::new(lint_log.clone())
                    .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            )
            .with_frame("\nRPMLINT report:\n===============\n", "\n")
            .with_rpmlint_record(
                PosixPath::new(lint_json.clone())
                    .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            )
            .with_missing_program_note(
                "rpmcrab and rpmlint both absent from build root; no validator ran\n",
            );
            let mut step = Step::build(
                "rpmlint-fallback",
                BuildCommand::new_typed("/usr/bin/rpmlint", rpmlint_args)?,
            )
            .with_output_capture(capture)
            .with_failure_policy(buildcrab_core::install::FailurePolicy::AllowExit)
            .with_run_if_program_absent("/usr/bin/rpmcrab");
            if let Some(env) = &epoch_env {
                step = step.with_env(env.clone());
            }
            Some(step)
        } else {
            None
        };

        // Dynamic build-requires: probe with `rpmbuild -br`
        // before the build, as stock obs-build does, and write
        // the additional generated requirements to
        // OTHER/_generated_buildreqs. The baseline is the
        // rpm-expanded static set from `rpmspec --requires`
        // with the same target and macro transport, never the
        // macro-unexpanded conditional union the declaration
        // carries. Exit 11 from -br means the generated set
        // was written, not a failure; the diff is exact-line
        // (name plus constraint), never stock `uniq -u`. When
        // the build then fails for missing generated
        // dependencies, the verdict kind is
        // generated-build-requires and this file carries the
        // set to re-resolve.
        let mut build_steps = Vec::new();
        // finalize-system sets up the root stock builds
        // in; it runs before the first rpmbuild command,
        // not after packaging, so its effects reach the
        // build and its payload.
        build_steps.push(hook_step(
            "finalize-system",
            "/usr/lib/build/finalize-system",
            false,
        )?);
        if summary.dynamic_build_requires {
            let probe = rpmbuild_command_for_stage(&config, &staged_request, Stage::BuildRequires)?;
            let (generated, generated_absolute) = executor_join(&other, "_generated_buildreqs")?;
            let srpms = layout.srpms.clone();
            let (srpms_text, srpms_absolute) = build::executor_path_text(&srpms)?;
            // Static baseline command: rpmspec with the probe
            // invocation's target, defines, features, and
            // recipe, -br replaced by the requires query.
            // Allowlisted: rpmbuild-only flags (buildroot,
            // nodeps, nocheck, verbosity) are dropped, since
            // rpmspec rejects or is corrupted by them; an
            // unrecognised probe argument refuses instead of
            // being copied blindly.
            let mut static_args: Vec<StepText> = Vec::new();
            let probe_args = probe.command.args();
            let mut index = 0;
            while index < probe_args.len() {
                let arg = &probe_args[index];
                let text = arg.resolve("");
                let take_value = |static_args: &mut Vec<StepText>| {
                    static_args.push(arg.clone());
                    if let Some(value) = probe_args.get(index + 1) {
                        static_args.push(value.clone());
                    }
                };
                match text.as_str() {
                    "-br" => {
                        static_args.push(StepText::literal("-q"));
                        static_args.push(StepText::literal("--srpm"));
                        static_args.push(StepText::literal("--requires"));
                    }
                    "--target" | "--define" | "--with" | "--without" => {
                        take_value(&mut static_args);
                        index += 1;
                    }
                    "--buildroot" => index += 1,
                    "--nodeps" | "--nocheck" | "--verbose" | "--quiet" => {}
                    _ if text.starts_with("--undefine=") => {
                        static_args.push(arg.clone());
                    }
                    _ if index + 1 == probe_args.len() => {
                        // The recipe path, last argument.
                        static_args.push(arg.clone());
                    }
                    _ => {
                        return Err(BackendError::Unsupported(format!(
                            "probe argument {text:?} has no rpmspec baseline form; refusing"
                        )));
                    }
                }
                index += 1;
            }
            let mut args = vec![
                StepText::literal("-c"),
                StepText::literal(genbuildreqs::PROBE_SCRIPT),
                StepText::literal("buildcrab-genbuildreqs"),
                step_path(&generated, generated_absolute)?,
                step_path(&srpms_text, srpms_absolute)?,
                StepText::literal((static_args.len() + 1).to_string()),
                StepText::literal((probe.command.args().len() + 1).to_string()),
                StepText::literal("rpmspec"),
            ];
            args.extend(static_args);
            args.push(StepText::literal(probe.command.program().to_owned()));
            args.extend(probe.command.args().iter().cloned());
            build_steps.push(
                Step::build("genbuildreqs", BuildCommand::new_typed("/bin/sh", args)?)
                    .with_login_shell(true)
                    .with_env(build_step.env.clone()),
            );
            // The generated set is a declared output: collected
            // into the manifest and staged to the collection
            // OTHER directory, so the caller re-resolving on
            // exit 9 actually receives it. The probe writes it
            // before the build, so required is safe.
            specs.push(
                ArtifactSpec::new(
                    "generated-buildreqs",
                    generated.trim_start_matches('/').to_owned(),
                )
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            );
        }
        build_steps.push(build_step);
        // Post-build checks, as stock obs-build runs
        // them: every regular executable in
        // /usr/lib/build/checks and
        // /usr/lib/build/post-build-checks in the root.
        // Leap installs the 50-check-* set whose filelist
        // check fails builds stock fails; without this
        // step the engine succeeded where stock refused.
        build_steps.push(hook_step(
            "post-build-checks",
            "/usr/lib/build/checks \
             /usr/lib/build/post-build-checks",
            true,
        )?);
        build_steps.push(lint_step);
        if let Some(fallback_step) = fallback_step {
            build_steps.push(fallback_step);
        }
        // Baselibs generation runs in the root after the
        // post-build checks and rpmcrab, as stock
        // obs-build creates baselibs last, deriving each
        // generated package
        // from its built source package (see
        // `baselibs::BASELIBS_GENERATION_SCRIPT` for the payload
        // fidelity rules). Paths travel as argv values the
        // executor resolves, as with the rpmcrab step.
        if !baselibs_packages.is_empty() {
            // The shared executor-path conversion: the
            // same text the rpmbuild _topdir define and
            // the post-build checks receive.
            let (topdir_text, topdir_absolute) = build::executor_path_text(&layout.topdir)?;
            let mut args = vec![
                StepText::literal("-c"),
                StepText::literal(baselibs::BASELIBS_GENERATION_SCRIPT),
                StepText::literal("buildcrab-baselibs"),
                step_path(&topdir_text, topdir_absolute)?,
            ];
            for package in baselibs_packages {
                let source = artifacts
                    .iter()
                    .find(|artifact| {
                        artifact.kind == ArtifactKind::Binary && artifact.package == package.source
                    })
                    .ok_or_else(|| {
                        BackendError::Unsupported(format!(
                            "baselibs source package {} has no expected artifact; refusing",
                            package.source
                        ))
                    })?;
                let (source_path, source_absolute) =
                    executor_join(&source.directory, &source.file_name)?;
                args.push(step_path(&source_path, source_absolute)?);
                args.push(StepText::literal(package.generated.clone()));
                args.push(StepText::literal(package.target_arch.clone()));
                args.push(StepText::literal(package.target_type.clone()));
                args.push(StepText::literal(
                    if package.autoreqprov { "on" } else { "off" }.to_owned(),
                ));
                args.push(StepText::literal(package.dependencies.len().to_string()));
                for dependency in &package.dependencies {
                    args.push(StepText::literal(dependency.clone()));
                }
                args.push(StepText::literal(package.scriptlets.len().to_string()));
                for scriptlet in &package.scriptlets {
                    args.push(StepText::literal(scriptlet.clone()));
                }
                args.push(StepText::literal(package.prefix.clone()));
                args.push(StepText::literal(package.configdir.clone()));
                args.push(StepText::literal(package.legacy_version.clone()));
                args.push(StepText::literal(package.rules.len().to_string()));
                for rule in &package.rules {
                    args.push(StepText::literal(rule.clone()));
                }
            }
            let mut baselibs_step =
                Step::build("baselibs", BuildCommand::new_typed("/bin/sh", args)?);
            if let Some(env) = &epoch_env {
                baselibs_step = baselibs_step.with_env(env.clone());
            }
            build_steps.push(baselibs_step);
            // Stock runs post-mkbaselibs-checks after
            // mkbaselibs: its cleanup hook removes RPMs,
            // so the published binary list is the list
            // after it. Only with baselibs generation.
            build_steps.push(hook_step(
                "post-mkbaselibs-checks",
                "/usr/lib/build/post-mkbaselibs-checks",
                false,
            )?);
        }
        // Module sidecar: stock stamps OTHER/_modulemd.yaml
        // from the built RPMs after baselibs generation and
        // the post-build checks, so the stamped NEVRA and
        // license lists are the final artifact list. The
        // host-rendered template travels as a config file;
        // the stamp script fills its sentinels in the root.
        // The stamp is a writer step: it carries the shared
        // epoch environment like rpmbuild and baselibs, so a
        // declared source_date_epoch reaches it and the
        // stamped mode/mtime pin instead of staying ambient.
        if let Some(sidecar) = &modulemd_sidecar {
            let template_path = other.join(".modulemd-template.yaml");
            config_files.push(ConfigFile {
                path: template_path.clone(),
                contents: sidecar.template.clone(),
                mode: 0o644,
            });
            let (topdir_text, topdir_absolute) = build::executor_path_text(&layout.topdir)?;
            let (template_text, template_absolute) = build::executor_path_text(&template_path)?;
            let output_path = other.join("_modulemd.yaml");
            let (output_text, output_absolute) = build::executor_path_text(&output_path)?;
            specs.push(
                ArtifactSpec::new("modulemd", output_text.trim_start_matches('/').to_owned())
                    .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            );
            let mut modulemd_step = Step::build(
                "modulemd",
                BuildCommand::new_typed(
                    "/bin/sh",
                    vec![
                        StepText::literal("-c"),
                        StepText::literal(modulemd::MODULEMD_STAMP_SCRIPT),
                        StepText::literal("buildcrab-modulemd"),
                        step_path(&topdir_text, topdir_absolute)?,
                        step_path(&template_text, template_absolute)?,
                        step_path(&output_text, output_absolute)?,
                    ],
                )?,
            );
            if let Some(env) = &epoch_env {
                modulemd_step = modulemd_step.with_env(env.clone());
            }
            build_steps.push(modulemd_step);
        }

        let directories = TopdirLayout::from_config(&config).directories();
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_config_files(config_files)
            .with_staging(staging)
            .with_directories(directories)
            .with_build_steps(build_steps)
            .with_artifact_specs(specs);
        let plan = buildcrab_core::sccache::apply(plan, request)?;
        plan.validate()?;
        Ok(plan)
    }

    fn declare_inner(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        build::validate_recipe_path(request.recipe())?;
        let path = recipe_inside_sources(request)?;
        let raw_source = read_spec_source(&path)?;
        let source = substitute_recipe_tokens(&raw_source, request)?;
        let overridden = macro_override_names(request, &self.config)?;
        let family_inputs = macro_family_inputs(request, &self.config)?;
        let summary = spec::parse_spec_for_arch_and_inputs(
            &source,
            Some(request.arch()),
            &overridden,
            &family_inputs,
        )?;
        self.declaration(request, &summary)
    }
}

#[cfg(feature = "rpm")]
/// Apply the request values this backend advertises support
/// for — metadata stamps, changelog text, distro settings,
/// defines, release, build-condition features — to
/// `config`, refusing every value that cannot
/// be honoured naming it. Shared by `plan` (which applies to
/// the build config) and `validate_init` (which applies to a
/// scratch clone and discards it), so an unhonourable value
/// refuses at init, before an adapter touches the build
/// root, and the two surfaces cannot drift. Returns the
/// distro optflags line and the effective release.
fn apply_request_values(
    config: &mut RpmConfig,
    request: &BuildRequest,
) -> Result<(Option<String>, Option<String>), BackendError> {
    // Metadata stamps: a host arch differing from the target
    // is a cross build and refuses. Changelog text is
    // validated in its pure form here; stamping it into the
    // recipe stays plan work. The disturl/vcs macro defines
    // land at the end, below.
    validate_metadata(request)?;
    if let Some(changelog) = request.changelog() {
        changelog::validate_changelog_text(changelog)?;
    }
    // Only `macros`, `optflags`, `release`, and
    // `buildflags` are applied; every other
    // setting is refused naming the key, never dropped
    // unverified. Solver-side buildconfig directives belong
    // in the resolved dependency set the caller sends.
    let mut distro_release: Option<&str> = None;
    let mut distro_optflags: Option<String> = None;
    for (key, values) in request.distro().settings() {
        match key.as_str() {
            "macros" => {
                if values.iter().all(|value| value.trim_ascii().is_empty()) {
                    return Err(BackendError::Unsupported(
                        "distro setting \"macros\" carries no macro definitions".into(),
                    ));
                }
                // Values are physical macro lines; parse
                // them joined so backslash continuations
                // stay one definition.
                let macros = MacroSet::parse_rpmmacros(&format!("{}\n", values.join("\n")))?;
                config.macros_mut().merge(&macros);
            }
            "release" => {
                let [setting] = values.as_slice() else {
                    return Err(BackendError::Unsupported(
                        "distro setting \"release\" must carry exactly one value".into(),
                    ));
                };
                // The Leap form carries a spec: qualifier
                // beside the first value; the scheduler
                // substitutes that part as the concrete
                // release (`lp160.<CI_CNT>.<B_CNT>`, or a
                // concrete `lp160.1` beside a concrete first
                // value). Select it before judging either
                // shape, so a concrete pair never reads as
                // one whitespace-carrying release.
                let selected = setting
                    .split_once(" spec:")
                    .map_or(setting.as_str(), |(_, spec)| spec);
                if selected.contains('<') {
                    // A buildconfig Release template
                    // (`<CI_CNT>.<B_CNT>`): honoured against
                    // the scheduler-substituted concrete
                    // request release it must match, never
                    // stamped or defined as-is.
                    let template = selected;
                    match request.release() {
                        Some(release) if release_template_matches(template, release) => {}
                        Some(_) => {
                            return Err(BackendError::Unsupported(
                                "request release does not match the distro release \
                                 template; refusing"
                                    .into(),
                            ));
                        }
                        None => {
                            return Err(BackendError::Unsupported(
                                "distro release is a template needing the \
                                 scheduler-substituted concrete release; refusing"
                                    .into(),
                            ));
                        }
                    }
                } else {
                    if let Some(release) = request.release()
                        && selected != release
                    {
                        return Err(BackendError::Unsupported(
                            "distro release setting conflicts with the request release".into(),
                        ));
                    }
                    distro_release = Some(selected);
                }
            }
            "optflags" => {
                let [setting] = values.as_slice() else {
                    return Err(BackendError::Unsupported(
                        "distro setting \"optflags\" must carry exactly one value".into(),
                    ));
                };
                // rpmrc form: `<arch> <flags>`. The arch
                // must be the request arch; flags are
                // rpmrc text carried verbatim into
                // ~/.rpmrc, never echoed on refusal.
                let (arch, flags) = setting
                    .split_once(|c: char| c.is_ascii_whitespace())
                    .map(|(arch, flags)| (arch, flags.trim_ascii()))
                    .unwrap_or((setting.as_str(), ""));
                if arch != request.arch() || flags.is_empty() || flags.contains('\n') {
                    return Err(BackendError::Unsupported(
                        "distro optflags do not name the request arch with flags; refusing".into(),
                    ));
                }
                distro_optflags = Some(setting.clone());
            }
            "buildflags" => validate_buildflags(
                values,
                BuildflagPolicy::rpm(),
                BuildflagContext {
                    package: package_identity(
                        request.metadata().package(),
                        request.metadata().disturl(),
                    ),
                    sccache_enabled: buildcrab_core::sccache::enabled(request),
                    jobs: request.jobs().map(|jobs| jobs.get()),
                    changelog_present: request.changelog().is_some(),
                },
            )?,
            _ => {
                return Err(BackendError::Unsupported(format!(
                    "distro setting {key:?} is not supported by this backend"
                )));
            }
        }
    }
    for define in request.defines() {
        let (name, value) = match define.split_once([' ', '\t']) {
            Some((name, value)) => (name, value.trim_ascii()),
            None => (define.as_str(), ""),
        };
        config.macros_mut().define(name, value)?;
    }
    let effective_release = request.release().or(distro_release).map(str::to_owned);
    if let Some(release) = effective_release.as_deref() {
        buildcrab_core::contract::validate_canonical_release(release)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        config.macros_mut().define("release", release)?;
    }
    for feature in request.with_features() {
        config.with_feature(feature.clone())?;
    }
    for feature in request.without_features() {
        config.without_feature(feature.clone())?;
    }
    // disturl/vcs metadata stamps are rpm macros, defined
    // last so they win over distro macros and caller defines
    // naming the same macro (later entries win), as the plan
    // defined them after every other request value. Defining
    // them here, not only in plan, means a value the macro
    // file cannot carry (a trailing continuation) refuses at
    // init, not after an adapter adopted the root.
    if let Some(disturl) = request.metadata().disturl() {
        config.macros_mut().define("disturl", disturl)?;
    }
    if let Some(vcs) = request.metadata().vcs() {
        config.macros_mut().define("vcs", vcs)?;
    }
    // A declared epoch arms the reproducible profile: the
    // engine sets the profile macros itself instead of
    // trusting project configuration to carry them. Without
    // a declared epoch no profile is invented and no epoch
    // is stamped, as stock builds at build time then.
    if let Some(epoch) = request.source_date_epoch() {
        apply_reproducible_profile(config, distro_optflags.as_deref(), epoch)?;
    }
    // A dangling distro continuation would swallow the
    // plan's own appended macro lines into its body; refuse
    // it here so init sees the same refusal as plan.
    config.macros().validate_rpmmacros()?;
    Ok((distro_optflags, effective_release))
}

#[cfg(feature = "rpm")]
/// Native-CPU optflags spellings: each makes the CPU
/// baseline ambient host state, so each refuses under the
/// reproducible profile wherever a walked definition
/// carries it, under any macro name: the distro optflags
/// setting, distro/caller macro definitions, and recipe
/// definitions alike, so an expansion such as
/// `optflags %{myflags}` cannot smuggle a native flag past
/// the literal optflags check. An expansion-valued CPU flag
/// (`-march=%{cpu}` or the unbraced `-march=%cpu`, with
/// `cpu` defined `native`) carries no literal native flag
/// in any walked definition, so it fails closed naming the
/// macro instead of judging the expansion. Other
/// expansions are not refused: a recipe `optflags`
/// self-reference appending a fixed baseline and
/// the stock distro optflags `%{?_lto_cflags}` reference
/// pass when no walked definition carries a native or
/// expansion-valued CPU flag. A distro/caller
/// `optflags` macro already refuses in the rpmmacros
/// staging guard, since the platform macros reload over
/// it.
const NATIVE_OPTFLAGS: [&str; 3] = ["-march=native", "-mtune=native", "-mcpu=native"];

#[cfg(feature = "rpm")]
/// The native optflag `value` carries, if any. A substring
/// match, so an expansion default such as
/// `%{?native:-march=native}` judges too, not only a bare
/// flag token.
fn native_optflag(value: &str) -> Option<&'static str> {
    NATIVE_OPTFLAGS
        .into_iter()
        .find(|flag| value.contains(flag))
}

#[cfg(feature = "rpm")]
/// The CPU flag `value` carries that refuses under the
/// profile, if any: a literal native flag, or an
/// expansion-valued one (`-march=%{cpu}`, `-march=%cpu`,
/// and the `-mtune=`/`-mcpu=` spellings) whose expansion
/// no walked definition judges, returned whole so the
/// refusal names the macro it expands. The prefix match
/// needs no brace, so braced, unbraced, shell
/// (`-march=%(echo native)`), and expression
/// (`-march=%["native"]`) expansions all refuse.
fn refused_cpu_flag(value: &str) -> Option<String> {
    if let Some(flag) = native_optflag(value) {
        return Some(flag.to_owned());
    }
    for prefix in ["-march=%", "-mtune=%", "-mcpu=%"] {
        if let Some(index) = value.find(prefix) {
            let rest = &value[index..];
            let expansion = &rest[prefix.len()..];
            let end = match expansion.chars().next() {
                Some('{') => expansion
                    .find('}')
                    .map_or(rest.len(), |close| prefix.len() + close + 1),
                Some('(') => expansion
                    .find(')')
                    .map_or(rest.len(), |close| prefix.len() + close + 1),
                Some('[') => expansion
                    .find(']')
                    .map_or(rest.len(), |close| prefix.len() + close + 1),
                _ => {
                    let name_len = expansion
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .map(char::len_utf8)
                        .sum::<usize>();
                    prefix.len() + name_len
                }
            };
            return Some(rest[..end].to_owned());
        }
    }
    None
}

#[cfg(feature = "rpm")]
/// Judge one payload compression value from `source`: a
/// single literal token whose thread flag can be pinned.
/// Returns the pinned value. A macro-expansion or
/// multi-token value cannot be judged, so it refuses
/// naming the macro instead of passing a thread count the
/// profile cannot see.
fn judge_payload_value(source: &str, name: &str, value: &str) -> Result<String, BackendError> {
    use buildcrab_core::reproducible::strip_payload_threads;
    if value.contains('%') || value.split_ascii_whitespace().count() != 1 {
        return Err(BackendError::Unsupported(format!(
            "{source} defines reproducible profile macro {name} to a value \
             that cannot be judged; refusing to build stamped reproducible"
        )));
    }
    strip_payload_threads(value).map_err(|error| {
        BackendError::Unsupported(format!(
            "{source} defines reproducible profile macro {name}: {error}; \
             refusing to build stamped reproducible"
        ))
    })
}

#[cfg(feature = "rpm")]
/// Judge one epoch-carrying macro value (`source_date_epoch`
/// or the manual `_buildtime` override) from `source`
/// against the declared epoch beside it in the build
/// environment: a consistent canonical decimal definition
/// passes (the declared epoch pins in the staged macros), an
/// inconsistent or non-numeric one refuses naming the
/// macro and its source, since rpm would stamp or clamp to
/// a different epoch than the environment declares.
fn judge_epoch_macro_value(
    source: &str,
    name: &str,
    value: &str,
    epoch: u64,
) -> Result<(), BackendError> {
    if value.trim_ascii() == epoch.to_string() {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "{source} defines reproducible profile macro {name} \
         inconsistently with the declared epoch; refusing to build \
         stamped reproducible"
    )))
}

#[cfg(feature = "rpm")]
/// Apply the rpm reproducible profile to `config`: judge
/// distro/caller values first, then define the profile
/// macros last so they win. A profile macro undefined or
/// set to a non-profile value by distro or caller macros
/// refuses naming the macro: a deliberate opt-out is never
/// silently overridden, and never silently passed as
/// reproducible either. A value already carrying the
/// profile semantics passes (an rpm-true boolean spelling,
/// or `clamp_to_buildtime`, which clamps to the build time
/// the profile forces to the declared epoch). A continued
/// definition, whose value no single line carries, refuses
/// the same way rather than passing unjudged. Payload
/// compression thread flags strip to a pinned count at the
/// same type and level, and a native-CPU flag in the distro
/// optflags setting or in any distro/caller macro
/// definition, under any name, refuses, since the CPU
/// baseline is ambient host state and an expansion into
/// optflags would smuggle it. A `source_date_epoch` or
/// `_buildtime` macro definition judges against the
/// declared epoch: consistent passes, inconsistent or
/// undefined refuses, and the declared epoch pins in the
/// staged macros either way.
fn apply_reproducible_profile(
    config: &mut RpmConfig,
    optflags: Option<&str>,
    epoch: u64,
) -> Result<(), BackendError> {
    use buildcrab_core::reproducible::{RPM_PROFILE_MACROS, rpm_profile_macro_value_accepted};
    for &(name, _value) in RPM_PROFILE_MACROS {
        if config.macros().is_undefined(name) {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} is undefined by distro or \
                 caller macros; refusing to build stamped reproducible"
            )));
        }
        if config.macros().is_defined(name) && config.macros().get(name).is_none() {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} carries a continued \
                 definition from distro or caller macros that cannot be \
                 judged; refusing to build stamped reproducible"
            )));
        }
        if let Some(existing) = config.macros().get(name)
            && !rpm_profile_macro_value_accepted(name, existing)
        {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} carries a non-profile \
                 value from distro or caller macros; refusing to build \
                 stamped reproducible"
            )));
        }
    }
    if let Some(flag) = optflags.and_then(refused_cpu_flag) {
        return Err(BackendError::Unsupported(format!(
            "distro optflags carry {flag}; refusing to build \
             stamped reproducible"
        )));
    }
    for (name, value) in config.macros().definitions() {
        if let Some(flag) = refused_cpu_flag(&value) {
            return Err(BackendError::Unsupported(format!(
                "distro or caller macros define {name} carrying {flag}; \
                 refusing to build stamped reproducible"
            )));
        }
    }
    for name in ["source_date_epoch", "_buildtime"] {
        if config.macros().is_undefined(name) {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} is undefined by \
                 distro or caller macros; refusing to build stamped reproducible"
            )));
        }
        if config.macros().is_defined(name) && config.macros().get(name).is_none() {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} carries a continued \
                 definition from distro or caller macros that cannot be judged; \
                 refusing to build stamped reproducible"
            )));
        }
        if let Some(existing) = config.macros().get(name) {
            judge_epoch_macro_value("distro or caller macros", name, existing, epoch)?;
        }
    }
    let mut payloads = Vec::new();
    for name in ["_binary_payload", "_source_payload"] {
        if config.macros().is_undefined(name) {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} is undefined by distro or \
                 caller macros; refusing to build stamped reproducible"
            )));
        }
        if config.macros().is_defined(name) && config.macros().get(name).is_none() {
            return Err(BackendError::Unsupported(format!(
                "reproducible profile macro {name} carries a continued \
                 definition from distro or caller macros that cannot be \
                 judged; refusing to build stamped reproducible"
            )));
        }
        if let Some(existing) = config.macros().get(name) {
            let stripped = judge_payload_value("distro or caller macros", name, existing)?;
            if stripped != existing {
                payloads.push((name, stripped));
            }
        }
    }
    for (name, value) in payloads {
        config.macros_mut().define(name, value)?;
    }
    config
        .macros_mut()
        .define("source_date_epoch", epoch.to_string())?;
    for &(name, value) in RPM_PROFILE_MACROS {
        config.macros_mut().define(name, value)?;
    }
    Ok(())
}

#[cfg(feature = "rpm")]
/// Judge recipe macro definitions against the reproducible
/// profile. A spec `%define`/`%global` of a profile macro
/// to a non-profile value, or a `%undefine` of one, refuses
/// naming the macro, and so do the sibling judged macros:
/// a native or expansion-valued CPU flag in any definition
/// (so expanding that macro into `optflags` cannot smuggle
/// it), an automatic (`T0`) or unmodelled threaded
/// `_binary_payload`/`_source_payload` definition (a spec
/// definition wins at parse, so its thread flag cannot be
/// stripped in rpmmacros the way a distro/caller value
/// pins; a fixed thread count in the spec is a
/// deterministic input and passes as written), an
/// `optflags`/payload/`source_date_epoch`/
/// `_buildtime` undefine, and a `source_date_epoch` or
/// `_buildtime` definition inconsistent with the declared
/// epoch. Consistent, equivalent-spelling, unthreaded,
/// or fixed-thread literal definitions pass. Only the plausible
/// line shapes are judged (`%define`, `%global`,
/// `%undefine`, and the braced colon and whitespace
/// spellings, every complete directive in a line, with
/// option flags and backslash continuations joined);
/// anything more exotic is detection-gate territory,
/// never silently passed as reproducible.
fn validate_spec_reproducible_profile(source: &str, epoch: u64) -> Result<(), BackendError> {
    use buildcrab_core::reproducible::{RPM_PROFILE_MACROS, rpm_profile_macro_value_accepted};
    // Judge over logical lines: a directive split by a
    // backslash continuation before or inside its name
    // is the one directive rpm reads.
    let logical_lines = scan::definition_logical_lines(source);
    for line in &logical_lines {
        // rpm expands macros in comment lines and a
        // definition there executes wherever it stands;
        // several braced definitions on one line each
        // execute, and a glued name (`%globalize`) is not
        // a directive but does not hide a real one after
        // it. Judge every complete directive in the line
        // through the shared recognition.
        for definition in scan::definition_directives(line.trim_ascii_start()) {
            let directive = definition.directive;
            let name = definition.name.as_str();
            let value = definition
                .value
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let value = value.as_str();
            if RPM_PROFILE_MACROS
                .iter()
                .any(|(macro_name, _)| *macro_name == name)
            {
                if directive == "undefine" {
                    return Err(BackendError::Unsupported(format!(
                        "recipe undefines reproducible profile macro {name}; \
                     refusing to build stamped reproducible"
                    )));
                }
                if !rpm_profile_macro_value_accepted(name, value) {
                    return Err(BackendError::Unsupported(format!(
                        "recipe defines reproducible profile macro {name} to a \
                     non-profile value; refusing to build stamped reproducible"
                    )));
                }
                continue;
            }
            match name {
                "optflags" => {
                    if directive == "undefine" {
                        return Err(BackendError::Unsupported(
                            "recipe undefines reproducible profile macro optflags; \
                         refusing to build stamped reproducible"
                                .into(),
                        ));
                    }
                    if let Some(flag) = refused_cpu_flag(value) {
                        return Err(BackendError::Unsupported(format!(
                            "recipe optflags carry {flag}; refusing to build \
                         stamped reproducible"
                        )));
                    }
                }
                "_binary_payload" | "_source_payload" => {
                    if directive == "undefine" {
                        return Err(BackendError::Unsupported(format!(
                            "recipe undefines reproducible profile macro {name}; \
                         refusing to build stamped reproducible"
                        )));
                    }
                    // A fixed thread count is pinned by
                    // the spec itself and passes as
                    // written; automatic or unmodelled
                    // threading depends on the host or
                    // cannot be judged and refuses.
                    judge_payload_value("recipe", name, value)?;
                    if matches!(
                        buildcrab_core::reproducible::payload_threads(value),
                        buildcrab_core::reproducible::PayloadThreads::Automatic
                    ) {
                        return Err(BackendError::Unsupported(format!(
                            "recipe defines reproducible profile macro {name} with \
                         automatic payload compression threading that depends \
                         on the host CPU count; refusing to build stamped \
                         reproducible"
                        )));
                    }
                }
                "source_date_epoch" | "_buildtime" => {
                    if directive == "undefine" {
                        return Err(BackendError::Unsupported(format!(
                            "recipe undefines reproducible profile macro {name}; \
                         refusing to build stamped reproducible"
                        )));
                    }
                    judge_epoch_macro_value("recipe", name, value, epoch)?;
                }
                _ => {
                    if directive != "undefine"
                        && let Some(flag) = refused_cpu_flag(value)
                    {
                        return Err(BackendError::Unsupported(format!(
                            "recipe defines {name} carrying {flag}; refusing \
                         to build stamped reproducible"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(feature = "rpm")]
/// Stock `substitutedeps` replaces `@OBS_PACKAGE@` in the
/// recipe with the OBS package name and dies when the token
/// is present with no package set; `@BUILD_FLAVOR@` is
/// replaced with the multibuild flavor when one is set and
/// left literal otherwise. The same substitution runs
/// before declaration and planning, so both see the recipe
/// rpmbuild builds.
fn substitute_recipe_tokens(source: &str, request: &BuildRequest) -> Result<String, BackendError> {
    let mut source = source.to_owned();
    if source.contains("@OBS_PACKAGE@") {
        let Some(package) = request.metadata().package() else {
            return Err(BackendError::Unsupported(
                "recipe contains @OBS_PACKAGE@ but no metadata package is set; refusing".into(),
            ));
        };
        source = source.replace("@OBS_PACKAGE@", package);
    }
    if let Some(variant) = request.variant() {
        source = source.replace("@BUILD_FLAVOR@", variant);
    }
    Ok(source)
}

#[cfg(feature = "rpm")]
/// The `%directive` name a trimmed spec line carries, if any.
fn spec_directive(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('%')?;
    let name_len = rest
        .find(|c: char| !(c.is_ascii_alphabetic() || c == '_'))
        .unwrap_or(rest.len());
    if name_len == 0 {
        return None;
    }
    Some(&rest[..name_len])
}

#[cfg(feature = "rpm")]
/// Spec section directives: the preamble ends at the first
/// one. Classification is the shared model's, exact and
/// case-insensitive (`scan::section_header`); a glued
/// trigger-family name opens nothing.
fn is_spec_section(name: &str) -> bool {
    scan::section_header(name).is_some()
}

#[cfg(feature = "rpm")]
/// Rewrite the main `Release:` line in the spec preamble to
/// the stamped release. Macro directives (`%define`,
/// `%global`, `%bcond`/`%bcond_with`, conditional macro blocks) are
/// preamble and do not end it; the first section directive
/// does. Exactly one literal main Release line at
/// conditional depth zero is the modelled shape; a missing,
/// repeated, conditional, or macro-bearing Release refuses
/// instead of guessing which line stock would stamp.
fn stamp_release(source: &str, release: &str) -> Result<String, BackendError> {
    let mut stamped = String::with_capacity(source.len());
    let mut found = 0usize;
    let mut in_preamble = true;
    let mut depth = 0usize;
    for line in source.split_inclusive('\n') {
        let (body, ending) = match line.strip_suffix("\r\n") {
            Some(body) => (body, "\r\n"),
            None => match line.strip_suffix('\n') {
                Some(body) => (body, "\n"),
                None => (line, ""),
            },
        };
        let trimmed = body.trim_start_matches([' ', '\t']);
        if in_preamble && let Some(name) = spec_directive(trimmed) {
            match name {
                "if" | "ifarch" | "ifnarch" | "ifos" | "ifnos" => depth += 1,
                "elif" | "elifarch" | "elifnarch" | "elifos" | "elifnos" | "else" => {
                    if depth == 0 {
                        return Err(BackendError::Unsupported(
                            "spec preamble conditional is malformed; refusing to stamp it".into(),
                        ));
                    }
                }
                "endif" => {
                    if depth == 0 {
                        return Err(BackendError::Unsupported(
                            "spec preamble conditional is malformed; refusing to stamp it".into(),
                        ));
                    }
                    depth -= 1;
                }
                _ if is_spec_section(name) => in_preamble = false,
                "define" | "global" | "undefine" | "bcond" | "bcond_with" | "bcond_without"
                | "debug_package" => {}
                _ if depth > 0 => {}
                _ => {
                    return Err(BackendError::Unsupported(
                        "spec preamble carries an unmodelled directive; refusing to stamp it"
                            .into(),
                    ));
                }
            }
        }
        let is_release = in_preamble
            && trimmed.split_once(':').is_some_and(|(tag, _)| {
                tag.trim_end_matches([' ', '\t'])
                    .eq_ignore_ascii_case("release")
            });
        if is_release && depth > 0 {
            return Err(BackendError::Unsupported(
                "spec Release is inside a conditional; refusing to stamp it".into(),
            ));
        }
        if is_release {
            found += 1;
            let value = trimmed
                .split_once(':')
                .map(|(_, value)| value.trim_ascii())
                .unwrap_or("");
            if value.is_empty()
                || value.contains('%')
                || value.split_ascii_whitespace().count() != 1
            {
                return Err(BackendError::Unsupported(
                    "spec Release is not a single literal token; refusing to stamp it".into(),
                ));
            }
            // Byte parity with stock staging: only the value
            // token changes; tag spelling, alignment spacing,
            // and trailing whitespace stay as written.
            let colon = body.find(':').unwrap_or(0);
            let after = &body[colon + 1..];
            // Unicode whitespace counts in bytes: trim() above
            // is Unicode-aware, so the lead must be too, or a
            // non-breaking space before the value slices
            // mid-character.
            let lead = after.len() - after.trim_ascii_start().len();
            let value_start = colon + 1 + lead;
            stamped.push_str(&body[..value_start]);
            stamped.push_str(release);
            stamped.push_str(&body[value_start + value.len()..]);
            stamped.push_str(ending);
        } else {
            stamped.push_str(line);
        }
    }
    if depth != 0 {
        return Err(BackendError::Unsupported(
            "spec preamble conditional is not closed; refusing to stamp it".into(),
        ));
    }
    if found != 1 {
        return Err(BackendError::Unsupported(format!(
            "spec carries {found} main Release lines in the preamble; refusing to stamp it"
        )));
    }
    Ok(stamped)
}

#[cfg(feature = "rpm")]
fn dedup_dependencies(dependencies: &[Dependency]) -> Vec<Dependency> {
    let mut deduped: Vec<Dependency> = Vec::new();
    for dependency in dependencies {
        if !deduped.contains(dependency) {
            deduped.push(dependency.clone());
        }
    }
    deduped
}

#[cfg(feature = "rpm")]
/// Changelog prose diagnostics pass: unexpected changelog
/// lines, malformed changelog headers, and implausible
/// changelog dates judge text no declaration, staging, or
/// artifact prediction reads, and stock rpmbuild accepts
/// the spec. Every other parser warning refuses: it marks
/// a construct the summary may have misread.
fn changelog_prose_warning(warning: &str) -> bool {
    ["rpmspec/W0022", "rpmspec/W0023", "rpmspec/W0025"]
        .iter()
        .any(|code| {
            warning == *code
                || warning
                    .strip_prefix(code)
                    .is_some_and(|rest| rest.starts_with(" at line "))
        })
}

#[cfg(feature = "rpm")]
/// Validation shared by declaration, staging, and expected
/// artifacts: recipe path, request tokens, parser warnings,
/// input classification, and arch restrictions. Every entry
/// point runs the same set, so an input one rejects cannot pass
/// another.
pub(crate) fn validate_declaration(
    request: &BuildRequest,
    summary: &SpecSummary,
    config: &RpmConfig,
) -> Result<(), BackendError> {
    build::validate_recipe_path(request.recipe())?;
    recipe_inside_sources(request)?;
    build::validate_token("target architecture", request.arch())?;
    buildcrab_core::contract::validate_canonical_distro(request.distro().id())
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    let refusing: Vec<&str> = summary
        .warnings
        .iter()
        .map(String::as_str)
        .filter(|warning| !changelog_prose_warning(warning))
        .collect();
    if !refusing.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "spec parser warnings: {}",
            refusing.join("; ")
        )));
    }
    // Identity values carry the RPM grammar even in a summary
    // built without parse_spec, so no entry point declares an
    // output rpmbuild would reject: non-empty, literal segments
    // grammatical, macro segments well-formed and not Lua.
    spec::validate_literal_scalar("Name", &summary.name, spec::package_name_grammar())?;
    for package in &summary.packages {
        spec::validate_literal_scalar(
            "%package name",
            &package.name,
            spec::package_name_grammar(),
        )?;
    }
    if let Some(flavor) = &summary.flavor {
        spec::validate_flavor_literal(flavor)?;
    }
    spec::validate_literal_scalar("Version", &summary.version, spec::version_release_grammar())?;
    spec::validate_literal_scalar("Release", &summary.release, spec::version_release_grammar())?;
    if let Some(epoch) = &summary.epoch {
        spec::validate_literal_scalar("Epoch", epoch, spec::epoch_grammar())?;
    }
    // Package names are unique across the main package and every
    // subpackage, wherever the duplicates sit in the list.
    // Distinct declared names can expand to one package
    // through the modelled flavor; that collision refuses
    // here, in the shared validation, so every stage
    // (source-only included) refuses the spec rpmbuild
    // refuses. A name outside the modelled forms keeps its
    // declared form and refuses at artifact derivation.
    let mut names: Vec<String> = Vec::new();
    for name in summary.package_names() {
        let name = summary
            .expanded_package_name(name)
            .unwrap_or_else(|_| name.to_owned());
        if names.contains(&name) {
            return Err(BackendError::InvalidRecipe("duplicate package name".into()));
        }
        names.push(name);
    }
    spec::validate_input_labels(&summary.inputs)?;
    spec::validate_exclusions(
        &summary.inputs,
        &summary.excluded_sources,
        &summary.excluded_patches,
    )?;
    for input in &summary.inputs {
        input_source(request.sources(), summary, &input.value)?;
    }
    check_arch_restrictions(request, summary, config)
}

#[cfg(feature = "rpm")]
/// Macro names the caller's environment defines or
/// undefines: backend config macros, distro `macros`
/// settings, and caller defines -- the same set
/// `apply_request_values` applies to the build config. An
/// arch-family name among them is overridden, so its
/// standard expansion cannot be trusted wherever the
/// family judgement runs.
pub(crate) fn macro_override_names(
    request: &BuildRequest,
    config: &RpmConfig,
) -> Result<Vec<String>, BackendError> {
    let mut names: Vec<String> = config
        .macros()
        .definitions()
        .into_iter()
        .map(|(name, _)| name)
        .chain(config.macros().undefines())
        .collect();
    for (key, values) in request.distro().settings() {
        if key == "macros" && !values.iter().all(|value| value.trim_ascii().is_empty()) {
            let macros = MacroSet::parse_rpmmacros(&format!("{}\n", values.join("\n")))?;
            names.extend(macros.definitions().into_iter().map(|(name, _)| name));
            names.extend(macros.undefines());
        }
    }
    for define in request.defines() {
        let name = define
            .split_once([' ', '\t'])
            .map_or(define.as_str(), |(name, _)| name);
        names.push(name.split('(').next().unwrap_or(name).to_owned());
    }
    Ok(names)
}

#[cfg(feature = "rpm")]
/// Macro-family inputs from the caller's macro
/// environment: the literal `%pythons` build set, the
/// `%primary_python` flavor, and every `skip_*` state,
/// judged in rpm's precedence order (backend config,
/// distro macros, caller defines). A non-literal,
/// continued, bare, or undefined value drops the input
/// it overrides, so a stale lower layer never stands
/// and `%python_subpackages` refuses instead of
/// guessing; a defined `skip_<flavor>` excludes that
/// flavor and an undefined one accounts for the name.
fn macro_family_inputs(
    request: &BuildRequest,
    config: &RpmConfig,
) -> Result<MacroFamilyInputs, BackendError> {
    let mut values: [Option<String>; 2] = [None, None];
    let mut skip_states: Vec<(String, bool)> = Vec::new();
    fn record_skip(skip_states: &mut Vec<(String, bool)>, name: String, defined: bool) {
        if let Some(state) = skip_states.iter_mut().find(|(seen, _)| *seen == name) {
            state.1 = defined;
        } else {
            skip_states.push((name, defined));
        }
    }
    let apply = |set: &MacroSet,
                 values: &mut [Option<String>; 2],
                 skip_states: &mut Vec<(String, bool)>| {
        for (slot, name) in values.iter_mut().zip(["pythons", "primary_python"]) {
            if set.is_undefined(name) {
                *slot = None;
            } else if let Some(value) = set.get(name) {
                *slot = Some(value.to_owned());
            } else if set.is_defined(name) {
                // Defined without a single-line literal
                // value (a continued definition): the
                // lower layer is overridden, not retained.
                *slot = None;
            }
        }
        let mut candidates: Vec<String> = Vec::new();
        for name in set
            .definitions()
            .into_iter()
            .map(|(name, _)| name)
            .chain(set.undefines())
        {
            if name.starts_with("skip_") && !candidates.contains(&name) {
                candidates.push(name);
            }
        }
        for name in candidates {
            let defined = set.is_defined(&name);
            record_skip(skip_states, name, defined);
        }
    };
    apply(config.macros(), &mut values, &mut skip_states);
    for (key, setting) in request.distro().settings() {
        if key == "macros" && !setting.iter().all(|value| value.trim_ascii().is_empty()) {
            apply(
                &MacroSet::parse_rpmmacros(&format!("{}\n", setting.join("\n")))?,
                &mut values,
                &mut skip_states,
            );
        }
    }
    for define in request.defines() {
        // A bare caller define defines the name to the
        // empty string, as `apply_request_values`
        // applies it: it clears the slot it overrides.
        let (name, value) = match define.split_once([' ', '\t']) {
            Some((name, value)) => (name, value.trim_ascii()),
            None => (define.as_str(), ""),
        };
        let base = name.split('(').next().unwrap_or(name);
        for (slot, wanted) in values.iter_mut().zip(["pythons", "primary_python"]) {
            if base == wanted {
                *slot = Some(if base == name {
                    value.to_owned()
                } else {
                    // A parametric definition carries no
                    // literal flavor value.
                    String::new()
                });
            }
        }
        if base.starts_with("skip_") {
            record_skip(&mut skip_states, base.to_owned(), true);
        }
    }
    Ok(
        MacroFamilyInputs::from_macro_values(values[0].as_deref(), values[1].as_deref())
            .with_skip_states(skip_states),
    )
}

#[cfg(feature = "rpm")]
/// Every name shadowing the standard arch-family
/// expansion for this request: spec definitions plus the
/// caller/distro/config overrides.
pub(crate) fn arch_shadowed_names(
    request: &BuildRequest,
    summary: &SpecSummary,
    config: &RpmConfig,
) -> Result<Vec<String>, BackendError> {
    let mut names = summary.defined_macros.clone();
    names.extend(macro_override_names(request, config)?);
    Ok(names)
}

#[cfg(feature = "rpm")]
/// Whether one arch-restriction value matches `arch`:
/// a literal arch name, or a standard arch-family macro
/// (`%ix86`, `%{arm}`, ...) expanded through the shared
/// spec-model std macros. `None` is a macro value the
/// summary cannot verify.
pub(crate) fn arch_value_matches(
    value: &str,
    arch: &str,
    defined: &dyn Fn(&str) -> bool,
) -> Option<bool> {
    if !value.contains('%') {
        return Some(value.eq_ignore_ascii_case(arch));
    }
    // Only the plain family spelling judges: conditional
    // or defaulted forms, and a name the spec defines
    // itself, expand to whatever the spec says.
    let name = value
        .strip_prefix("%{")
        .and_then(|inner| inner.strip_suffix('}'))
        .or_else(|| value.strip_prefix('%'))?;
    if !opensuse_spec_model::spec::is_macro_name(name) || defined(name) {
        return None;
    }
    let macros = opensuse_spec_model::prjconf::PrjconfMacros::with_std_macros(arch);
    let expanded = macros.expand(value).ok()?;
    if expanded.contains('%') {
        return None;
    }
    Some(
        expanded
            .split_whitespace()
            .any(|listed| listed.eq_ignore_ascii_case(arch)),
    )
}

#[cfg(feature = "rpm")]
/// Literal and arch-family restrictions are enforced; a
/// restriction only an unmodelled macro could satisfy or
/// violate cannot be verified from the summary and fails
/// closed as unsupported.
fn check_arch_restrictions(
    request: &BuildRequest,
    summary: &SpecSummary,
    config: &RpmConfig,
) -> Result<(), BackendError> {
    let shadowed = arch_shadowed_names(request, summary, config)?;
    let defined = |name: &str| shadowed.iter().any(|defined| defined == name);
    let arch = request.arch();
    let unverifiable = |tag: &str| {
        BackendError::Unsupported(format!(
            "{tag} carries macros; the restriction cannot be verified without expansion"
        ))
    };
    if !summary.exclusive_arch.is_empty() {
        let mut matched = false;
        let mut unknown = false;
        for value in &summary.exclusive_arch {
            match arch_value_matches(value, arch, &defined) {
                Some(true) => matched = true,
                Some(false) => {}
                None => unknown = true,
            }
        }
        if !matched && unknown {
            return Err(unverifiable("ExclusiveArch"));
        }
        if !matched {
            return Err(BackendError::Unsupported(
                "target architecture is not in ExclusiveArch".into(),
            ));
        }
    }
    for value in &summary.exclude_arch {
        match arch_value_matches(value, arch, &defined) {
            Some(true) => {
                return Err(BackendError::Unsupported(
                    "target architecture is in ExcludeArch".into(),
                ));
            }
            Some(false) => {}
            None => return Err(unverifiable("ExcludeArch")),
        }
    }
    check_build_arch(arch, "BuildArch", &summary.build_arch, &defined)?;
    // Subpackage BuildArch values are restrictions on the same
    // target, validated in the same set: a subpackage the target
    // cannot build fails declaration, not artifact prediction.
    for package in &summary.packages {
        check_build_arch(arch, "%package BuildArch", &package.build_arch, &defined)?;
    }
    Ok(())
}

#[cfg(feature = "rpm")]
fn check_build_arch(
    arch: &str,
    tag: &str,
    values: &[String],
    defined: &dyn Fn(&str) -> bool,
) -> Result<(), BackendError> {
    if values.is_empty() {
        return Ok(());
    }
    let mut matched = false;
    let mut unknown = false;
    for value in values {
        if value == "noarch" {
            matched = true;
            continue;
        }
        match arch_value_matches(value, arch, defined) {
            Some(true) => matched = true,
            Some(false) => {}
            None => unknown = true,
        }
    }
    if !matched && unknown {
        return Err(BackendError::Unsupported(format!(
            "{tag} carries macros; the restriction cannot be verified without expansion"
        )));
    }
    if !matched {
        return Err(BackendError::Unsupported(format!(
            "target architecture does not match {tag}"
        )));
    }
    Ok(())
}

#[cfg(feature = "rpm")]
/// Why modelled source-macro expansion failed. The file
/// branch keeps an unmodelled filename as declared (its
/// staging destination is the reported unresolved state),
/// but a recognised macro whose value does not expand --
/// a macro-bearing name or version, a non-literal define
/// value -- is a failed modelled expansion and refuses,
/// exactly as the URL branch refuses both.
enum SourceMacroError {
    Unmodelled,
    Modelled(BackendError),
}

#[cfg(feature = "rpm")]
impl SourceMacroError {
    fn into_backend(self) -> BackendError {
        match self {
            SourceMacroError::Unmodelled => BackendError::Unsupported(
                "macro source input is not supported; only %{name}, %{version}, \
                 and modelled literal defines expand"
                    .to_owned(),
            ),
            SourceMacroError::Modelled(error) => error,
        }
    }
}

#[cfg(feature = "rpm")]
/// Expand exactly the modelled macro segments in a declared
/// source value: `%{name}`/`%name` and `%{version}`/`%version`
/// from the summary's literal name (modelled flavor included)
/// and version, and `%{<define>}`/`%<define>` for every
/// modelled literal define the summary carries (the perl
/// `%{cpan_name}`/`%{cpan_version}` shape). Every other macro
/// form -- unknown names, conditionals, shell/Lua, escaped
/// percents, and a macro-bearing name or version -- fails
/// closed; the value is never named in an error, as it may
/// carry credentials. A percent-encoded octet stays literal
/// URL text, unless the whole bare identifier is a modelled
/// segment: a hex-leading define (`%deadbeef`, `%abc_version`)
/// is a macro, not an octet. A hex-leading define the
/// summary knows but does not model refuses the same way,
/// judged through `defined_macros`, instead of slipping
/// through as an octet plus literal tail. The version
/// check refuses any `%` outright: the scalar grammar
/// permits macro segments in the tag, and a spliced
/// `%2e`-style segment would
/// otherwise pass as a literal percent triplet. A define
/// value is already judged a literal by the modelled-define
/// bound; it is rechecked here because the summary is
/// public.
fn expand_modelled_source_macros(
    summary: &SpecSummary,
    value: &str,
) -> Result<String, SourceMacroError> {
    let unsupported = || SourceMacroError::Unmodelled;
    // A recognised macro whose value does not expand keeps
    // its identity and the validation cause: the same
    // message as `Unmodelled` would tell the caller a
    // supported macro such as `%{version}` is unsupported
    // without saying why expansion failed. The macro value
    // itself is never named; it may carry credentials.
    let modelled = |macro_name: &str, cause: BackendError| {
        let cause = match cause {
            BackendError::InvalidRecipe(message) | BackendError::Unsupported(message) => message,
            other => other.to_string(),
        };
        SourceMacroError::Modelled(BackendError::Unsupported(format!(
            "macro source input %{{{macro_name}}} is modelled but its value \
             does not expand: {cause}"
        )))
    };
    let name_value = |summary: &SpecSummary| {
        summary
            .expanded_package_name(&summary.name)
            .map_err(|cause| modelled("name", cause))
    };
    let version_value = |summary: &SpecSummary| {
        if summary.version.contains('%') {
            return Err(modelled(
                "version",
                BackendError::Unsupported(
                    "the Version value carries a macro or percent segment".to_owned(),
                ),
            ));
        }
        spec::validate_literal_scalar("Version", &summary.version, spec::version_release_grammar())
            .map_err(|cause| modelled("version", cause))?;
        Ok(summary.version.clone())
    };
    let define_value = |macro_name: &str, value: &str| {
        spec::validate_flavor_literal(value).map_err(|cause| modelled(macro_name, cause))?;
        Ok(value.to_owned())
    };
    let mut expanded = String::new();
    let mut rest = value;
    while let Some(index) = rest.find('%') {
        expanded.push_str(&rest[..index]);
        rest = &rest[index..];
        // Braced segment `%{<ident>}`.
        if let Some(after) = rest.strip_prefix("%{") {
            let Some((ident, after)) = after.split_once('}') else {
                return Err(unsupported());
            };
            if ident.is_empty() || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(unsupported());
            }
            let segment = match ident {
                "name" => name_value(summary)?,
                "version" => version_value(summary)?,
                _ => match summary.defines.iter().find(|(name, _)| name == ident) {
                    Some((_, value)) => define_value(ident, value)?,
                    None => return Err(unsupported()),
                },
            };
            expanded.push_str(&segment);
            rest = after;
            continue;
        }
        // Bare segment `%<ident>`: the whole identifier is
        // the macro name, so `%namesake` is not `%name`. A
        // modelled segment wins over the percent-encoded
        // octet reading below, so a hex-leading define
        // (`%deadbeef`) expands instead of staying literal.
        let ident_len = rest[1..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len() - 1);
        if ident_len == 0 {
            return Err(unsupported());
        }
        let ident = &rest[1..1 + ident_len];
        let segment = match ident {
            "name" => Some(name_value(summary)?),
            "version" => Some(version_value(summary)?),
            _ => summary
                .defines
                .iter()
                .find(|(name, _)| name == ident)
                .map(|(_, value)| define_value(ident, value))
                .transpose()?,
        };
        if let Some(segment) = segment {
            expanded.push_str(&segment);
            rest = &rest[1 + ident_len..];
            continue;
        }
        // A defined but unmodelled macro refuses before the
        // octet reading: a hex-leading define (`%deadbeef`)
        // must not slip through as `%de` plus literal tail.
        if summary.defined_macros.iter().any(|name| name == ident) {
            return Err(unsupported());
        }
        // Percent-encoded octet: literal URL text.
        if rest.len() >= 3
            && rest.as_bytes()[1].is_ascii_hexdigit()
            && rest.as_bytes()[2].is_ascii_hexdigit()
        {
            expanded.push_str(&rest[..3]);
            rest = &rest[3..];
            continue;
        }
        return Err(unsupported());
    }
    expanded.push_str(rest);
    Ok(expanded)
}

#[cfg(feature = "rpm")]
/// Classify one declared input value: an `http`/`https`/`ftp`
/// URL the engine materializes host-side, or a file confined to
/// the source tree. Anything else fails closed. A macro
/// source expands only the modelled segments -- name,
/// version, and literal defines, braced or bare (the
/// contract URL form rejects `%{`); the materialized and
/// staged form is the literal value.
pub(crate) fn input_source(
    sources: &Path,
    summary: &SpecSummary,
    value: &str,
) -> Result<InputSource, BackendError> {
    let unsupported = |what: &str| BackendError::Unsupported(what.to_owned());
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err(unsupported("invalid source input"));
    }
    if value.contains("://") {
        let value = &expand_modelled_source_macros(summary, value)
            .map_err(SourceMacroError::into_backend)?;
        validate_declared_source_url("source", value, &["http", "https", "ftp"])?;
        let parsed =
            url::Url::parse(value).map_err(|_| unsupported("source URL does not parse"))?;
        let file_name = parsed
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .unwrap_or_default();
        if file_name.is_empty() || file_name == "." || file_name == ".." {
            return Err(unsupported("source URL names no file"));
        }
        return Ok(InputSource::Url(value.to_owned()));
    }
    // Modelled macro segments expand in a file input
    // exactly as in a URL input: real specs name sources
    // `%{name}.service` and `%name-%version.tar.xz`. A value
    // carrying any unmodelled macro stays as declared and
    // the checks below judge it, so its staging destination
    // is the reported unresolved state, never a guess. A
    // recognised macro whose value does not expand refuses
    // instead: keeping the literal would swallow the
    // failure the URL branch propagates.
    let expanded;
    let value = match expand_modelled_source_macros(summary, value) {
        Ok(text) => {
            expanded = text;
            &expanded
        }
        Err(SourceMacroError::Unmodelled) => value,
        Err(SourceMacroError::Modelled(error)) => return Err(error),
    };
    // A macro in any directory component could expand to a scheme,
    // an absolute path, or `..` and escape the source tree, so the
    // input cannot be classified as confined. A macro inside the
    // file name itself stays a confined file input; its staging
    // destination is unresolved until expansion.
    if let Some((directories, _)) = value.rsplit_once('/')
        && directories.contains('%')
    {
        return Err(unsupported(
            "source input directory carries macros and cannot be confined to the source tree",
        ));
    }
    if value.contains('\\') || value.contains(':') {
        return Err(unsupported(
            "source input is neither a supported URL nor a confined path",
        ));
    }
    if matches!(value.rsplit('/').next(), Some("" | "." | "..")) {
        return Err(unsupported("source input names no file"));
    }
    let path = Path::new(value);
    let confined = path
        .components()
        .all(|component| matches!(component, Component::Normal(_) | Component::CurDir));
    if !confined {
        return Err(unsupported("source input path escapes the source tree"));
    }
    // A `./` spelling names the same confined file; the declared
    // form is component-clean.
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            cleaned.push(part);
        }
    }
    Ok(InputSource::File(sources.join(cleaned)))
}

#[cfg(feature = "rpm")]
/// One file under a layout directory as executor argv
/// text plus its already-absolute flag, through the shared
/// layout conversion: a non-UTF-8 or host-shaped directory
/// refuses naming the path instead of travelling lossily
/// as a replacement-character path that does not exist.
fn executor_join(directory: &Path, file_name: &str) -> Result<(String, bool), BackendError> {
    let (directory, absolute) = build::executor_path_text(directory)?;
    Ok((
        format!("{}/{file_name}", directory.trim_end_matches('/')),
        absolute,
    ))
}

#[cfg(feature = "rpm")]
/// The missing-rpmcrab policy for the distro being
/// built: enforced where the distro provisions rpmcrab,
/// a graceful noted skip where it carries no such
/// package. Identity comes from the distro macros the
/// buildconfig carries (`suse_version` 1500 is
/// Leap 15 / SLE 15, 1600 is Leap 16 / SLFO, 1550 is
/// Tumbleweed; SLE 12 and Leap 42 sit below 1500) and
/// from a Factory/Tumbleweed distro id or a Leap
/// release. An identity that proves neither new nor
/// old skips with the note: destroying a build whose
/// root was never provisioned with rpmcrab helps
/// nobody, and the note in both artifacts names the
/// skip either way. Present-but-broken is explicit
/// under both policies, in the executors.
fn rpmcrab_missing_program(config: &RpmConfig, request: &BuildRequest) -> MissingProgram {
    if buildconfig::rpmcrab_provisioned_identity(config.macros(), request.distro()) {
        MissingProgram::Fail(
            "rpmcrab not installed in build root; this distro provisions rpmcrab, \
             refusing to skip lint\n"
                .to_owned(),
        )
    } else {
        MissingProgram::Skip("rpmcrab not installed in build root; skipping rpmcrab\n".to_owned())
    }
}

#[cfg(feature = "rpm")]
/// The rpm `_topdir` implied by the contract layout: `SOURCES`,
/// `BUILD`, `RPMS`, and `SRPMS` are siblings under it. A layout
/// that does not have that shape cannot drive `rpmbuild` through
/// `_topdir` alone and is refused naming the layout.
fn topdir_from_layout(request: &BuildRequest) -> Result<PathBuf, BackendError> {
    let layout = request.root_layout();
    let parent = layout.sources().parent().unwrap_or_else(|| Path::new(""));
    let shaped = layout
        .sources()
        .file_name()
        .is_some_and(|name| name == "SOURCES")
        && layout.build() == parent.join("BUILD")
        && layout.rpms() == parent.join("RPMS")
        && layout.srpms() == parent.join("SRPMS");
    if !shaped {
        return Err(BackendError::Unsupported(
            "root layout is not an rpm topdir shape \
             (SOURCES/BUILD/RPMS/SRPMS siblings)"
                .into(),
        ));
    }
    Ok(if parent.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        parent.to_owned()
    })
}

#[cfg(feature = "rpm")]
impl RecipeBackend for RpmBackend {
    fn id(&self) -> &'static str {
        "rpm"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        build::RECIPE_PATTERNS
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.declare");
        let result = self.declare_inner(request);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.declare.ok",
            Err(_) => "backend.rpm.declare.error",
        });
        result
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &[
            "rpm-spec",
            "changelog",
            "debuginfo",
            "baselibs-internal",
            buildcrab_core::sccache::CAPABILITY,
        ]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn claimed(&self) -> &'static [Claimed] {
        // The waived
        // differences are the intentional divergences from
        // stock for these entries: the scheduler release
        // incarnation, counter and bcnt, and everything it
        // stamps, worker timing/cache fields, and build-time
        // fields. Everything else is compared exact.
        static WAIVED: &[&str] = &[
            "scheduler release incarnation (counter and bcnt) in binary names, log Wrote markers, and modelled meta fields",
            "SRPM spec payload digest and size stamped with the scheduler incarnation",
            "_statistics values and download subtree, shape compared and domain-checked per arm",
            "_buildenv content beyond presence and per-arm identity checks",
            "build log text beyond canonical stage markers, and Wrote packaging order",
            "payload mtimes",
            "rpm buildhost and buildtime",
            "rpmcrab lint findings and report frame in rpmlint.log; stock runs rpmlint",
            "lint run timing in rpmlint.log",
            "baselibs ldconfig post and postun program pair where stock emits shell post only",
            "baselibs ghost alternatives symlink kept where stock creates empty regular file",
            "baselibs devel package requiring base at exact EVR where stock requires version only",
            "baselibs carried file language and postun placement where stock drops and misplaces",
        ];
        static CLAIMED: &[Claimed] = &[
            Claimed {
                format: "rpm",
                distro: "openSUSE:Factory",
                release: None,
                arches: &["x86_64"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
            Claimed {
                format: "rpm",
                distro: "openSUSE:Leap",
                release: Some("16.0"),
                arches: &["x86_64"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
            Claimed {
                format: "rpm",
                distro: "openSUSE:Factory",
                release: None,
                arches: &["aarch64"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
            Claimed {
                format: "rpm",
                distro: "openSUSE:Factory",
                release: None,
                arches: &["ppc64le"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
            Claimed {
                format: "rpm",
                distro: "openSUSE:Factory",
                release: None,
                arches: &["s390x"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
            Claimed {
                format: "rpm",
                distro: "openSUSE:Factory",
                release: None,
                arches: &["riscv64"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
            Claimed {
                format: "rpm",
                distro: "openSUSE:Factory",
                release: None,
                arches: &["i586"],
                mode: ExecutionMode::EngineRoot,
                waived_differences: WAIVED,
            },
        ];
        CLAIMED
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        &[
            "variant",
            "defines",
            "with_features",
            "without_features",
            "checks",
            "release",
            "metadata",
            "changelog",
            "source_date_epoch",
            "baselibs_internal",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
            "jobs",
        ]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &[
            "preinstall",
            "runscripts",
            "noinstall",
            "vminstall",
            "installonly",
        ]
    }

    fn distro_setting_keys(&self) -> &'static [&'static str] {
        // Only the settings the plan applies. Solver-side
        // buildconfig directives are caller data already
        // reflected in the resolved dependency set; carrying
        // them as settings is refused, not dropped unverified.
        &["macros", "optflags", "release", "buildflags"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        validate_metadata(request)?;
        // Every advertised field/setting value the plan would
        // refuse refuses here too, applied to a scratch clone
        // of the backend config and discarded: `--clean` must
        // not delete an unmarked root before the refusal.
        // `plan` re-checks through the same code.
        let mut scratch = self.config.clone();
        apply_request_values(&mut scratch, request)?;
        // A recipe profile override refuses at init too, so
        // --clean cannot delete an unmarked root before the
        // plan refusal; plan re-checks the same scan.
        if let Some(epoch) = request.source_date_epoch() {
            build::validate_recipe_path(request.recipe())?;
            let path = recipe_inside_sources(request)?;
            let raw_source = read_spec_source(&path)?;
            let source = substitute_recipe_tokens(&raw_source, request)?;
            validate_spec_reproducible_profile(&source, epoch)?;
        }
        // The declaration derivations planning uses judge
        // at init when the recipe is readable, so an
        // unmodelled shape (a modulemd stream naming
        // another arch, a generation-shaping baselibs
        // line) refuses naming the construct instead of
        // after an adapter touches the build root.
        let path = recipe_inside_sources(request)?;
        if path.exists() {
            build::validate_recipe_path(request.recipe())?;
            let raw_source = read_spec_source(&path)?;
            let source = substitute_recipe_tokens(&raw_source, request)?;
            let overridden = macro_override_names(request, &self.config)?;
            let family_inputs = macro_family_inputs(request, &self.config)?;
            let summary = spec::parse_spec_for_arch_and_inputs(
                &source,
                Some(request.arch()),
                &overridden,
                &family_inputs,
            )?;
            self.declaration_with_derivations(request, &summary)?;
        }
        Ok(())
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let _timer = self.metrics.timer("backend.rpm.plan");
        let result = self.plan_inner(context);
        self.metrics.increment(match &result {
            Ok(_) => "backend.rpm.plan.ok",
            Err(_) => "backend.rpm.plan.error",
        });
        result
    }

    fn classify_failure(
        &self,
        _stage: ContractStage,
        step_id: &str,
        exit_code: Option<i32>,
        output: &str,
    ) -> FailureClassification {
        // Only the steps that run rpmbuild itself carry
        // rpmbuild markers: the rpmbuild step, the
        // genbuildreqs probe (rpmbuild -br), and baselibs
        // generation (rpmbuild on the generated spec). The
        // post-build-checks hook and rpmcrab steps can
        // print the same marker text -- a check emitting
        // `error: Failed build dependencies:` is a check
        // failure, not an engine dependency failure -- so
        // their failures classify by step, never by
        // rpmbuild signatures. The finalize-system and
        // post-mkbaselibs-checks hook steps likewise.
        if !matches!(step_id, "rpmbuild" | "genbuildreqs" | "baselibs") {
            return FailureClassification {
                kind: ErrorKind::Recipe,
                detail: format!(
                    "{step_id} failure: {}",
                    match exit_code {
                        Some(code) => format!("exit code {code}"),
                        None => "killed by a signal".into(),
                    }
                ),
            };
        }
        let failure = match classify_rpmbuild(exit_code, output) {
            RpmbuildOutcome::Failed(failure) => failure,
            RpmbuildOutcome::Success => {
                return FailureClassification {
                    kind: ErrorKind::Recipe,
                    detail: "rpmbuild exited successfully but the step failed".into(),
                };
            }
        };
        let kind = match failure.kind {
            FailureKind::MissingBuildDependencies | FailureKind::ToolContract => ErrorKind::Engine,
            FailureKind::SpecError | FailureKind::MacroError | FailureKind::ArchExcluded => {
                ErrorKind::Unsupported
            }
            FailureKind::PatchFailed
            | FailureKind::BuildScriptFailed
            | FailureKind::UnpackagedFiles
            | FailureKind::MissingFiles
            | FailureKind::MissingSource
            | FailureKind::Unknown => ErrorKind::Recipe,
            FailureKind::GeneratedBuildRequires => ErrorKind::GeneratedBuildRequires,
        };
        let mut detail = format!("rpmbuild failure: {}", failure.kind.as_str());
        if let Some(section) = &failure.section {
            detail.push_str(&format!(" in {section}"));
        }
        FailureClassification { kind, detail }
    }
}

#[cfg(feature = "rpm")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executor_join_judges_the_directory() {
        assert_eq!(
            executor_join(Path::new("OTHER"), "rpmlint.log").unwrap(),
            ("/OTHER/rpmlint.log".to_owned(), false)
        );
        assert_eq!(
            executor_join(Path::new("/srv/OTHER"), "rpmlint.log").unwrap(),
            ("/srv/OTHER/rpmlint.log".to_owned(), true)
        );
        assert_eq!(
            executor_join(Path::new("/"), "rpmlint.log").unwrap(),
            ("/rpmlint.log".to_owned(), true)
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let directory = PathBuf::from(std::ffi::OsStr::from_bytes(b"/srv/\xffOTHER"));
            let error = executor_join(&directory, "rpmlint.log").unwrap_err();
            assert!(error.to_string().contains("UTF-8"), "{error}");
        }
    }

    #[test]
    fn read_spec_source_refuses_legacy_bytes() {
        // Stock rpm refuses non-UTF-8 Summary/Description/
        // Changelog text; the spec boundary refuses the same
        // bytes by name instead of transcoding a guess.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-legacy-spec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("demo.spec");
        std::fs::write(&path, b"Name: demo\nSummary: th\xe9\n").unwrap();
        let error = read_spec_source(&path).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot read recipe as UTF-8 text"),
            "{error}"
        );
        std::fs::write(&path, "Name: demo\nSummary: th\u{e9}\n").unwrap();
        assert!(read_spec_source(&path).is_ok());
        std::fs::remove_file(&path).unwrap();
        let error = read_spec_source(&path).unwrap_err();
        assert!(error.to_string().contains("cannot read recipe:"), "{error}");
        assert!(!error.to_string().contains("refusing"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn request() -> BuildRequest {
        BuildRequest::new(
            None,
            "demo.spec",
            "sources",
            "x86_64",
            buildcrab_core::contract::DistroConfig::new("example").unwrap(),
            buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn rpmcrab_absence_enforces_only_on_provisioned_distros() {
        // New distros provision rpmcrab: absence fails.
        // SLE12/Leap42-era and unknown identity keep the
        // graceful noted skip instead of destroying a
        // build that was never provisioned with it.
        type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, Option<&'a str>, bool);
        let cases: &[Case<'_>] = &[
            (&[("sle_version", "120500")], "example", None, false),
            (&[("sle_version", "150000")], "example", None, true),
            (&[("suse_version", "1315")], "example", None, false),
            (&[("suse_version", "1500")], "example", None, true),
            (&[("suse_version", "1550")], "example", None, true),
            (&[("suse_version", "1600")], "example", None, true),
            (&[], "openSUSE:Factory", None, true),
            (&[], "openSUSE:Tumbleweed", None, true),
            (&[], "openSUSE:Leap", Some("42.3"), false),
            (&[], "openSUSE:Leap", Some("15.6"), true),
            (&[], "openSUSE:Leap", Some("16.0"), true),
            (&[], "example", None, false),
        ];
        for (macros, distro, release, fails) in cases {
            let mut config = RpmConfig::default();
            for (name, value) in *macros {
                config.macros_mut().define(*name, *value).unwrap();
            }
            let mut distro_config = buildcrab_core::contract::DistroConfig::new(*distro).unwrap();
            if let Some(release) = release {
                distro_config = distro_config.with_release(*release).unwrap();
            }
            let request = BuildRequest::new(
                None,
                "demo.spec",
                "sources",
                "x86_64",
                distro_config,
                buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
            )
            .unwrap();
            let policy = rpmcrab_missing_program(&config, &request);
            assert_eq!(policy.fails(), *fails, "{macros:?} {distro} {release:?}");
            assert!(policy.note().contains("rpmcrab not installed"));
        }
    }

    #[test]
    fn changelog_prose_warnings_pass_other_warnings_refuse() {
        // Changelog text stock rpmbuild accepts: unexpected
        // lines, a malformed header, and an implausible date
        // warn without refusing declaration.
        for (changelog, code) in [
            (
                "stray prose
* Mon Jan 01 2024 a@example.com
- entry
",
                "rpmspec/W0022",
            ),
            (
                "* not a header
- entry
",
                "rpmspec/W0023",
            ),
            (
                "* Mon Jan 99 2024 a@example.com
- entry
",
                "rpmspec/W0025",
            ),
        ] {
            let source = format!(
                "Name: demo
Version: 1
Release: 1

%changelog
{changelog}"
            );
            let summary = parse_spec(&source).unwrap();
            assert!(
                summary.warnings.iter().any(|w| w.starts_with(code)),
                "{changelog:?}: {:?}",
                summary.warnings
            );
            validate_declaration(&request(), &summary, &RpmConfig::default())
                .unwrap_or_else(|e| panic!("{changelog:?}: {e}"));
        }
        // A warning outside changelog prose still refuses,
        // and a changelog warning beside it does not mask it.
        let summary = parse_spec(
            "Name: demo
Version: 1
Release: 1
AutoReq: banana

             %changelog
stray prose
* Mon Jan 01 2024 a@example.com
- entry
",
        )
        .unwrap();
        let error = validate_declaration(&request(), &summary, &RpmConfig::default()).unwrap_err();
        assert!(error.to_string().contains("rpmspec/W0017"), "{error}");
        assert!(!error.to_string().contains("W0022"), "{error}");
        // Near-miss codes are not the prose class.
        for warning in [
            "rpmspec/W00220 at line 1, column 1",
            "rpmspec/W0022x",
            "spec parser diagnostic at line 1, column 1",
        ] {
            assert!(!changelog_prose_warning(warning), "{warning}");
        }
    }

    #[test]
    fn probe_contract_failure_is_an_engine_verdict() {
        // The genbuildreqs probe breaking its own contract
        // is the engine's failure; an unrecognised rpmbuild
        // failure stays the recipe's.
        let backend = RpmBackend::new();
        let contract = backend.classify_failure(
            ContractStage::Build,
            "genbuildreqs",
            Some(1),
            "error: buildcrab genbuildreqs probe contract failure: rpmbuild -br exited 11 without writing a buildreqs.nosrc.rpm\n",
        );
        assert_eq!(contract.kind, ErrorKind::Engine);
        assert!(
            contract.detail.contains("tool-contract"),
            "{}",
            contract.detail
        );
        let unknown = backend.classify_failure(ContractStage::Build, "rpmbuild", Some(1), "");
        assert_eq!(unknown.kind, ErrorKind::Recipe);
        // A post-build check emitting an rpmbuild marker
        // is a check failure (recipe), never the engine
        // dependency verdict the same line earns from
        // rpmbuild itself; the rpmcrab step likewise.
        for step in [
            "finalize-system",
            "post-mkbaselibs-checks",
            "post-build-checks",
            "rpmlint",
        ] {
            let check = backend.classify_failure(
                ContractStage::Build,
                step,
                Some(1),
                "error: Failed build dependencies:\n\tgcc is needed\n",
            );
            assert_eq!(check.kind, ErrorKind::Recipe, "{step}");
            assert!(check.detail.contains(step), "{step}: {}", check.detail);
            assert!(
                !check.detail.contains("missing-build-dependencies"),
                "{step}: {}",
                check.detail
            );
        }
        let deps = backend.classify_failure(
            ContractStage::Build,
            "rpmbuild",
            Some(1),
            "error: Failed build dependencies:\n\tgcc is needed\n",
        );
        assert_eq!(deps.kind, ErrorKind::Engine);
    }

    #[test]
    fn plan_generates_baselibs_package_after_rpmbuild() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-baselibs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        std::fs::write(dir.join("baselibs.conf"), "targettype 32bit package demo\n").unwrap();
        std::fs::write(
            dir.join("_modulemd.yaml"),
            "document: modulemd\nversion: 2\ndata:\n  name: demo\n  stream: stable\n  version: 1\n  context: abc\n  arch: x86_64\n  summary: Demo\n  license:\n    module: [MIT]\n  components:\n    rpms:\n      demo:\n        rationale: demo\n",
        )
        .unwrap();
        let dependency = |name: &str, preinstall: bool| {
            use buildcrab_core::contract::DependencyRef;
            DependencyRef::new(name)
                .unwrap()
                .with_location(format!("deps/{name}.rpm"))
                .unwrap()
                .with_preinstall(preinstall)
        };
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_arch("i586")
            .unwrap()
            .with_baselibs_internal(true)
            .with_dependencies(
                [dependency("bash", true), dependency("coreutils", false)]
                    .into_iter()
                    .collect(),
            )
            .unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step_ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            step_ids,
            [
                "finalize-system",
                "rpmbuild",
                "post-build-checks",
                "rpmlint",
                // Unknown-identity distro: the rpmlint
                // fallback validator follows rpmcrab.
                "rpmlint-fallback",
                "baselibs",
                "post-mkbaselibs-checks",
                "modulemd"
            ]
        );
        // The fallback's exit is advisory, its executor
        // errors are not: an indeterminate presence
        // probe must fail rather than leave the primary
        // skip record standing with no verdict.
        let fallback = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmlint-fallback")
            .unwrap();
        assert_eq!(
            fallback.failure_policy,
            buildcrab_core::install::FailurePolicy::AllowExit
        );
        assert_eq!(
            fallback.run_if_program_absent.as_deref(),
            Some("/usr/bin/rpmcrab")
        );
        // The lint argv excludes the baselibs-generated
        // package, as stock creates it after the lint:
        // no 32bit name and no glob pattern reaches
        // rpmcrab, on the fallback step either: both
        // steps share the one argv.
        for step_id in ["rpmlint", "rpmlint-fallback"] {
            let lint = plan
                .build_steps()
                .iter()
                .find(|step| step.id == step_id)
                .expect("lint step");
            let lint_args: Vec<String> = lint
                .command
                .args()
                .iter()
                .map(|arg| arg.resolve(""))
                .collect();
            assert!(
                lint_args.iter().any(|arg| arg.contains("demo-1-1")),
                "{step_id}: {lint_args:?}"
            );
            assert!(
                lint_args
                    .iter()
                    .all(|arg| !arg.contains("32bit") && !arg.contains('*')),
                "baselibs excluded from {step_id} argv: {lint_args:?}"
            );
        }
        // Hook steps run only regular executable files:
        // a subdirectory in a hook directory is searchable
        // (-x) but must never be executed.
        for step in plan.build_steps() {
            let args = format!("{:?}", step.command.args());
            if args.contains("/usr/lib/build/") {
                assert!(args.contains("[ -f"), "{}: {args}", step.id);
                assert!(args.contains("[ -x"), "{}: {args}", step.id);
            }
        }
        // finalize-system is root setup before the build,
        // not a post-build check: its scripts carry no
        // running marker, and the checks step no longer
        // runs them after rpmbuild.
        let finalize = &plan.build_steps()[0];
        let finalize_args = format!("{:?}", finalize.command.args());
        assert!(
            finalize_args.contains("/usr/lib/build/finalize-system"),
            "{finalize_args}"
        );
        assert!(!finalize_args.contains("running"), "{finalize_args}");
        let checks = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "post-build-checks")
            .unwrap();
        let checks_args = format!("{:?}", checks.command.args());
        assert!(!checks_args.contains("finalize-system"), "{checks_args}");
        let mkbaselibs = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "post-mkbaselibs-checks")
            .unwrap();
        assert!(
            format!("{:?}", mkbaselibs.command.args())
                .contains("/usr/lib/build/post-mkbaselibs-checks")
        );
        // No epoch declared: no step invents one, install
        // steps included, and the install steps keep the
        // stock rpm shape.
        assert!(!plan.install().steps().is_empty());
        for step in plan.install().steps() {
            assert!(!step.env.contains_key("SOURCE_DATE_EPOCH"), "{}", step.id);
            assert_eq!(step.command.program(), "rpm", "{}", step.id);
        }
        for step in plan.build_steps() {
            assert!(!step.env.contains_key("SOURCE_DATE_EPOCH"), "{}", step.id);
            assert!(
                !step.env.contains_key("SOURCE_DATE_EPOCH_MTIME"),
                "{}",
                step.id
            );
        }
        // The generated package is a second rpmbuild, the
        // rpmcrab step writes the declared log, and the
        // modulemd stamp writes the module artifact; the
        // hook steps mutate the root or the artifact list.
        // The declared epoch and its mtime clamp travel on
        // every step in the plan, so no stock script or
        // check sees ambient time, locale, or hostname
        // while the writers beside it see the profile.
        // Baselibs, rpmcrab, and modulemd stand in one plan
        // here, so no writer can consume the shared epoch
        // environment away from the others.
        let epoch_request = request
            .clone()
            .with_source_date_epoch(1_765_972_800)
            .unwrap();
        let epoch_plan = RpmBackend::new()
            .plan(&PlanContext::new(&epoch_request, ExecutionMode::EngineRoot))
            .unwrap();
        // The closure install steps carry the canonical
        // environment under the canonical umask, without
        // the rpmbuild mtime stamp beside it.
        assert!(!epoch_plan.install().steps().is_empty());
        for step in epoch_plan.install().steps() {
            assert_eq!(
                step.env
                    .get("SOURCE_DATE_EPOCH")
                    .map(|value| value.resolve("/")),
                Some("1765972800".to_owned()),
                "install {}",
                step.id
            );
            assert!(
                !step.env.contains_key("SOURCE_DATE_EPOCH_MTIME"),
                "install {}",
                step.id
            );
            assert_eq!(step.command.program(), "rpm", "install {}", step.id);
            assert_eq!(step.umask, Some(0o022), "install {} umask", step.id);
        }
        for step in epoch_plan.build_steps() {
            assert_eq!(
                step.env
                    .get("SOURCE_DATE_EPOCH")
                    .map(|value| value.resolve("/")),
                Some("1765972800".to_owned()),
                "{}",
                step.id
            );
            assert_eq!(
                step.env
                    .get("SOURCE_DATE_EPOCH_MTIME")
                    .map(|value| value.resolve("/")),
                Some("1765972801".to_owned()),
                "{}",
                step.id
            );
        }
        let baselibs_args = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "baselibs")
            .unwrap()
            .command
            .args();
        assert!(
            baselibs_args.iter().any(|arg| arg == "demo-32bit"),
            "{baselibs_args:?}"
        );
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.pattern().ends_with("demo-32bit-1-1.x86_64.rpm")),
            "{:?}",
            plan.artifact_specs()
        );
        assert!(
            plan.declaration()
                .outputs
                .iter()
                .any(|output| output.name == "demo-32bit" && output.kind == "rpm"),
            "{:?}",
            plan.declaration().outputs
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn declaration_declares_consumed_baselibs_configs() {
        // Generated outputs derive from every baselibs.conf
        // the derivation reads (source root, and beside a
        // nested recipe), so each consumed config is a
        // declared input; a config already named as a Source
        // is declared once, never duplicated.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-baselibs-inputs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n";
        std::fs::write(dir.join("sub/demo.spec"), spec).unwrap();
        std::fs::write(dir.join("baselibs.conf"), "targettype 32bit package demo\n").unwrap();
        std::fs::write(dir.join("sub/baselibs.conf"), "# inert beside the recipe\n").unwrap();
        let summary = parse_spec(spec).unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_recipe("sub/demo.spec")
            .unwrap()
            .with_arch("i586")
            .unwrap()
            .with_baselibs_internal(true);
        let declaration = RpmBackend::new().declaration(&request, &summary).unwrap();
        let files: Vec<&PathBuf> = declaration
            .inputs
            .iter()
            .filter_map(|input| match &input.source {
                InputSource::File(path) => Some(path),
                _ => None,
            })
            .collect();
        assert!(
            files.contains(&&dir.join("baselibs.conf")),
            "root config declared: {files:?}"
        );
        assert!(
            files.contains(&&dir.join("sub/baselibs.conf")),
            "nested config declared: {files:?}"
        );
        let names: Vec<&str> = declaration
            .inputs
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(names.len(), unique.len(), "input names unique: {names:?}");

        // The same config named as a Source is one input.
        let sourced = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\nSource0: ./baselibs.conf\nSource1: sub/baselibs.conf\n";
        let summary = parse_spec(sourced).unwrap();
        let declaration = RpmBackend::new().declaration(&request, &summary).unwrap();
        for config in [dir.join("baselibs.conf"), dir.join("sub/baselibs.conf")] {
            assert_eq!(
                declaration
                    .inputs
                    .iter()
                    .filter(|input| input.source == InputSource::File(config.clone()))
                    .count(),
                1,
                "{config:?} declared once: {:?}",
                declaration.inputs
            );
        }
        // An absolute recipe inside the sources declares the
        // same consumed configs, source-tree-relative.
        let absolute_request = request
            .clone()
            .with_recipe(dir.join("sub/demo.spec"))
            .unwrap();
        let plain = parse_spec(spec).unwrap();
        let declaration = RpmBackend::new()
            .declaration(&absolute_request, &plain)
            .unwrap();
        for config in [dir.join("baselibs.conf"), dir.join("sub/baselibs.conf")] {
            assert_eq!(
                declaration
                    .inputs
                    .iter()
                    .filter(|input| input.source == InputSource::File(config.clone()))
                    .count(),
                1,
                "{config:?} declared once for an absolute recipe: {:?}",
                declaration.inputs
            );
        }
        // A symlinked recipe directory declares the consumed
        // config in its physical spelling; a Source naming
        // the same file through the link is that same input,
        // never a second declaration of one file.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("sub"), dir.join("link")).unwrap();
            let linked_request = request.clone().with_recipe("link/demo.spec").unwrap();
            let linked = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\nSource0: link/baselibs.conf\n";
            let summary = parse_spec(linked).unwrap();
            let declaration = RpmBackend::new()
                .declaration(&linked_request, &summary)
                .unwrap();
            let physical = dir.join("sub/baselibs.conf").canonicalize().unwrap();
            assert_eq!(
                declaration
                    .inputs
                    .iter()
                    .filter(|input| matches!(
                        &input.source,
                        InputSource::File(path)
                            if path.canonicalize().is_ok_and(|path| path == physical)
                    ))
                    .count(),
                1,
                "symlinked config declared once: {:?}",
                declaration.inputs
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hand_built_input_labels_cannot_collide_with_generated_names() {
        // Summary inputs carry parser-emitted kinds only. A
        // hand-built label naming a generated input (`recipe`,
        // `baselibs:<config>`) or no parser kind at all refuses
        // under relative and absolute sources alike, instead of
        // declaring duplicate input names or double-joining the
        // recipe-labelled file against the sources.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-input-labels-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n";
        std::fs::write(dir.join("sub/demo.spec"), spec).unwrap();
        std::fs::write(dir.join("baselibs.conf"), "# inert\n").unwrap();
        std::fs::write(dir.join("sub/baselibs.conf"), "# inert\n").unwrap();
        // The relative spelling points at a real tree under
        // the crate target dir, so the consumed configs and
        // the recipe join are exercised, not just validation.
        let relative = PathBuf::from(format!("target/ocr70-decl-rel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&relative);
        std::fs::create_dir_all(relative.join("sub")).unwrap();
        std::fs::write(relative.join("sub/demo.spec"), spec).unwrap();
        std::fs::write(relative.join("baselibs.conf"), "# inert\n").unwrap();
        std::fs::write(relative.join("sub/baselibs.conf"), "# inert\n").unwrap();
        for sources in [dir.clone(), relative.clone()] {
            let request = request()
                .with_sources(sources)
                .unwrap()
                .with_recipe("sub/demo.spec")
                .unwrap()
                .with_baselibs_internal(true);
            for label in [
                "recipe",
                "baselibs:baselibs.conf",
                "baselibs:sub/baselibs.conf",
                "Source0#2",
                "include",
                "sourcelist",
                "patchlist",
                "Icon0",
                "other",
            ] {
                let mut summary = parse_spec(spec).unwrap();
                summary.inputs.push(SpecInput {
                    label: label.into(),
                    value: "baselibs.conf".into(),
                });
                assert!(
                    RpmBackend::new().declaration(&request, &summary).is_err(),
                    "label {label:?} refuses"
                );
            }
            // Every parser-emitted kind still declares, with
            // conditional duplicates unioned under `#count`.
            let mut summary = parse_spec(spec).unwrap();
            for label in [
                "Source",
                "Source0",
                "Source0",
                "Patch",
                "Patch2",
                "Icon",
                "include0",
                "sourcelist0",
                "patchlist0",
            ] {
                summary.inputs.push(SpecInput {
                    label: label.into(),
                    value: "demo.tar".into(),
                });
            }
            let declaration = RpmBackend::new().declaration(&request, &summary).unwrap();
            let names: Vec<&str> = declaration
                .inputs
                .iter()
                .map(|input| input.name.as_str())
                .collect();
            let mut unique = names.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(names.len(), unique.len(), "input names unique: {names:?}");
        }
        let _ = std::fs::remove_dir_all(&relative);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn baselibs_refusal_counts_as_declaration_error() {
        // A baselibs derivation refusal is a declaration
        // failure like any other: the declaration timer and
        // error counter record it on the declaration surface
        // and inside planning, never return before them. The
        // assertions are on the recorded counts, never a
        // wall-clock floor a faster parser could miss.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-baselibs-meter-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n";
        std::fs::write(dir.join("demo.spec"), spec).unwrap();
        // Naming narrowed to the unmodelled ia64 target
        // refuses: a small fixture, judged by counts alone.
        std::fs::write(dir.join("baselibs.conf"), "targetarch ia64 package demo\n").unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_arch("i586")
            .unwrap()
            .with_baselibs_internal(true);
        let summary = parse_spec(spec).unwrap();
        let count = |backend: &RpmBackend, name: &str| {
            backend
                .metrics()
                .snapshot()
                .iter()
                .find(|metric| metric.name == name)
                .map_or(0, |metric| metric.counter.count)
        };
        let backend = RpmBackend::new();
        assert!(backend.declaration(&request, &summary).is_err());
        assert_eq!(count(&backend, "backend.rpm.declaration.error"), 1);
        assert_eq!(count(&backend, "backend.rpm.declaration"), 1);
        assert_eq!(count(&backend, "backend.rpm.declaration.ok"), 0);
        let backend = RpmBackend::new();
        assert!(
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err()
        );
        assert_eq!(count(&backend, "backend.rpm.declaration.error"), 1);
        assert_eq!(count(&backend, "backend.rpm.declaration"), 1);
        assert_eq!(count(&backend, "backend.rpm.declaration.ok"), 0);
        assert_eq!(count(&backend, "backend.rpm.plan.error"), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_baselibs_topdir_normalizes_empty_components() {
        // A layout topdir spelled with empty components
        // (a//b) plans the main build through the component
        // conversion; the baselibs step topdir travels the
        // same conversion, never the raw spelling PosixPath
        // rejects.
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-baselibs-topdir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        std::fs::write(dir.join("baselibs.conf"), "targettype 32bit package demo\n").unwrap();
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("a//b/SOURCES")
            .unwrap()
            .with_build("a//b/BUILD")
            .unwrap()
            .with_other("a//b/OTHER")
            .unwrap()
            .with_rpms("a//b/RPMS")
            .unwrap()
            .with_srpms("a//b/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "i586",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap()
        .with_baselibs_internal(true);
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let baselibs = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "baselibs")
            .unwrap();
        let args: Vec<String> = baselibs
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        assert!(
            args.iter().any(|arg| arg == "/a/b"),
            "baselibs topdir normalized: {args:?}"
        );
        assert!(
            !args.iter().any(|arg| arg == "/a//b"),
            "no empty component reaches argv: {args:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_modulemd_sidecar_declares_and_stamps() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-modulemd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("_modulemd.yaml"),
            "document: modulemd\nversion: 2\ndata:\n  name: demo\n  stream: stable\n  version: 1\n  context: abc\n  arch: x86_64\n  summary: Demo\n  license:\n    module: [MIT]\n  components:\n    rpms:\n      demo:\n        rationale: demo\n",
        )
        .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.declaration()
                .inputs
                .iter()
                .any(|input| input.name == "modulemd:_modulemd.yaml"),
            "sidecar declared: {:?}",
            plan.declaration().inputs
        );
        assert!(
            plan.declaration()
                .outputs
                .iter()
                .any(|output| output.name == "_modulemd.yaml" && output.kind == "modulemd"),
            "module artifact declared: {:?}",
            plan.declaration().outputs
        );
        let step_ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        let modulemd_at = step_ids.iter().position(|id| *id == "modulemd").unwrap();
        let rpmlint_at = step_ids.iter().position(|id| *id == "rpmlint").unwrap();
        assert!(modulemd_at > rpmlint_at, "stamp after checks: {step_ids:?}");
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "modulemd"
                    && spec.pattern().ends_with("OTHER/_modulemd.yaml")),
            "module artifact spec: {:?}",
            plan.artifact_specs()
        );
        assert!(
            plan.config_files()
                .iter()
                .any(|file| file.contents.contains("__buildcrab_modulemd_artifacts__")),
            "template config file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_modulemd_pst_sidecar_refuses() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-modulemd-pst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        std::fs::write(dir.join("_modulemd.pst"), b"storable").unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap();
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(
            error.to_string().contains("_modulemd.pst"),
            "pst refusal names the file: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_modulemd_stream_arch_mismatch_refuses() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // A stream naming another architecture refuses at
        // declare and plan naming both arches; the modelled
        // baselibs pairing without generation refuses too.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-modulemd-arch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("_modulemd.yaml"),
            "document: modulemd\nversion: 2\ndata:\n  name: demo\n  stream: stable\n  version: 1\n  context: abc\n  arch: aarch64\n  summary: Demo\n  license:\n    module: [MIT]\n  components:\n    rpms:\n      demo:\n        rationale: demo\n",
        )
        .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap();
        for error in [
            RpmBackend::new().declare(&request).unwrap_err(),
            RpmBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err(),
        ] {
            assert!(
                error.to_string().contains("aarch64") && error.to_string().contains("x86_64"),
                "arch refusal names both arches: {error}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_modulemd_directory_sidecar_refuses() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // Stock test -s sees a directory sidecar as present
        // and writemodulemd then fails on it; silently
        // ignoring it would drop the module artifact stock
        // attempts to write.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-modulemd-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("_modulemd.yaml")).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap();
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(
            error.to_string().contains("_modulemd.yaml"),
            "directory sidecar refusal names the file: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn declaration_from_summary() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/demo-1.tar.gz\nPatch0: fix.patch\nBuildRequires: gcc\nBuildRequires: gcc\n\n%package devel\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert_eq!(declaration.inputs.len(), 3);
        assert_eq!(
            declaration.inputs[1].source,
            InputSource::Url("https://example.invalid/demo-1.tar.gz".into())
        );
        assert_eq!(
            declaration.inputs[2].source,
            InputSource::File(PathBuf::from("sources/fix.patch"))
        );
        assert_eq!(declaration.dependencies.len(), 1);
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|o| (o.name.as_str(), o.kind.as_str()))
                .collect::<Vec<_>>(),
            [
                ("demo", "rpm"),
                ("demo-devel", "rpm"),
                ("demo", "srpm"),
                ("rpmlint.log", "rpmlint"),
                ("rpmcrab.json", "rpmcrab")
            ]
        );
    }

    #[test]
    fn declaration_outputs_expand_modelled_flavor_names() {
        let summary = parse_spec(
            "%define flavor extra\nName: demo%{?flavor:-%{flavor}}\n\
             Version: 1\nRelease: 1\n\n%package devel\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert_eq!(
            declaration
                .outputs
                .iter()
                .map(|o| (o.name.as_str(), o.kind.as_str()))
                .collect::<Vec<_>>(),
            [
                ("demo-extra", "rpm"),
                ("demo-extra-devel", "rpm"),
                ("demo-extra", "srpm"),
                ("rpmlint.log", "rpmlint"),
                ("rpmcrab.json", "rpmcrab")
            ]
        );
    }

    #[test]
    fn declaration_duplicate_expanded_names_refuse_source_stage() {
        // The expanded-duplicate refusal is shared
        // validation, not a binary-output check: a
        // source-only declaration refuses the same spec.
        let summary = parse_spec(
            "%define flavor extra\nName: demo-%{flavor}\n\
             Version: 1\nRelease: 1\n\n%package -n demo-extra\n",
        )
        .unwrap();
        let mut config = RpmConfig::default();
        config.set_stage(Some(Stage::Source));
        let error = RpmBackend::with_config(config)
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(
            matches!(&error, BackendError::InvalidRecipe(message) if message == "duplicate package name"),
            "{error}"
        );
    }

    #[test]
    fn plan_sequences_install_build_and_artifacts() {
        let dir = std::env::temp_dir().join(format!("buildcrab-rpm-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\nBuildRequires: gcc\n",
        )
        .unwrap();
        let request = request().with_sources(dir.clone()).unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].id, "finalize-system");
        // No baselibs generation, no post-mkbaselibs hooks.
        assert!(
            plan.build_steps()
                .iter()
                .all(|step| step.id != "post-mkbaselibs-checks")
        );
        let rpmbuild = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmbuild")
            .unwrap();
        assert_eq!(rpmbuild.command.program(), "rpmbuild");
        assert!(rpmbuild.login_shell);
        // No epoch declared: no SOURCE_DATE_EPOCH invented.
        assert!(!rpmbuild.env.contains_key("SOURCE_DATE_EPOCH"));
        // Declared epoch: stock spelling, mtime clamped to
        // epoch+1.
        let epoch_request = request
            .clone()
            .with_source_date_epoch(1_765_972_800)
            .unwrap();
        let epoch_plan = RpmBackend::new()
            .plan(&PlanContext::new(&epoch_request, ExecutionMode::EngineRoot))
            .unwrap();
        let env = &epoch_plan
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmbuild")
            .unwrap()
            .env;
        assert_eq!(
            env.get("SOURCE_DATE_EPOCH").map(|v| v.resolve("/")),
            Some("1765972800".to_owned())
        );
        assert_eq!(
            env.get("SOURCE_DATE_EPOCH_MTIME").map(|v| v.resolve("/")),
            Some("1765972801".to_owned())
        );
        assert_eq!(rpmbuild.effective_command().program(), "/bin/bash");
        assert!(
            rpmbuild
                .command
                .args()
                .iter()
                .any(|arg| arg == "SPECS/demo.spec")
        );
        // RPMS, SRPMS, the rendered rpmlint.log, and
        // the machine rpmcrab.json beside it.
        assert_eq!(plan.artifact_specs().len(), 4);
        assert!(
            plan.artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "rpmcrab")
        );
        // Declaration and plan agree: every required
        // artifact kind the plan collects is a declared
        // output, rpmcrab.json included.
        for spec in plan.artifact_specs().iter().filter(|spec| spec.required()) {
            assert!(
                plan.declaration()
                    .outputs
                    .iter()
                    .any(|output| output.kind == spec.kind()),
                "required artifact kind {:?} undeclared",
                spec.kind()
            );
        }
        assert!(
            plan.declaration()
                .outputs
                .iter()
                .any(|output| output.name == "rpmcrab.json" && output.kind == "rpmcrab")
        );
        assert_eq!(plan.staging().len(), 2);
        // Without debuginfo the only macro operation is the
        // _enable_debug_packages undefine, transported as
        // argv --undefine (a macro file cannot undefine).
        assert!(
            rpmbuild
                .command
                .args()
                .iter()
                .any(|arg| arg == "--undefine=_enable_debug_packages"),
            "{:?}",
            rpmbuild.command.args()
        );
        // Debuginfo capability: insertion macros, declared
        // debug outputs, and exact optional debug specs.
        let debug_request = request
            .clone()
            .with_required_capabilities(vec!["debuginfo".to_owned()])
            .unwrap();
        let debug_plan = RpmBackend::new()
            .plan(&PlanContext::new(&debug_request, ExecutionMode::EngineRoot))
            .unwrap();
        let rpmmacros = debug_plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .expect("rpmmacros config file");
        assert!(
            rpmmacros.contents.contains("%_build_create_debug 1"),
            "{}",
            rpmmacros.contents
        );
        assert!(
            rpmmacros.contents.contains("%debug_package"),
            "{}",
            rpmmacros.contents
        );
        // Debug outputs are not declared: a data/noarch
        // subpackage produces none, so declaring them would
        // fail a successful build at the artifacts stage. The
        // optional specs below collect what rpmbuild writes.
        assert!(
            debug_plan
                .declaration()
                .outputs
                .iter()
                .all(|output| output.kind != "debuginfo" && output.kind != "debugsource"),
            "{:?}",
            debug_plan.declaration().outputs
        );
        assert_eq!(debug_plan.artifact_specs().len(), 6);
        // Only the debug specs are optional; rpmlint.log
        // and rpmcrab.json are declared and always
        // written, so both are required.
        assert_eq!(
            debug_plan
                .artifact_specs()
                .iter()
                .filter(|spec| !spec.required())
                .count(),
            2
        );
        assert!(RpmBackend::new().capabilities().contains(&"debuginfo"));
        // BuildConflicts carries through for rpmbuild and
        // the solver to judge; dynamic build-requires
        // declares the static set and plans the genbuildreqs
        // probe before rpmbuild.
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nBuildConflicts: bad\n",
        )
        .unwrap();
        assert!(RpmBackend::new().declare(&request).is_ok());
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\nBuildRequires: bash\n%generate_buildrequires\necho bash\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.dependencies.len(), 1);
        let dynamic_plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(dynamic_plan.build_steps()[0].id, "finalize-system");
        assert_eq!(dynamic_plan.build_steps()[1].id, "genbuildreqs");
        assert!(
            dynamic_plan
                .artifact_specs()
                .iter()
                .any(|spec| spec.kind() == "generated-buildreqs" && spec.required()),
            "{:?}",
            dynamic_plan.artifact_specs()
        );
        assert_eq!(dynamic_plan.build_steps()[2].command.program(), "rpmbuild");
        let probe_args: Vec<String> = dynamic_plan.build_steps()[1]
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve("/"))
            .collect();
        assert!(
            probe_args
                .iter()
                .any(|arg| arg.contains("_generated_buildreqs")),
            "{probe_args:?}"
        );
        assert!(probe_args.iter().any(|arg| arg == "-br"), "{probe_args:?}");
        assert!(
            probe_args.iter().any(|arg| arg == "rpmspec"),
            "{probe_args:?}"
        );
        assert!(
            probe_args.iter().any(|arg| arg == "--requires"),
            "{probe_args:?}"
        );
        // The resolved slices, counts included: the script
        // receives nstatic/nprobe then the two commands
        // with their program names. checks=false puts
        // --nocheck on the rpmbuild probe only (rpmspec
        // rejects it), and a configured --buildroot and
        // its value stay out of the rpmspec slice entirely
        // while the probe keeps both. Token presence alone
        // would not pin which slice a flag landed in, nor
        // that the counts match the slices.
        let nocheck_request = request.clone().with_checks(false);
        let mut probe_config = RpmConfig::default();
        probe_config
            .set_buildroot(Some(PathBuf::from("/configured/buildroot")))
            .unwrap();
        let nocheck_plan = RpmBackend::with_config(probe_config)
            .plan(&PlanContext::new(
                &nocheck_request,
                ExecutionMode::EngineRoot,
            ))
            .unwrap();
        let nocheck_args: Vec<String> = nocheck_plan
            .build_steps()
            .iter()
            .find(|step| step.id == "genbuildreqs")
            .unwrap()
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve("/buildroot"))
            .collect();
        assert_eq!(nocheck_args[0], "-c", "{nocheck_args:?}");
        assert_eq!(nocheck_args[2], "buildcrab-genbuildreqs");
        let nstatic: usize = nocheck_args[5].parse().unwrap();
        let nprobe: usize = nocheck_args[6].parse().unwrap();
        assert_eq!(
            nocheck_args.len(),
            7 + nstatic + nprobe,
            "counts must cover exactly the two slices: {nocheck_args:?}"
        );
        let static_slice = &nocheck_args[7..7 + nstatic];
        let probe_slice = &nocheck_args[7 + nstatic..];
        assert_eq!(
            static_slice,
            [
                "rpmspec",
                "-q",
                "--srpm",
                "--requires",
                "--target",
                "x86_64",
                "--undefine=_enable_debug_packages",
                "--define",
                "_topdir /buildroot",
                "SPECS/demo.spec",
            ],
            "rpmspec slice must carry no --buildroot, its value, or --nocheck"
        );
        assert_eq!(
            probe_slice,
            [
                "rpmbuild",
                "-br",
                "--target",
                "x86_64",
                "--buildroot",
                "/configured/buildroot",
                "--undefine=_enable_debug_packages",
                "--define",
                "_topdir /buildroot",
                "--nocheck",
                "SPECS/demo.spec",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_stamps_changelog_onto_the_staged_spec() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-changelog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\n\n%changelog\n* Mon Jan 01 2024 old@example.com\n- old entry\n",
        )
        .unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_changelog("* Mon Dec  1 2025 a@example.com\n- fix thing\n")
            .unwrap();
        assert!(RpmBackend::new().capabilities().contains(&"changelog"));
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        // The stamped spec is a config file at the recipe
        // destination; no staging entry also claims it.
        let stamped = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("SPECS/demo.spec"))
            .expect("stamped recipe config file");
        assert!(
            stamped.path.ends_with("SPECS/demo.spec"),
            "{:?}",
            stamped.path
        );
        assert!(
            stamped.contents.contains("- fix thing"),
            "{}",
            stamped.contents
        );
        assert!(
            !stamped.contents.contains("old entry"),
            "{}",
            stamped.contents
        );
        assert!(
            plan.staging()
                .iter()
                .all(|entry| entry.destination != stamped.path)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_steps_run_at_root_with_root_relative_argv() {
        use buildcrab_core::contract::DependencyRef;
        let dir =
            std::env::temp_dir().join(format!("buildcrab-rpm-install-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo-1.tar.gz\nBuildRequires: gcc\n",
        )
        .unwrap();
        let preinstall = DependencyRef::new("gcc")
            .unwrap()
            .with_preinstall(true)
            .with_location("gcc.rpm")
            .unwrap();
        let scriptlets = DependencyRef::new("glibc")
            .unwrap()
            .with_runscripts(true)
            .with_location("glibc.rpm")
            .unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_dependencies([preinstall, scriptlets].into_iter().collect())
            .unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.install().steps();
        assert_eq!(steps.len(), 2);
        // The preinstall bootstrap is Prepare (payload
        // only, no proc/sys mount in the executor); the
        // cumulated transaction is Bulk.
        assert_eq!(
            steps[0].phase,
            Some(buildcrab_core::install::InstallPhase::Prepare)
        );
        assert_eq!(
            steps[1].phase,
            Some(buildcrab_core::install::InstallPhase::Bulk)
        );
        // A modelled emulation pair installs with
        // --ignorearch; a native x86_64 request does not.
        let ignorearch: &[&str] = if crate::ignorearch_needed(std::env::consts::ARCH, "x86_64") {
            &["--ignorearch"]
        } else {
            &[]
        };
        let expected: [Vec<&str>; 2] = [
            [
                &["--root", "/", "--install", "--nodeps"][..],
                ignorearch,
                &["--noscripts", "/deps/0-gcc.rpm"][..],
            ]
            .concat(),
            [
                &["--root", "/", "--install", "--nodeps"][..],
                ignorearch,
                &["--replacepkgs", "/deps/0-gcc.rpm", "/deps/1-glibc.rpm"][..],
            ]
            .concat(),
        ];
        for (step, args) in steps.iter().zip(expected) {
            assert_eq!(step.command.program(), "rpm");
            assert!(step.sys_chroot);
            assert_eq!(step.command.args(), args.as_slice());
            // `--root /` and `/deps/...` are root-relative
            // paths the executor resolves against the root.
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        // The build step's staged recipe path is root-relative.
        let rpmbuild = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmbuild")
            .unwrap();
        assert_eq!(rpmbuild.workdir, None);
        assert_eq!(rpmbuild.effective_workdir().as_str(), "/");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ignorearch_for_every_foreign_pair() {
        // No pair allowlist: every foreign-arch root
        // installs with --ignorearch, whatever the arches.
        for host in ["x86_64", "aarch64", "ppc64le", "s390x", "riscv64", "armv7l"] {
            for target in ["x86_64", "aarch64", "ppc64le", "s390x", "riscv64", "armv7l"] {
                assert_eq!(
                    crate::ignorearch_needed(host, target),
                    host != target,
                    "{host} {target}"
                );
            }
        }
        // i586/i686 are native compat on x86_64; from a
        // foreign host they install foreign like any arch.
        for target in ["i586", "i686"] {
            assert!(!crate::ignorearch_needed("x86_64", target), "{target}");
            assert!(crate::ignorearch_needed("aarch64", target), "{target}");
        }
        assert!(!crate::ignorearch_needed("x86_64", "noarch"));
        assert!(!crate::ignorearch_needed("aarch64", "noarch"));
        // Native aliases keep RPM's architecture check:
        // the ppc64le engine reports powerpc64.
        for (host, target) in [("x86", "i586"), ("x86", "i686")] {
            assert!(!crate::ignorearch_needed(host, target), "{host} {target}");
        }
        assert_eq!(
            crate::ignorearch_needed("powerpc64", "ppc64le"),
            !cfg!(target_endian = "little")
        );
        assert_eq!(
            crate::ignorearch_needed("powerpc64", "ppc64"),
            cfg!(target_endian = "little")
        );
        assert!(crate::ignorearch_needed("powerpc64", "riscv64"));
    }

    #[test]
    fn unsafe_inputs_and_arch_fail_closed() {
        for source in [
            "../escape.tar.gz",
            "/absolute.tar.gz",
            "file:///etc/passwd",
            "%{url}/demo.tar.gz",
            "https://?q/a",
            "https://%{host}/demo.tar.gz",
            "https://user@example.invalid/demo.tar.gz",
            "https://@example.invalid/demo.tar.gz",
            "https://example.invalid/",
            "https://example.invalid:99999/demo.tar.gz",
        ] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{source}"
            );
        }
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: s3cr3tvalue\n").unwrap();
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
    }

    #[test]
    fn subpackage_build_arch_is_validated() {
        for source in [
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: aarch64\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: %{arch}\n",
        ] {
            let summary = parse_spec(source).unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{source:?}"
            );
        }
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: noarch\n")
                .unwrap();
        assert!(RpmBackend::new().declaration(&request(), &summary).is_ok());
    }

    #[test]
    fn hand_built_identity_is_validated() {
        let base = parse_spec("Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        let mut empty = base.clone();
        empty.name = String::new();
        empty.version = String::new();
        empty.release = String::new();
        empty.epoch = Some(String::new());
        assert!(RpmBackend::new().declaration(&request(), &empty).is_err());

        // A macro segment does not bypass the literal grammar
        // around it, and Lua forms fail closed.
        for name in ["bad@%{lua:print(1)}/evil", "%{lua:print(1)}", "demo%%"] {
            let mut summary = base.clone();
            summary.name = name.into();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{name}"
            );
        }
        let mut summary = base.clone();
        summary.name = "demo%{?flavor:-%{flavor}}".into();
        summary.version = "%{ver}".into();
        assert!(RpmBackend::new().declaration(&request(), &summary).is_ok());

        // A hand-built flavor is a literal or it is refused:
        // the modelled definition value never carries macros
        // into a declared output name.
        for flavor in ["%{?dist}", "%{lua:print(1)}", "%%evil", "", "-evil"] {
            let mut summary = base.clone();
            summary.name = "demo-%{flavor}".into();
            summary.flavor = Some(flavor.into());
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{flavor:?}"
            );
        }

        // Duplicate package names are refused wherever they sit.
        let mut summary = base;
        summary.packages = vec![
            SpecPackage {
                name: "s3cr3tvalue-devel".into(),
                build_arch: vec![],
                build_arch_conditional: false,
                conditional: false,
            },
            SpecPackage {
                name: "demo".into(),
                build_arch: vec![],
                build_arch_conditional: false,
                conditional: false,
            },
            SpecPackage {
                name: "s3cr3tvalue-devel".into(),
                build_arch: vec![],
                build_arch_conditional: false,
                conditional: false,
            },
        ];
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
    }

    #[test]
    fn macro_directory_inputs_are_not_confined() {
        for source in [
            "a/%{x}/demo.tar.gz",
            "a%{x}/demo.tar.gz",
            "pre%{dir}/demo.tar.gz",
            "%{x}/demo.tar.gz",
        ] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{source}"
            );
        }
        // A macro in the file name stays a confined file input.
        for source in ["%{name}-%{version}.tar.gz", "sub/%{name}.tar.gz"] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_ok(),
                "{source}"
            );
        }
    }

    #[test]
    fn source_expands_modelled_defines_and_bare_macros() {
        // The perl shape: literal defines before Name: expand
        // in a Source URL exactly as they do in the package
        // name, and the staged destination is the literal file.
        let summary = parse_spec(
            "%define cpan_name CGI\n%define cpan_version 4.71\nName: perl-%{cpan_name}\nVersion: %{cpan_version}\nRelease: 1\nSource0: https://example.invalid/%{cpan_name}-%{cpan_version}.tar.gz\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert!(
            declaration.inputs.iter().any(|input| matches!(
                &input.source,
                InputSource::Url(url)
                    if url == "https://example.invalid/CGI-4.71.tar.gz"
            )),
            "{:?}",
            declaration.inputs
        );
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        assert!(
            plan.entries.iter().any(|entry| entry
                .destination
                .as_ref()
                .is_some_and(|path| path.ends_with("CGI-4.71.tar.gz"))),
            "{:?}",
            plan.entries
        );
        // The mfoc shape: bare %name/%version in a file source
        // expand and stage literally, as does a bare define.
        let summary = parse_spec(
            "%define upstream demo\nName: mfoc\nVersion: 1.7\nRelease: 1\nSource: %name-%version.tar.xz\nSource1: %upstream-%version.tar.gz\n",
        )
        .unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        let destinations: Vec<String> = plan
            .entries
            .iter()
            .filter_map(|entry| {
                entry
                    .destination
                    .as_ref()
                    .map(|path| path.display().to_string())
            })
            .collect();
        assert!(
            destinations
                .iter()
                .any(|path| path.ends_with("mfoc-1.7.tar.xz")),
            "{destinations:?}"
        );
        assert!(
            destinations
                .iter()
                .any(|path| path.ends_with("demo-1.7.tar.gz")),
            "{destinations:?}"
        );
        // A hex-leading bare define is a macro, not a
        // percent-encoded octet: `%deadbeef`, `%abc_version`,
        // and the two-letter `%de` expand in URL and file
        // inputs alike, while a genuine octet (`%20`) in the
        // same URL stays literal URL text.
        let summary = parse_spec(
            "%define deadbeef demo\n%define abc_version 2.0\n%define de short\nName: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%deadbeef-%abc_version%20demo.tar.gz\nSource1: %de-%deadbeef.tar.xz\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert!(
            declaration.inputs.iter().any(|input| matches!(
                &input.source,
                InputSource::Url(url)
                    if url == "https://example.invalid/demo-2.0%20demo.tar.gz"
            )),
            "{:?}",
            declaration.inputs
        );
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        assert!(
            plan.entries.iter().any(|entry| entry
                .destination
                .as_ref()
                .is_some_and(|path| path.ends_with("short-demo.tar.xz"))),
            "{:?}",
            plan.entries
        );
        // An unmodelled define (repeated definition) and an
        // unknown bare macro still fail closed in a URL. A
        // hex-leading unmodelled define refuses too: it must
        // not slip through as a percent-encoded octet plus
        // literal tail (`%deadbeef` as `%de` + `adbeef`),
        // whether the whole identifier is long, carries an
        // underscore tail, or is exactly the octet pair.
        for spec in [
            "%define cpan_name CGI\n%define cpan_name Other\nName: perl-CGI\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{cpan_name}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%other/demo.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%namesake.tar.gz\n",
            "%define deadbeef demo\n%define deadbeef other\nName: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%deadbeef.tar.gz\n",
            "%define abc_version 2.0\n%define abc_version 3.0\nName: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%abc_version.tar.gz\n",
            "%define de short\n%define de other\nName: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%de.tar.gz\n",
        ] {
            let summary = parse_spec(spec).unwrap();
            assert!(
                RpmBackend::new().declaration(&request(), &summary).is_err(),
                "{spec}"
            );
            assert!(
                staging_plan(&RpmConfig::default(), &request(), &summary).is_err(),
                "{spec}"
            );
        }
    }

    #[test]
    fn macro_url_expands_modelled_name_and_version() {
        // The jq shape: name/version segments materialize and
        // stage as the literal URL.
        let summary = parse_spec(
            "Name: jq\nVersion: 1.8.1\nRelease: 1\nSource0: https://example.invalid/%{name}-%{version}/%{name}-%{version}.tar.gz\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert!(
            declaration.inputs.iter().any(|input| matches!(
                &input.source,
                InputSource::Url(url)
                    if url == "https://example.invalid/jq-1.8.1/jq-1.8.1.tar.gz"
            )),
            "{:?}",
            declaration.inputs
        );
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        assert!(
            plan.entries.iter().any(|entry| matches!(
                &entry.origin,
                InputSource::Url(url)
                    if url == "https://example.invalid/jq-1.8.1/jq-1.8.1.tar.gz"
            ) && entry
                .destination
                .as_ref()
                .is_some_and(|path| path.ends_with("jq-1.8.1.tar.gz"))),
            "{:?}",
            plan.entries
        );
        // A modelled-flavour name splices through %{name}.
        let summary = parse_spec(
            "%define flavor extra\nName: demo%{?flavor:-%{flavor}}\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name}-%{version}.tar.gz\n",
        )
        .unwrap();
        let declaration = RpmBackend::new().declaration(&request(), &summary).unwrap();
        assert!(
            declaration.inputs.iter().any(|input| matches!(
                &input.source,
                InputSource::Url(url)
                    if url == "https://example.invalid/demo-extra-1.tar.gz"
            )),
            "{:?}",
            declaration.inputs
        );
        // Every other macro form reaching classification fails
        // closed: other names, conditionals, and bare references
        // reach the summary verbatim and refuse there.
        for source in [
            "https://example.invalid/%{release}/demo.tar.gz",
            "https://example.invalid/%{?name}/demo.tar.gz",
            "https://example.invalid/%{!?name}/demo.tar.gz",
            "https://example.invalid/%{?name:demo}/demo.tar.gz",
            "https://example.invalid/%?name/demo.tar.gz",
        ] {
            let summary = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap();
            let error = RpmBackend::new()
                .declaration(&request(), &summary)
                .unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source}: {error}"
            );
            assert!(
                error.to_string().contains("macro source"),
                "{source}: {error}"
            );
            assert!(
                staging_plan(&RpmConfig::default(), &request(), &summary).is_err(),
                "{source}"
            );
        }
        // A parametric spelling with trailing whitespace is not
        // the exact segment: rendering must not collapse it to
        // %{name}/%{version}, in the URL or in the name itself.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name\t}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{version\t}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name }.tar.gz\n",
        ] {
            let summary = parse_spec(spec).unwrap();
            let error = RpmBackend::new()
                .declaration(&request(), &summary)
                .unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
            assert!(
                staging_plan(&RpmConfig::default(), &request(), &summary).is_err(),
                "{spec:?}"
            );
        }
        // The same spelling in the name refuses at parse: the
        // rendered name is no longer a path-safe token.
        assert!(parse_spec(
            "%define flavor extra\nName: demo%{flavor\t}\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name}.tar.gz\n"
        )
        .is_err());
        // Shell and Lua forms refuse at parse, before the summary.
        for source in [
            "https://example.invalid/%(echo demo)/demo.tar.gz",
            "https://example.invalid/%{lua:print(1)}/demo.tar.gz",
        ] {
            let error = parse_spec(&format!(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: {source}\n"
            ))
            .unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{source}: {error}"
            );
        }
        // An escaped macro (%%{name}, %%{version}, %%name) is
        // literal percent text, not a macro: it never expands,
        // in any input kind.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%%{name}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%%{version}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name}%%{version}.tar.gz\n",
            "Name: demo\nVersion: 1\nRelease: 1\nPatch0: https://example.invalid/%%{name}.patch\n",
            "Name: demo\nVersion: 1\nRelease: 1\n%sourcelist\nhttps://example.invalid/%%{name}.tar.gz\n",
            // Escaped bare macros refuse the same way, in a
            // URL and in a file input, hex-leading included.
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%%name.tar.gz\n",
            "%define deadbeef demo\nName: demo\nVersion: 1\nRelease: 1\nSource0: %%deadbeef.tar.gz\n",
        ] {
            let error = parse_spec(spec).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec}: {error}"
            );
            assert!(
                error.to_string().contains("macro source"),
                "{spec}: {error}"
            );
        }
        // A macro-bearing name or version does not expand.
        // The diagnostic names the failing modelled macro
        // and its cause, never the unmodelled message that
        // would call a supported macro unsupported.
        for (spec, macro_name) in [
            (
                "Name: demo-%{flavor}\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{name}.tar.gz\n",
                "name",
            ),
            (
                "Name: demo\nVersion: %{ver}\nRelease: 1\nSource0: https://example.invalid/%{version}.tar.gz\n",
                "version",
            ),
        ] {
            let summary = parse_spec(spec).unwrap();
            let error = RpmBackend::new()
                .declaration(&request(), &summary)
                .unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec}: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains(&format!("%{{{macro_name}}} is modelled")),
                "{spec}: {error}"
            );
            assert!(
                !error.to_string().contains("only %{name}"),
                "{spec}: {error}"
            );
            assert!(
                staging_plan(&RpmConfig::default(), &request(), &summary).is_err(),
                "{spec}"
            );
        }
        // The file counterpart: a recognised macro whose
        // value does not expand refuses in a file input
        // exactly as in a URL input, braced and bare alike,
        // instead of keeping the literal filename.
        for (spec, macro_name) in [
            (
                "Name: demo\nVersion: %{ver}\nRelease: 1\nSource0: %{version}.tar.gz\n",
                "version",
            ),
            (
                "Name: demo\nVersion: %{ver}\nRelease: 1\nSource0: %version.tar.gz\n",
                "version",
            ),
            (
                "Name: demo-%{flavor}\nVersion: 1\nRelease: 1\nSource0: %{name}.tar.gz\n",
                "name",
            ),
            (
                "Name: demo-%{flavor}\nVersion: 1\nRelease: 1\nSource0: %name.tar.gz\n",
                "name",
            ),
        ] {
            let summary = parse_spec(spec).unwrap();
            let error = RpmBackend::new()
                .declaration(&request(), &summary)
                .unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains(&format!("%{{{macro_name}}} is modelled")),
                "{spec:?}: {error}"
            );
            assert!(
                staging_plan(&RpmConfig::default(), &request(), &summary).is_err(),
                "{spec:?}"
            );
        }
        // A modelled define whose value is not a literal
        // refuses the same way; the summary is public, so
        // the value is rechecked at expansion.
        let mut summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource0: %{flavor}.tar.gz\n").unwrap();
        summary.defines = vec![("flavor".into(), "%{other}".into())];
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        assert!(
            error.to_string().contains("%{flavor} is modelled"),
            "{error}"
        );
        assert!(error.to_string().contains("must be a literal"), "{error}");
        // An unmodelled macro in a file input is not a
        // failed modelled expansion: the filename stays as
        // declared and its staging destination is the
        // reported unresolved state.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource0: %{unknown}.tar.gz\n").unwrap();
        RpmBackend::new().declaration(&request(), &summary).unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        assert_eq!(plan.unresolved().len(), 1);
        // A %-bearing version never splices into the URL
        // unexpanded: the scalar grammar permits macro segments
        // in the tag (rpmbuild owns them there), so expansion
        // itself refuses any % in the version, whatever form
        // carries it -- including a percent triplet, which the
        // URL validator would otherwise accept as literal text.
        for version in [
            "%{ver}",
            "%ver",
            "%?ver",
            "%!?ver",
            "%(echo 1)",
            "%[1]",
            "1%{?dist}",
            "%2e%2e",
            "%ab",
        ] {
            let mut summary = parse_spec(
                "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{version}.tar.gz\n",
            )
            .unwrap();
            summary.version = version.into();
            let error = RpmBackend::new()
                .declaration(&request(), &summary)
                .unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{version}: {error}"
            );
            assert!(
                error.to_string().contains("%{version} is modelled"),
                "{version}: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("Version value carries a macro or percent segment"),
                "{version}: {error}"
            );
            assert!(
                staging_plan(&RpmConfig::default(), &request(), &summary).is_err(),
                "{version}"
            );
        }
        // A literal version the scalar grammar rejects
        // carries that validation cause under `%{version}`.
        let mut summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/%{version}.tar.gz\n",
        )
        .unwrap();
        summary.version = "1/2".into();
        // Declaration validates the Version tag before
        // expansion, so judge the expansion diagnostic at
        // the input classifier staging also calls.
        let error = input_source(
            request().sources(),
            &summary,
            "https://example.invalid/%{version}.tar.gz",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("%{version} is modelled"),
            "{error}"
        );
        assert!(
            error.to_string().contains("illegal character in Version"),
            "{error}"
        );
        // A credential URL is refused without echoing it.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://user:secret@example.invalid/demo.tar.gz\n",
        )
        .unwrap();
        let error = RpmBackend::new()
            .declaration(&request(), &summary)
            .unwrap_err();
        assert!(!error.to_string().contains("secret"), "{error}");
    }

    fn plan_fixture(spec: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-plan-fixture-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("demo.spec"), spec).unwrap();
        let request = request().with_sources(dir.clone()).unwrap();
        (dir, request)
    }

    #[test]
    fn macro_version_plan_fails_closed_without_glob_fallback() {
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: %{ver}\nRelease: 1\nSource0: demo.tar.gz\n");
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn arch_conflicts_and_repro_judgement() {
        // BuildConflicts carries through declaration;
        // rpmbuild/solver judge it.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nBuildConflicts: bad\n").unwrap();
        RpmBackend::new().declaration(&request(), &summary).unwrap();
        // Arch-family macros judge against the request arch.
        let arch_request = |arch: &str| {
            BuildRequest::new(
                None,
                "demo.spec",
                "sources",
                arch,
                buildcrab_core::contract::DistroConfig::new("example").unwrap(),
                buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
            )
            .unwrap()
        };
        for (source, arch, ok) in [
            (
                "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
                "i686",
                true,
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
                "x86_64",
                false,
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %{ix86}\n",
                "i586",
                true,
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\nExcludeArch: %ix86\n",
                "i686",
                false,
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\nExcludeArch: %ix86\n",
                "x86_64",
                true,
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %unknown_family\n",
                "i686",
                false,
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: %ix86\n",
                "i686",
                true,
            ),
        ] {
            let summary = parse_spec(source).unwrap();
            let result = RpmBackend::new().declaration(&arch_request(arch), &summary);
            assert_eq!(result.is_ok(), ok, "{source:?} {arch}: {result:?}");
        }
        // Comment-line definitions execute in rpm; the
        // reproducible-profile scan judges them.
        assert!(
            validate_spec_reproducible_profile(
                "# %global want_reproducible_builds 0\nName: demo\n",
                1_765_972_800
            )
            .is_err()
        );
        assert!(
            validate_spec_reproducible_profile("# ordinary comment\nName: demo\n", 1_765_972_800)
                .is_ok()
        );
        // An escaped definition is inert in both
        // consumers: the profile scan passes it and the
        // defined-macro shadow list records nothing.
        assert!(
            validate_spec_reproducible_profile(
                "# %%global want_reproducible_builds 0\nName: demo\n",
                1_765_972_800
            )
            .is_ok()
        );
        let summary = parse_spec(
            "# %%global ix86 s390x\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
        )
        .unwrap();
        assert!(!summary.defined_macros.iter().any(|name| name == "ix86"));
        RpmBackend::new()
            .declaration(&arch_request("i686"), &summary)
            .unwrap();
        // A %dnl discarded tail is inert in both
        // consumers: the profile scan passes it and the
        // shadow list records nothing.
        for source in [
            "%dnl %global want_reproducible_builds 0\nName: demo\n",
            "# %dnl %global want_reproducible_builds 0\nName: demo\n",
            "%{global a one} %dnl %global want_reproducible_builds 0\nName: demo\n",
        ] {
            assert!(
                validate_spec_reproducible_profile(source, 1_765_972_800).is_ok(),
                "{source:?}"
            );
        }
        let summary = parse_spec(
            "%dnl %global ix86 s390x\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
        )
        .unwrap();
        assert!(!summary.defined_macros.iter().any(|name| name == "ix86"));
        RpmBackend::new()
            .declaration(&arch_request("i686"), &summary)
            .unwrap();
        // A definition on a %dnl continuation line
        // executes in rpm (mid-text and indented alike),
        // so the shared logical lines both consumers
        // judge preserve it: the profile scan refuses
        // the non-profile value here, and the shadow
        // list records it through the same recognition
        // (the main scan refuses the shape outright).
        // Only the %dnl line's own tail above is inert.
        for source in [
            "foo %dnl comment \\\n%global want_reproducible_builds 0\nName: demo\n",
            "  %dnl comment \\\n%global want_reproducible_builds 0\nName: demo\n",
            "%description\nfoo %dnl comment \\\n%global want_reproducible_builds 0\n",
        ] {
            assert!(
                validate_spec_reproducible_profile(source, 1_765_972_800).is_err(),
                "{source:?}"
            );
        }
        // Deterministic %ifarch %package: exists on the
        // matching arch, absent on the other, and expected
        // artifacts follow.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\nSource0: demo.tar.gz\n\n%description\nx\n\n%ifarch x86_64\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n";
        let (dir, request) = plan_fixture(spec);
        let declaration = RpmBackend::new().declare(&request).unwrap();
        assert!(
            declaration.outputs.iter().any(|o| o.name == "demo-devel"),
            "{:?}",
            declaration.outputs
        );
        let other = arch_request("aarch64").with_sources(dir.clone()).unwrap();
        let declaration = RpmBackend::new().declare(&other).unwrap();
        assert!(
            !declaration.outputs.iter().any(|o| o.name == "demo-devel"),
            "{:?}",
            declaration.outputs
        );
        let _ = std::fs::remove_dir_all(dir);
        // Conflicts reach the declaration surface for the
        // caller's solver to exclude.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nBuildConflicts: bad\n").unwrap();
        let declaration = RpmBackend::new()
            .declaration(&arch_request("x86_64"), &summary)
            .unwrap();
        assert_eq!(declaration.conflicts.len(), 1);
        assert_eq!(declaration.conflicts[0].name, "bad");
        // Shadowed or conditional restriction macros refuse.
        for source in [
            "%global ix86 s390x\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "# %global ix86 s390x\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "# %{global:ix86 s390x}\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "# %{global-eg ix86 s390x}\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "%global \\\nix86 s390x\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "%undefine ix86\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %{?ix86}\n",
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: X86_64 %unknown_family\n",
        ] {
            let summary = parse_spec(source).unwrap();
            let result = RpmBackend::new().declaration(&arch_request("i686"), &summary);
            assert!(result.is_err(), "{source:?}: {result:?}");
        }
        // The whitespace-braced forms refuse at parse as
        // unmodelled generation constructs, fail-closed
        // before declaration; the shared recognition
        // still records them for the shadow list and the
        // reproducible-profile scan.
        for source in [
            "%{global ix86 s390x}\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
            "# %{global ix86 s390x}\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
        ] {
            assert!(parse_spec(source).is_err(), "{source:?}");
        }
        // Caller defines, distro macros, and backend
        // config macros override the family exactly as a
        // spec definition does: the standard expansion is
        // not trusted against any of them.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n").unwrap();
        let caller = arch_request("i686")
            .with_defines(vec!["ix86 s390x".into()])
            .unwrap();
        assert!(
            RpmBackend::new().declaration(&caller, &summary).is_err(),
            "caller define overrides the family"
        );
        let distro = arch_request("i686").with_distro(
            buildcrab_core::contract::DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec!["%ix86 s390x".into()])
                .unwrap(),
        );
        assert!(
            RpmBackend::new().declaration(&distro, &summary).is_err(),
            "distro macro overrides the family"
        );
        let mut config = RpmConfig::default();
        config.macros_mut().define("ix86", "s390x").unwrap();
        assert!(
            RpmBackend::with_config(config)
                .declaration(&arch_request("i686"), &summary)
                .is_err(),
            "config macro overrides the family"
        );
        // A glued name defines nothing: `%globalize` in a
        // comment leaves the standard family in force, and
        // the defined-macro list records no fragment of it.
        let summary = parse_spec(
            "# %globalize ix86\nName: demo\nVersion: 1\nRelease: 1\nExclusiveArch: %ix86\n",
        )
        .unwrap();
        assert!(!summary.defined_macros.iter().any(|name| name == "ize"));
        RpmBackend::new()
            .declaration(&arch_request("i686"), &summary)
            .unwrap();
        // Certain literal match beside an unknown sibling
        // still declares, case-insensitively.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nExclusiveArch: X86_64 %unknown_family\n",
        )
        .unwrap();
        RpmBackend::new()
            .declaration(&arch_request("x86_64"), &summary)
            .unwrap();
        // Comment definitions execute wherever they stand.
        for source in [
            "## %global want_reproducible_builds 0\nName: demo\n",
            "# disabled: %global want_reproducible_builds 0\nName: demo\n",
            // Several braced definitions on one line each
            // execute, whitespace-delimited included; the
            // second one judges, not only the first.
            "# %{global a one} %{global want_reproducible_builds 0}\nName: demo\n",
            "# %{global want_reproducible_builds 0} %{global b two}\nName: demo\n",
            "%{global want_reproducible_builds 0}\nName: demo\n",
            // A glued name is not a directive and does not
            // hide the real one after it.
            "# %globalize note %global want_reproducible_builds 0\nName: demo\n",
            "# %globalize note %{global want_reproducible_builds 0}\nName: demo\n",
            "# %{global-eg want_reproducible_builds 0}\nName: demo\n",
            // Split before the name by a continuation.
            "%global \\\nwant_reproducible_builds 0\nName: demo\n",
            "# %global \\\nwant_reproducible_builds 0\nName: demo\n",
        ] {
            assert!(
                validate_spec_reproducible_profile(source, 1_765_972_800).is_err(),
                "{source:?}"
            );
        }
        // Consistent braced definitions beside each other
        // pass on their own values.
        assert!(
            validate_spec_reproducible_profile(
                "# %{global want_reproducible_builds 1} %{global other x}\nName: demo\n",
                1_765_972_800
            )
            .is_ok()
        );
        // A literal BuildArch restarts the parse: %ifarch
        // matches it, not the request arch.
        let summary = parse_spec_for_arch(
            "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\nSummary: x\n\n%description\nx\n\n%ifarch x86_64\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n",
            Some("x86_64"),
        )
        .unwrap();
        assert!(summary.packages.is_empty(), "{:?}", summary.packages);
        // An untouched arch family judges %ifarch
        // certainty; an explicit undefine overrides it
        // and the package stays conditional, never
        // definite by the standard expansion.
        let summary = parse_spec_for_arch(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%description\nx\n\n%ifarch %ix86\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n",
            Some("i686"),
        )
        .unwrap();
        assert_eq!(summary.packages.len(), 1);
        assert!(!summary.packages[0].conditional, "{:?}", summary.packages);
        let summary = parse_spec_for_arch(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%description\nx\n\n%ifarch %ix86\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n",
            Some("x86_64"),
        )
        .unwrap();
        assert!(summary.packages.is_empty(), "{:?}", summary.packages);
        let summary = parse_spec_for_arch(
            "%undefine ix86\nName: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%description\nx\n\n%ifarch %ix86\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n",
            Some("i686"),
        )
        .unwrap();
        assert_eq!(summary.packages.len(), 1);
        assert!(summary.packages[0].conditional, "{:?}", summary.packages);
        // A caller override of the family makes the
        // %ifarch package conditional end to end: on
        // x86_64 it would be absent by the standard
        // expansion, and the override forbids that call.
        let (dir, request) = plan_fixture(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\nSource0: demo.tar.gz\n\n%description\nx\n\n%ifarch %ix86\n%package devel\nSummary: devel\n\n%description devel\ndevel\n%endif\n",
        );
        let overridden = request
            .with_arch("x86_64")
            .unwrap()
            .with_defines(vec!["ix86 x86_64".into()])
            .unwrap();
        let declaration = RpmBackend::new().declare(&overridden).unwrap();
        assert!(
            declaration.outputs.iter().any(|o| o.name == "demo-devel"),
            "{:?}",
            declaration.outputs
        );
        let _ = std::fs::remove_dir_all(dir);
        // An absent package consumes its BuildArch slot:
        // the next package keeps its own unknown guard.
        let summary = parse_spec_for_arch(
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: x\n\n%description\nx\n\n%if 0\n%package dead\nSummary: dead\n\n%description dead\ndead\n%endif\n%package sub\n%if %{?x}\nBuildArch: noarch\n%endif\n",
            Some("x86_64"),
        )
        .unwrap();
        assert_eq!(summary.packages.len(), 1);
        assert!(summary.packages[0].build_arch_conditional);
    }

    #[test]
    fn reproducible_profile_wiring_and_overrides() {
        use buildcrab_core::contract::DistroConfig;
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let backend = RpmBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        let epoch = request
            .clone()
            .with_source_date_epoch(1_765_972_800)
            .unwrap();
        // Declared epoch: profile macros defined, canonical
        // build environment stamped on the rpmbuild step.
        let built = plan(&epoch).unwrap();
        let macros = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .map(|file| file.contents.clone())
            .unwrap_or_default();
        let rpmbuild = built
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmbuild")
            .unwrap();
        let args = format!("{:?}", rpmbuild.command.args());
        for define in [
            "want_reproducible_builds 1",
            "clamp_mtime_to_source_date_epoch Y",
            "use_source_date_epoch_as_buildtime Y",
            "_buildhost reproducible",
        ] {
            assert!(
                macros.contains(&format!("%{define}")) || args.contains(define),
                "{define} missing from macros:\n{macros}\nargs: {args}"
            );
        }
        for (key, value) in
            buildcrab_core::reproducible::canonical_build_environment(1_765_972_800).unwrap()
        {
            assert_eq!(
                rpmbuild.env.get(&key).map(|v| v.resolve("/")),
                Some(value.to_owned()),
                "{key}"
            );
        }
        assert_eq!(
            rpmbuild
                .env
                .get("SOURCE_DATE_EPOCH_MTIME")
                .map(|v| v.resolve("/")),
            Some("1765972801".to_owned())
        );
        // No epoch: no profile invented.
        let plain = plan(&request).unwrap();
        let plain_macros = plain
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .map(|file| file.contents.clone())
            .unwrap_or_default();
        assert!(
            !plain_macros.contains("want_reproducible_builds"),
            "{plain_macros}"
        );
        // Distro profile values that agree pass; threaded
        // payload compression strips to a pinned count.
        let agreeing = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting(
                    "macros",
                    vec![
                        "%want_reproducible_builds 1".into(),
                        "%_binary_payload w19T8.zstdio".into(),
                    ],
                )
                .unwrap(),
        );
        let built = plan(&agreeing).unwrap();
        let macros = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .map(|file| file.contents.clone())
            .unwrap_or_default();
        let args = format!(
            "{:?}",
            built
                .build_steps()
                .iter()
                .find(|step| step.id == "rpmbuild")
                .unwrap()
                .command
                .args()
        );
        assert!(
            macros.contains("%_binary_payload w19.zstdio")
                || args.contains("_binary_payload w19.zstdio"),
            "thread flag not stripped:\n{macros}\n{args}"
        );
        // The stock openSUSE shape passes: Leap prjconf
        // carries clamp_to_buildtime beside
        // use_source_date_epoch_as_buildtime Y, which under
        // the profile clamps to BUILDTIME = the declared
        // epoch, the same threshold as
        // clamp_to_source_date_epoch. Boolean profile macros
        // in the other rpm-true spelling (1 for Y, Y for 1)
        // pass the same way; the staged macros still carry
        // the canonical profile values.
        let leap = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting(
                    "macros",
                    vec![
                        "%want_reproducible_builds Y".into(),
                        "%source_date_epoch_from_changelog 1".into(),
                        "%clamp_mtime_to_source_date_epoch 1".into(),
                        "%build_mtime_policy clamp_to_buildtime".into(),
                        "%set_mtime_to_source_date_epoch Y".into(),
                        "%use_source_date_epoch_as_buildtime 1".into(),
                        "%_buildhost reproducible".into(),
                        // A manual buildtime consistent with
                        // the declared epoch passes.
                        "%_buildtime 1765972800".into(),
                    ],
                )
                .unwrap(),
        );
        let built = plan(&leap).unwrap();
        assert!(backend.validate_init(&leap).is_ok());
        let macros = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .map(|file| file.contents.clone())
            .unwrap_or_default();
        assert!(
            macros.contains("%build_mtime_policy clamp_to_source_date_epoch"),
            "canonical policy not staged:\n{macros}"
        );
        // A recipe clamp_to_buildtime wins at parse over the
        // staged profile value but clamps to the same
        // BUILDTIME = epoch threshold, so it passes; a
        // recipe boolean in the other true spelling too.
        let (dir2, request2) = plan_fixture(
            "%global build_mtime_policy clamp_to_buildtime\n\
             %global use_source_date_epoch_as_buildtime 1\n\
             Name: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch2 = request2.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch2).is_ok());
        assert!(backend.validate_init(&epoch2).is_ok());
        let _ = std::fs::remove_dir_all(dir2);
        // Overrides refuse naming the macro, at plan and init.
        for macros_setting in [
            "%want_reproducible_builds 0",
            "%_buildhost otherhost",
            "%undefine clamp_mtime_to_source_date_epoch",
            "%build_mtime_policy none",
            // rpm boolean grammar: true/on read as false.
            "%use_source_date_epoch_as_buildtime true",
            "%source_date_epoch_from_changelog N",
            // A manual buildtime override inconsistent with
            // the declared epoch breaks the BUILDTIME stamp
            // and the clamp_to_buildtime equivalence.
            "%_buildtime 1700000000",
            // Leading-zero epoch text is not canonical decimal:
            // rpm base-0 parsing would read it as octal.
            "%_buildtime 01765972800",
            "%undefine _buildtime",
        ] {
            let bad = epoch.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("macros", vec![macros_setting.into()])
                    .unwrap(),
            );
            let error = plan(&bad).unwrap_err();
            assert!(
                error.to_string().contains("reproducible profile macro"),
                "{macros_setting}: {error}"
            );
            assert!(backend.validate_init(&bad).is_err(), "{macros_setting}");
        }
        // Caller defines override the same way.
        let bad = epoch
            .clone()
            .with_defines(vec!["_buildhost otherhost".into()])
            .unwrap();
        assert!(plan(&bad).is_err());
        // -march=native optflags refuse under the profile.
        let bad = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("optflags", vec!["x86_64 -O2 -march=native".into()])
                .unwrap(),
        );
        let error = plan(&bad).unwrap_err();
        assert!(error.to_string().contains("-march=native"), "{error}");
        let _ = std::fs::remove_dir_all(dir);

        // Recipe definitions of profile macros judge too.
        for spec in [
            "%global _buildhost otherhost\nName: demo\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\n%undefine want_reproducible_builds\n",
            "%{define:_buildhost otherhost}\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global build_mtime_policy none\nName: demo\nVersion: 1\nRelease: 1\n",
            // rpm reads 08 as false (base-0 octal parse
            // leaves a trailing 8), so the recipe value
            // would win at parse and stamp wall-clock
            // build time into a reproducible build.
            "%global use_source_date_epoch_as_buildtime 08\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global _buildtime 1700000000\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global source_date_epoch 01765972800\nName: demo\nVersion: 1\nRelease: 1\n",
            "Name: demo\nVersion: 1\nRelease: 1\n%undefine _buildtime\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let error = plan(&epoch).unwrap_err();
            assert!(
                error.to_string().contains("reproducible profile macro"),
                "{spec}: {error}"
            );
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        // A recipe definition agreeing with the profile passes.
        let (dir, request) =
            plan_fixture("%global _buildhost reproducible\nName: demo\nVersion: 1\nRelease: 1\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // Native optflags refuse from every source: the
        // distro optflags setting and recipe definitions
        // alike, for each native spelling, at plan and init.
        for flag in ["-march=native", "-mtune=native", "-mcpu=native"] {
            let (dir, request) =
                plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let bad = epoch.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("optflags", vec![format!("x86_64 -O2 {flag}")])
                    .unwrap(),
            );
            let error = plan(&bad).unwrap_err();
            assert!(error.to_string().contains(flag), "{flag}: {error}");
            assert!(backend.validate_init(&bad).is_err(), "{flag}");
            let _ = std::fs::remove_dir_all(dir);

            let spec = format!("%global optflags -O2 {flag}\nName: demo\nVersion: 1\nRelease: 1\n");
            let (dir, request) = plan_fixture(&spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let error = plan(&epoch).unwrap_err();
            assert!(
                error.to_string().contains("optflags") && error.to_string().contains(flag),
                "{spec}: {error}"
            );
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        // A continued recipe optflags definition judges as
        // one definition, and a non-native recipe optflags
        // definition passes.
        let (dir, request) = plan_fixture(
            "%global optflags -O2 \\\n    -march=native\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch).is_err());
        assert!(backend.validate_init(&epoch).is_err());
        let _ = std::fs::remove_dir_all(dir);
        let (dir, request) = plan_fixture(
            "%global optflags -O2 -march=x86-64-v3\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // Indirect native optflags refuse from every source:
        // a native flag defined under any macro name and
        // expanded into optflags cannot smuggle the host CPU
        // baseline past the literal optflags check, at plan
        // and init. The definition itself refuses naming the
        // macro and flag, continued distro definitions judge
        // joined, and a comment carrying the flag text is not
        // a definition.
        let (dir, request) = plan_fixture(
            "%global myflags -march=native\n%global optflags %{myflags}\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let error = plan(&epoch).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=native"),
            "{error}"
        );
        assert!(backend.validate_init(&epoch).is_err());
        let _ = std::fs::remove_dir_all(dir);
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        for macros_setting in [
            vec!["%myflags -march=native".to_owned()],
            vec!["%myflags -O2 \\".to_owned(), "-march=native".to_owned()],
        ] {
            let bad = epoch.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("macros", macros_setting)
                    .unwrap()
                    .with_setting("optflags", vec!["x86_64 -O2 %{myflags}".into()])
                    .unwrap(),
            );
            let error = plan(&bad).unwrap_err();
            assert!(
                error.to_string().contains("myflags")
                    && error.to_string().contains("-march=native"),
                "{error}"
            );
            assert!(backend.validate_init(&bad).is_err());
        }
        let bad = epoch
            .clone()
            .with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("optflags", vec!["x86_64 -O2 %{myflags}".into()])
                    .unwrap(),
            )
            .with_defines(vec!["myflags -march=native".into()])
            .unwrap();
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=native"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        // Legitimate expansions pin: a recipe optflags
        // self-reference appending a fixed baseline, the
        // stock distro optflags LTO reference, and a distro
        // comment naming the flag all pass plan and init.
        let good = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec!["# -march=native is not used".into()])
                .unwrap()
                .with_setting(
                    "optflags",
                    vec!["x86_64 -O2 -march=x86-64-v3 %{?_lto_cflags}".into()],
                )
                .unwrap(),
        );
        assert!(plan(&good).is_ok());
        assert!(backend.validate_init(&good).is_ok());
        let _ = std::fs::remove_dir_all(dir);
        let (dir, request) = plan_fixture(
            "%global optflags %{optflags} -march=x86-64-v3\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch).is_ok());
        assert!(backend.validate_init(&epoch).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // A standalone comment or %dnl line does not continue
        // in rpm, whatever it ends with: a trailing backslash
        // there must not swallow the next definition into the
        // comment logical line. The swallowed native define
        // and profile override both judge at plan and init.
        for prefix in ["# comment \\\n", "%dnl comment \\\n"] {
            for (spec, needle) in [
                (
                    format!(
                        "{prefix}%global myflags -march=native\n%global optflags %{{myflags}}\nName: demo\nVersion: 1\nRelease: 1\n"
                    ),
                    "myflags",
                ),
                (
                    format!(
                        "{prefix}%global _buildhost otherhost\nName: demo\nVersion: 1\nRelease: 1\n"
                    ),
                    "_buildhost",
                ),
            ] {
                let (dir, request) = plan_fixture(&spec);
                let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
                let error = plan(&epoch).unwrap_err();
                assert!(error.to_string().contains(needle), "{spec}: {error}");
                assert!(backend.validate_init(&epoch).is_err(), "{spec}");
                let _ = std::fs::remove_dir_all(dir);
            }
        }

        // A recipe definition ending in a double backslash
        // or a backslash plus trailing space does not
        // continue in rpm: the next line is its own
        // definition and judges on its own, so a profile
        // override or native define after either shape
        // refuses at plan and init instead of being
        // swallowed into the first definition. An odd
        // trailing backslash count at exact end of line
        // still continues and judges joined.
        for prefix in ["%global foo bar \\\\\n", "%global foo bar \\ \n"] {
            for (spec, needle) in [
                (
                    format!(
                        "{prefix}%global _buildhost otherhost\nName: demo\nVersion: 1\nRelease: 1\n"
                    ),
                    "_buildhost",
                ),
                (
                    format!(
                        "{prefix}%global myflags -march=native\n%global optflags %{{myflags}}\nName: demo\nVersion: 1\nRelease: 1\n"
                    ),
                    "myflags",
                ),
            ] {
                let (dir, request) = plan_fixture(&spec);
                let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
                let error = plan(&epoch).unwrap_err();
                assert!(error.to_string().contains(needle), "{spec}: {error}");
                assert!(backend.validate_init(&epoch).is_err(), "{spec}");
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        let (dir, request) = plan_fixture(
            "%global optflags -O2 \\\\\\\n    -march=native\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch).is_err());
        assert!(backend.validate_init(&epoch).is_err());
        let _ = std::fs::remove_dir_all(dir);

        // A composed native flag (`-march=%{cpu}` with
        // `cpu` defined `native`) carries no literal native
        // flag in any walked definition, so an expansion-
        // valued CPU flag fails closed naming the macro, for
        // each CPU-flag spelling and from every source:
        // recipe definitions (indirect and optflags itself),
        // distro macros, the distro optflags setting, and
        // caller defines, at plan and init.
        for flag in ["-march", "-mtune", "-mcpu"] {
            let spec = format!(
                "%global cpu native\n%global myflags {flag}=%{{cpu}}\n%global optflags %{{myflags}}\nName: demo\nVersion: 1\nRelease: 1\n"
            );
            let (dir, request) = plan_fixture(&spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let error = plan(&epoch).unwrap_err();
            assert!(
                error.to_string().contains("myflags")
                    && error.to_string().contains(&format!("{flag}=%{{cpu}}")),
                "{spec}: {error}"
            );
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        let (dir, request) = plan_fixture(
            "%global cpu native\n%global optflags -march=%{cpu}\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let error = plan(&epoch).unwrap_err();
        assert!(
            error.to_string().contains("optflags") && error.to_string().contains("-march=%{cpu}"),
            "{error}"
        );
        assert!(backend.validate_init(&epoch).is_err());
        let _ = std::fs::remove_dir_all(dir);
        // The braced spelling judges the same, outer brace
        // stripped without eating the expansion's own.
        let (dir, request) =
            plan_fixture("%{global:myflags -march=%{cpu}}\nName: demo\nVersion: 1\nRelease: 1\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let error = plan(&epoch).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=%{cpu}"),
            "{error}"
        );
        assert!(backend.validate_init(&epoch).is_err());
        let _ = std::fs::remove_dir_all(dir);
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let bad = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting(
                    "macros",
                    vec![
                        "%cpu native".to_owned(),
                        "%myflags -march=%{cpu}".to_owned(),
                    ],
                )
                .unwrap()
                .with_setting("optflags", vec!["x86_64 -O2 %{myflags}".into()])
                .unwrap(),
        );
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=%{cpu}"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        let bad = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec!["%cpu native".into()])
                .unwrap()
                .with_setting("optflags", vec!["x86_64 -march=%{cpu}".into()])
                .unwrap(),
        );
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("optflags") && error.to_string().contains("-march=%{cpu}"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        let bad = epoch
            .clone()
            .with_defines(vec!["cpu native".into(), "myflags -march=%{cpu}".into()])
            .unwrap();
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=%{cpu}"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        let _ = std::fs::remove_dir_all(dir);

        // The unbraced spelling of the same composed flag
        // (`-march=%cpu`) is the same expansion rpm reads,
        // so it refuses from every source too: recipe
        // definitions (indirect and optflags itself),
        // distro macros, the distro optflags setting, and
        // caller defines, at plan and init. Shell and
        // expression expansions refuse the same way.
        for flag in ["-march", "-mtune", "-mcpu"] {
            let spec = format!(
                "%global cpu native\n%global myflags {flag}=%cpu\n%global optflags %{{myflags}}\nName: demo\nVersion: 1\nRelease: 1\n"
            );
            let (dir, request) = plan_fixture(&spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let error = plan(&epoch).unwrap_err();
            assert!(
                error.to_string().contains("myflags")
                    && error.to_string().contains(&format!("{flag}=%cpu")),
                "{spec}: {error}"
            );
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        let (dir, request) = plan_fixture(
            "%global cpu native\n%global optflags -march=%cpu\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let error = plan(&epoch).unwrap_err();
        assert!(
            error.to_string().contains("optflags") && error.to_string().contains("-march=%cpu"),
            "{error}"
        );
        assert!(backend.validate_init(&epoch).is_err());
        let _ = std::fs::remove_dir_all(dir);
        for spec in [
            "%global myflags -march=%(echo native)\n%global optflags %{myflags}\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global myflags -march=%[\"native\"]\n%global optflags %{myflags}\nName: demo\nVersion: 1\nRelease: 1\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            assert!(plan(&epoch).is_err(), "{spec}");
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let bad = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting(
                    "macros",
                    vec!["%cpu native".to_owned(), "%myflags -march=%cpu".to_owned()],
                )
                .unwrap()
                .with_setting("optflags", vec!["x86_64 -O2 %{myflags}".into()])
                .unwrap(),
        );
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=%cpu"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        let bad = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec!["%cpu native".into()])
                .unwrap()
                .with_setting("optflags", vec!["x86_64 -march=%cpu".into()])
                .unwrap(),
        );
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("optflags") && error.to_string().contains("-march=%cpu"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        let bad = epoch
            .clone()
            .with_defines(vec!["cpu native".into(), "myflags -march=%cpu".into()])
            .unwrap();
        let error = plan(&bad).unwrap_err();
        assert!(
            error.to_string().contains("myflags") && error.to_string().contains("-march=%cpu"),
            "{error}"
        );
        assert!(backend.validate_init(&bad).is_err());
        let _ = std::fs::remove_dir_all(dir);

        // Automatic-threaded recipe payload definitions
        // refuse naming the macro (T0 picks the host CPU
        // count, and a spec %global wins at parse so it
        // cannot be stripped in rpmmacros); a fixed thread
        // count is a deterministic input and passes, as do
        // unthreaded definitions.
        for spec in [
            "%global _binary_payload w19T0.zstdio\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global _source_payload w6T0.xzdio\nName: demo\nVersion: 1\nRelease: 1\n",
            "%{global:_binary_payload w19T0.zstdio}\nName: demo\nVersion: 1\nRelease: 1\n",
            "%undefine _binary_payload\nName: demo\nVersion: 1\nRelease: 1\n",
            "%undefine _source_payload\nName: demo\nVersion: 1\nRelease: 1\n",
            "%undefine optflags\nName: demo\nVersion: 1\nRelease: 1\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let error = plan(&epoch).unwrap_err();
            assert!(
                error.to_string().contains("_binary_payload")
                    || error.to_string().contains("_source_payload")
                    || error.to_string().contains("optflags"),
                "{spec}: {error}"
            );
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        for spec in [
            "%global _binary_payload w19.zstdio\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global _binary_payload w19T4.zstdio\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global _source_payload w6T4.xzdio\nName: demo\nVersion: 1\nRelease: 1\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            assert!(plan(&epoch).is_ok(), "{spec}");
            assert!(backend.validate_init(&epoch).is_ok(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }

        // A source_date_epoch macro definition beside the
        // declared epoch env judges by source: consistent
        // definitions pass and the declared epoch pins in
        // the staged macros; inconsistent, non-numeric, or
        // undefined definitions refuse naming the macro at
        // plan and init.
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let built = plan(&epoch).unwrap();
        let macros = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .map(|file| file.contents.clone())
            .unwrap_or_default();
        let args = format!(
            "{:?}",
            built
                .build_steps()
                .iter()
                .find(|step| step.id == "rpmbuild")
                .unwrap()
                .command
                .args()
        );
        assert!(
            macros.contains("%source_date_epoch 1765972800")
                || args.contains("source_date_epoch 1765972800"),
            "declared epoch not pinned:\n{macros}\nargs: {args}"
        );
        for macros_setting in [
            "%source_date_epoch 1765972800",
            "%_source_payload w6T4.xzdio",
        ] {
            let good = epoch.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("macros", vec![macros_setting.into()])
                    .unwrap(),
            );
            assert!(plan(&good).is_ok(), "{macros_setting}");
            assert!(backend.validate_init(&good).is_ok(), "{macros_setting}");
        }
        let good = epoch
            .clone()
            .with_defines(vec!["source_date_epoch 1765972800".into()])
            .unwrap();
        assert!(plan(&good).is_ok());
        for macros_setting in [
            "%source_date_epoch 1111111111",
            "%source_date_epoch notanepoch",
            "%undefine source_date_epoch",
            "%undefine _binary_payload",
            "%source_date_epoch \\",
            "%_binary_payload \\",
        ] {
            let bad = epoch.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting(
                        "macros",
                        if macros_setting.ends_with('\\') {
                            vec![macros_setting.into(), "1765972800".into()]
                        } else {
                            vec![macros_setting.into()]
                        },
                    )
                    .unwrap(),
            );
            let error = plan(&bad).unwrap_err();
            assert!(
                error.to_string().contains("source_date_epoch")
                    || error.to_string().contains("_binary_payload"),
                "{macros_setting}: {error}"
            );
            assert!(backend.validate_init(&bad).is_err(), "{macros_setting}");
        }
        let bad = epoch
            .clone()
            .with_defines(vec!["source_date_epoch 1111111111".into()])
            .unwrap();
        let error = plan(&bad).unwrap_err();
        assert!(error.to_string().contains("source_date_epoch"), "{error}");
        assert!(backend.validate_init(&bad).is_err());
        let _ = std::fs::remove_dir_all(dir);
        for spec in [
            "%global source_date_epoch 1111111111\nName: demo\nVersion: 1\nRelease: 1\n",
            "%global source_date_epoch %{epoch}\nName: demo\nVersion: 1\nRelease: 1\n",
            "%undefine source_date_epoch\nName: demo\nVersion: 1\nRelease: 1\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            let error = plan(&epoch).unwrap_err();
            assert!(
                error.to_string().contains("source_date_epoch"),
                "{spec}: {error}"
            );
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
        let (dir, request) = plan_fixture(
            "%global source_date_epoch 1765972800\nName: demo\nVersion: 1\nRelease: 1\n",
        );
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        assert!(plan(&epoch).is_ok());
        assert!(backend.validate_init(&epoch).is_ok());
        let _ = std::fs::remove_dir_all(dir);

        // A distro/caller optflags macro refuses in the
        // staging guard (platform reload), native or not,
        // and a caller threaded payload pins like a distro
        // one.
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
        let bad = epoch.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec!["%optflags -O2 -march=native".into()])
                .unwrap(),
        );
        assert!(plan(&bad).is_err());
        assert!(backend.validate_init(&bad).is_err());
        let bad = epoch
            .clone()
            .with_defines(vec!["optflags -O2 -march=native".into()])
            .unwrap();
        assert!(plan(&bad).is_err());
        assert!(backend.validate_init(&bad).is_err());
        let good = epoch
            .clone()
            .with_defines(vec!["_source_payload w6T4.xzdio".into()])
            .unwrap();
        let built = plan(&good).unwrap();
        let macros = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with(".rpmmacros"))
            .map(|file| file.contents.clone())
            .unwrap_or_default();
        assert!(
            macros.contains("%_source_payload w6.xzdio"),
            "caller payload thread flag not stripped:\n{macros}"
        );
        let _ = std::fs::remove_dir_all(dir);
        // The %define and braced spellings judge like %global.
        for spec in [
            "%define optflags -O2 -mtune=native\nName: demo\nVersion: 1\nRelease: 1\n",
            "%{define:_source_payload w6T0.xzdio}\nName: demo\nVersion: 1\nRelease: 1\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let epoch = request.with_source_date_epoch(1_765_972_800).unwrap();
            assert!(plan(&epoch).is_err(), "{spec}");
            assert!(backend.validate_init(&epoch).is_err(), "{spec}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn distro_settings_applied_or_refused() {
        use buildcrab_core::contract::DistroConfig;
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let backend = RpmBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        // Unknown and solver-side keys are refused naming the key.
        for key in ["prefer", "substitute", "nonsense"] {
            let bad = request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting(key, vec!["gcc".into()])
                    .unwrap(),
            );
            let error = plan(&bad).unwrap_err();
            assert!(error.to_string().contains(key), "{key}: {error}");
        }
        // A release setting with extra values is refused; a
        // single value is applied as the release macro when the
        // request carries no release.
        let bad = request.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("release", vec!["2".into(), "3".into()])
                .unwrap(),
        );
        assert!(plan(&bad).is_err());
        let good = request.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("release", vec!["2".into()])
                .unwrap(),
        );
        let built = plan(&good).unwrap();
        assert!(
            built
                .config_files()
                .iter()
                .any(|file| file.path.ends_with(".rpmmacros")
                    && file.contents.contains("%release 2")),
            "{:?}",
            built.config_files()
        );
        // A release template without the scheduler-substituted
        // concrete release refuses naming the template.
        let template = request.clone().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("release", vec!["1.<CI_CNT>".into()])
                .unwrap(),
        );
        assert!(plan(&template).is_err());
        // Empty macros are refused, not dropped.
        let bad = request.with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting("macros", vec![])
                .unwrap(),
        );
        assert!(plan(&bad).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn modulemd_and_baselibs_shapes_pass_init() {
        // The modulemd stamp and baselibs generation
        // build on every tuple.
        use buildcrab_core::contract::DistroConfig;
        let backend = RpmBackend::new();
        let spec = "Name: demo
Version: 1
Release: 1
Summary: demo
License: MIT
";
        let (dir, base) = plan_fixture(spec);
        // Baselibs generation is the stock x86_64-to-i586
        // shape; the config rides beside every tuple.
        std::fs::write(
            dir.join("baselibs.conf"),
            "arch x86_64 targets i586:32bit
demo
",
        )
        .unwrap();
        for distro in [
            DistroConfig::new("openSUSE:Factory").unwrap(),
            DistroConfig::new("openSUSE:Leap")
                .unwrap()
                .with_release("16.0")
                .unwrap(),
            DistroConfig::new("example").unwrap(),
        ] {
            for arch in ["x86_64", "aarch64", "riscv64"] {
                std::fs::write(
                    dir.join("_modulemd.yaml"),
                    format!(
                        "document: modulemd
version: 2
data:
  name: demo
  stream: stable
  version: 1
  context: abc
  arch: {arch}
  summary: Demo
  license:
    module: [MIT]
  components:
    rpms:
      demo:
        rationale: demo
"
                    ),
                )
                .unwrap();
                let request = base
                    .clone()
                    .with_arch(arch)
                    .unwrap()
                    .with_distro(distro.clone())
                    .with_baselibs_internal(true);
                assert!(backend.validate_init(&request).is_ok(), "{distro:?} {arch}");
                assert!(backend.declare(&request).is_ok(), "{distro:?} {arch}");
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_init_refuses_unhonourable_values() {
        // Advertised fields and distro-setting keys whose
        // values cannot be honoured refuse at init, before an
        // adapter touches the build root: `--clean` must not
        // delete an unmarked root and only then refuse in
        // `plan`. The plan re-checks through the same code.
        use buildcrab_core::contract::DistroConfig;
        let backend = RpmBackend::new();
        let base = request();
        assert!(backend.validate_init(&base).is_ok());
        let distro = |key: &str, values: Vec<String>| {
            base.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting(key, values)
                    .unwrap(),
            )
        };
        let cases: Vec<(&str, BuildRequest)> = vec![
            ("macros empty", distro("macros", vec![])),
            ("macros blank", distro("macros", vec!["  ".into()])),
            (
                "optflags wrong arch",
                distro("optflags", vec!["aarch64 -O2".into()]),
            ),
            (
                "optflags no flags",
                distro("optflags", vec!["x86_64".into()]),
            ),
            (
                "optflags two values",
                distro("optflags", vec!["x86_64 -O2".into(), "x86_64 -O3".into()]),
            ),
            (
                "release template alone",
                distro("release", vec!["1.<CI_CNT>".into()]),
            ),
            (
                "release two values",
                distro("release", vec!["2".into(), "3".into()]),
            ),
            (
                "release conflict",
                base.clone().with_release("9").unwrap().with_distro(
                    DistroConfig::new("example")
                        .unwrap()
                        .with_setting("release", vec!["2".into()])
                        .unwrap(),
                ),
            ),
            ("unknown setting", distro("nonsense", vec!["gcc".into()])),
            (
                "define invalid name",
                base.clone()
                    .with_defines(vec!["9bad value".into()])
                    .unwrap(),
            ),
            (
                "feature both ways",
                base.clone()
                    .with_with_features(vec!["foo".into()])
                    .unwrap()
                    .with_without_features(vec!["foo".into()])
                    .unwrap(),
            ),
            (
                "release not canonical",
                base.clone().with_release("a b").unwrap(),
            ),
            (
                "vcs trailing continuation",
                base.clone().with_metadata(
                    buildcrab_core::contract::BuildMetadata::default()
                        .with_vcs("https://example.com/repo\\")
                        .unwrap(),
                ),
            ),
            (
                "disturl trailing continuation",
                base.clone().with_metadata(
                    buildcrab_core::contract::BuildMetadata::default()
                        .with_disturl("https://example.com/foo\\")
                        .unwrap(),
                ),
            ),
            (
                "changelog no heading",
                base.clone().with_changelog("hello").unwrap(),
            ),
            (
                "changelog unescaped percent",
                base.clone()
                    .with_changelog("* Mon Dec  1 2025 a@example.com\n- 100% done\n")
                    .unwrap(),
            ),
        ];
        for (name, request) in cases {
            assert!(
                backend.validate_init(&request).is_err(),
                "{name}: validate_init accepted an unhonourable value"
            );
        }
        // Honourable values pass init.
        for request in [
            distro("macros", vec!["%vendor example".into()]),
            distro("optflags", vec!["x86_64 -O2".into()]),
            distro("release", vec!["2".into()]),
            base.clone()
                .with_defines(vec!["flavor plain".into()])
                .unwrap()
                .with_with_features(vec!["foo".into()])
                .unwrap()
                .with_release("6.1")
                .unwrap()
                .with_changelog("* Mon Dec  1 2025 a@example.com\n- fix thing\n")
                .unwrap()
                .with_metadata(
                    buildcrab_core::contract::BuildMetadata::default()
                        .with_vcs("https://example.com/repo")
                        .unwrap(),
                ),
        ] {
            assert!(backend.validate_init(&request).is_ok(), "{request:?}");
        }
    }

    #[test]
    fn metadata_macros_win_over_caller_defines() {
        // disturl/vcs stamps are defined after distro macros
        // and caller defines, so a conflicting --define cannot
        // silently replace the honoured metadata macro while
        // .buildenv renders the stamp.
        let request = request()
            .with_defines(vec![
                "disturl https://example.com/overridden".into(),
                "vcs https://example.com/overridden".into(),
            ])
            .unwrap()
            .with_metadata(
                buildcrab_core::contract::BuildMetadata::default()
                    .with_disturl("https://example.com/stamp")
                    .unwrap()
                    .with_vcs("https://example.com/stamp-repo")
                    .unwrap(),
            );
        let mut config = RpmConfig::default();
        apply_request_values(&mut config, &request).unwrap();
        let rendered = config.macros().render_rpmmacros();
        for stamp in [
            "%disturl https://example.com/stamp",
            "%vcs https://example.com/stamp-repo",
        ] {
            let stamp_at = rendered.rfind(stamp).unwrap();
            let overridden_at = rendered.rfind("overridden").unwrap();
            assert!(
                stamp_at > overridden_at,
                "{stamp} does not win in:\n{rendered}"
            );
        }
    }

    #[test]
    fn macro_family_inputs_judge_layers_and_skips() {
        use buildcrab_core::contract::DistroConfig;
        let mut config = RpmConfig::default();
        config
            .macros_mut()
            .define("pythons", "python311 python313")
            .unwrap();
        config
            .macros_mut()
            .define("primary_python", "python313")
            .unwrap();
        config.macros_mut().define("skip_python311", "1").unwrap();
        let inputs = macro_family_inputs(&request(), &config).unwrap();
        assert_eq!(
            inputs.pythons(),
            Some(["python311".to_owned(), "python313".to_owned()].as_slice())
        );
        assert_eq!(inputs.primary_python(), Some("python313"));
        assert_eq!(inputs.skipped_flavors(), ["python311"]);
        // A bare caller define clears the flavor slot it
        // overrides instead of retaining the lower layer.
        let bare = request().with_defines(vec!["pythons".into()]).unwrap();
        assert_eq!(macro_family_inputs(&bare, &config).unwrap().pythons(), None);
        // A continued distro definition likewise drops
        // the slot, and a distro undefine accounts for a
        // skip name without excluding the flavor.
        let continued = request().with_distro(
            DistroConfig::new("example")
                .unwrap()
                .with_setting(
                    "macros",
                    vec![
                        "%pythons python311 \\".into(),
                        "python313".into(),
                        "%undefine skip_python311".into(),
                    ],
                )
                .unwrap(),
        );
        let inputs = macro_family_inputs(&continued, &config).unwrap();
        assert_eq!(inputs.pythons(), None);
        assert!(inputs.skipped_flavors().is_empty());
        assert!(
            inputs
                .accounted_skip_names()
                .iter()
                .any(|name| name == "skip_python311")
        );
        // A caller skip define excludes its flavor beside
        // the config skip.
        let caller_skip = request()
            .with_defines(vec!["skip_python313 1".into()])
            .unwrap();
        assert_eq!(
            macro_family_inputs(&caller_skip, &config)
                .unwrap()
                .skipped_flavors(),
            ["python311", "python313"]
        );
    }

    #[test]
    fn metadata_stamps_rendered_and_package_substituted() {
        use buildcrab_core::contract::BuildMetadata;
        let (dir, request) = plan_fixture(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n%define obs_package @OBS_PACKAGE@\n",
        );
        let backend = RpmBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        // The token without a package stamp refuses, as stock
        // substitutedeps dies on it.
        let error = plan(&request).unwrap_err();
        assert!(error.to_string().contains("OBS_PACKAGE"), "{error}");
        assert!(backend.declare(&request).is_err());
        let metadata = BuildMetadata::default()
            .with_package("demo-obs")
            .unwrap()
            .with_disturl("obs://example.invalid/demo")
            .unwrap()
            .with_incarnation(3)
            .with_buildtime(1_700_000_000)
            .with_host_arch("x86_64")
            .unwrap();
        let stamped = request.clone().with_metadata(metadata);
        assert!(backend.declare(&stamped).is_ok());
        let built = plan(&stamped).unwrap();
        let buildenv = built
            .config_files()
            .iter()
            .find(|file| file.path == Path::new(".buildenv"))
            .expect("metadata stamps render .buildenv");
        assert!(
            buildenv.contents.contains("BUILD_INCARNATION=3\n"),
            "{}",
            buildenv.contents
        );
        assert!(
            buildenv
                .contents
                .contains("BUILD_DISTURL='obs://example.invalid/demo'\n"),
            "{}",
            buildenv.contents
        );
        assert!(
            buildenv.contents.contains("BUILD_BUILDTIME=1700000000\n"),
            "{}",
            buildenv.contents
        );
        let recipe = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("SPECS/demo.spec"))
            .expect("substituted recipe is a config file");
        assert!(recipe.contents.contains("demo-obs"), "{}", recipe.contents);
        assert!(
            !recipe.contents.contains("@OBS_PACKAGE@"),
            "{}",
            recipe.contents
        );
        // A host arch differing from the target is a cross
        // build, not claimed; it refuses naming the field.
        let cross = request.with_metadata(
            BuildMetadata::default()
                .with_package("demo-obs")
                .unwrap()
                .with_host_arch("aarch64")
                .unwrap(),
        );
        let error = plan(&cross).unwrap_err();
        assert!(error.to_string().contains("host_arch"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn release_stamp_rewrites_spec_release_and_artifacts() {
        // Stock obs-build stamps the scheduler release onto
        // the build: a spec carrying Release: 1 built with
        // --release 6.1 produces -6.1 packages. Defining the
        // %release macro alone does not move the Release tag,
        // so the staged spec and the expected artifact names
        // must carry the stamped release.
        let (dir, request) = plan_fixture(
            "Name:           demo\nVersion:        1\nRelease:        1\nSource0:        demo.tar.gz\n",
        );
        let backend = RpmBackend::new();
        let stamped = request.with_release("6.1").unwrap();
        let built = backend
            .plan(&PlanContext::new(&stamped, ExecutionMode::EngineRoot))
            .unwrap();
        let recipe = built
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("SPECS/demo.spec"))
            .expect("release-stamped recipe is a config file");
        // Byte parity with stock staging: the aligned
        // Release line keeps its alignment, only the value
        // token changes.
        assert!(
            recipe.contents.contains("Release:        6.1\n"),
            "{}",
            recipe.contents
        );
        let specs = format!("{:?}", built.artifact_specs());
        assert!(specs.contains("demo-1-6.1"), "{specs}");
        assert!(!specs.contains("demo-1-1."), "{specs}");
        // A macro-bearing Release is not a literal line to
        // stamp; it refuses instead of guessing.
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1%{?dist}\nSource0: demo.tar.gz\n",
        )
        .unwrap();
        assert!(
            backend
                .plan(&PlanContext::new(&stamped, ExecutionMode::EngineRoot))
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stamp_release_preamble_ends_at_every_model_section() {
        // Section classification is the shared model's,
        // exact and case-insensitive: every section kind
        // ends the preamble, including the scriptlet and
        // sepolicy forms a local list can miss, and a
        // glued trigger-family name is no section.
        for section in [
            "%preuntrans",
            "%postuntrans",
            "%sepolicy",
            "%Package",
            "%PREP",
            "%triggerin",
        ] {
            let source = format!("Name: demo\nRelease: 1\n{section}\nbody\n");
            let stamped =
                stamp_release(&source, "6.1").unwrap_or_else(|error| panic!("{section}: {error}"));
            assert!(stamped.contains("Release: 6.1\n"), "{section}: {stamped}");
        }
        let source = "Name: demo\nRelease: 1\n%triggerfoo\nbody\n";
        assert!(stamp_release(source, "6.1").is_err());
    }

    #[test]
    fn preamble_macros_stamp_and_debuginfo_keeps_spec_bytes() {
        use buildcrab_core::contract::DistroConfig;
        let backend = RpmBackend::new();
        // %define/%global/%bcond and conditional macro blocks
        // before Release: are common preamble shapes; stamping
        // the scheduler release must not refuse them.
        for prefix in [
            "%define foo bar\n",
            "%global foo bar\n",
            "%bcond_with docs\n",
            "%bcond_without docs\n",
            "%bcond tests 1\n",
            "%bcond tests 0\n",
            "%if \"a\" == \"a\"\n%define foo bar\n%endif\n",
        ] {
            let (dir, request) = plan_fixture(&format!(
                "{prefix}Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n"
            ));
            let stamped = request.with_release("6.1").unwrap();
            let built = backend
                .plan(&PlanContext::new(&stamped, ExecutionMode::EngineRoot))
                .unwrap_or_else(|error| panic!("{prefix}: {error}"));
            let recipe = built
                .config_files()
                .iter()
                .find(|file| file.path.ends_with("SPECS/demo.spec"))
                .expect("stamped recipe");
            assert!(
                recipe.contents.contains("Release: 6.1\n"),
                "{}",
                recipe.contents
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // Debuginfo never rewrites the staged spec: stock
        // staging is byte-identical apart from the Release
        // stamp, and the insertion macros carry the debug
        // package declaration. An unstamped debuginfo plan
        // stages the original recipe, no config-file copy.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n  %description\ndemo\n%files\n/usr/bin/demo\n",
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n%build\nmake\n%files\n/usr/bin/demo\n",
        ] {
            let (dir, request) = plan_fixture(spec);
            let request = request
                .with_required_capabilities(vec!["debuginfo".to_owned()])
                .unwrap();
            let built = backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap();
            assert!(
                built
                    .config_files()
                    .iter()
                    .all(|file| !file.path.ends_with("SPECS/demo.spec")),
                "{:?}",
                built.config_files()
            );
            assert!(
                built.config_files().iter().any(|file| {
                    file.path.ends_with(".rpmmacros") && file.contents.contains("%debug_package")
                }),
                "{:?}",
                built.config_files()
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // rpmlint.log is a declared output, so the step always
        // writes it (failing on absence) and the spec requires it.
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let built = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let lint = built
            .artifact_specs()
            .iter()
            .find(|spec| spec.kind() == "rpmlint")
            .expect("rpmlint spec");
        assert!(lint.required(), "rpmlint.log must be required: {lint:?}");
        let rpmlint = built
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmlint")
            .unwrap();
        // The lint step is typed rpmcrab argv, never a shell
        // script and never an rpmlint binary path: rpmcrab
        // is the preferred validator, and the capture writes
        // the declared rpmlint.log artifact.
        assert_eq!(rpmlint.command.program(), "/usr/bin/rpmcrab");
        let args: Vec<String> = rpmlint
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        assert_eq!(args.first().map(String::as_str), Some("--info"), "{args:?}");
        assert!(
            args.iter().all(|arg| !arg.contains("rpmlint")),
            "no rpmlint path in argv: {args:?}"
        );
        assert!(
            rpmlint.command.args().iter().any(|arg| arg.has_root_path()),
            "package paths travel root-relative: {args:?}"
        );
        // The declared log publishes through the executor
        // capture at the artifact path, framed for the build
        // log, with the absent-rpmcrab note as the only
        // fallback step, never this step invoking rpmlint.
        let capture = rpmlint.output_capture.as_ref().expect("log capture");
        assert_eq!(capture.path().as_str(), "/OTHER/rpmlint.log");
        assert_eq!(
            capture.header(),
            Some("\nRPMLINT report:\n===============\n")
        );
        assert_eq!(
            capture.missing_program_note(),
            Some("rpmcrab not installed in build root; skipping rpmcrab\n")
        );
        // A buildconfig Release template is honoured against
        // the scheduler-substituted concrete release, and
        // refuses clearly without one or on mismatch.
        let templated = |release: Option<&str>| {
            let request = request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("release", vec!["<CI_CNT>.<B_CNT>".into()])
                    .unwrap(),
            );
            match release {
                Some(release) => request.with_release(release).unwrap(),
                None => request,
            }
        };
        assert!(
            backend
                .plan(&PlanContext::new(
                    &templated(Some("3.2")),
                    ExecutionMode::EngineRoot
                ))
                .is_ok()
        );
        // The Leap spec: qualifier form matches the
        // scheduler release substituted from that part.
        let leap_templated = request
            .clone()
            .with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting(
                        "release",
                        vec!["<CI_CNT>.<B_CNT> spec:lp160.<CI_CNT>.<B_CNT>".into()],
                    )
                    .unwrap(),
            )
            .with_release("lp160.4.1")
            .unwrap();
        assert!(
            backend
                .plan(&PlanContext::new(
                    &leap_templated,
                    ExecutionMode::EngineRoot
                ))
                .is_ok()
        );
        // A concrete spec: pair selects the spec: value
        // before the template test: the matching request
        // release is honoured, and with no request release
        // the selected concrete value stamps.
        let concrete_pair = |release: Option<&str>| {
            let request = request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("release", vec!["1 spec:lp160.1".into()])
                    .unwrap(),
            );
            match release {
                Some(release) => request.with_release(release).unwrap(),
                None => request,
            }
        };
        assert!(
            backend
                .plan(&PlanContext::new(
                    &concrete_pair(Some("lp160.1")),
                    ExecutionMode::EngineRoot
                ))
                .is_ok()
        );
        assert!(
            backend
                .plan(&PlanContext::new(
                    &concrete_pair(None),
                    ExecutionMode::EngineRoot
                ))
                .is_ok()
        );
        // A template only in the spec: value is still a
        // template, and a concrete spec: value beside a
        // template first half still stamps concrete.
        for (setting, release) in [
            ("1 spec:lp160.<CI_CNT>.<B_CNT>", Some("lp160.4.1")),
            ("<CI_CNT>.<B_CNT> spec:lp160.1", Some("lp160.1")),
            ("<CI_CNT>.<B_CNT> spec:lp160.1", None),
        ] {
            let mut request = request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting("release", vec![setting.into()])
                    .unwrap(),
            );
            if let Some(release) = release {
                request = request.with_release(release).unwrap();
            }
            assert!(
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_ok(),
                "{setting} {release:?}"
            );
        }
        let error = backend
            .plan(&PlanContext::new(
                &templated(None),
                ExecutionMode::EngineRoot,
            ))
            .unwrap_err();
        assert!(error.to_string().contains("template"), "{error}");
        let error = backend
            .plan(&PlanContext::new(
                &templated(Some("3.2.1")),
                ExecutionMode::EngineRoot,
            ))
            .unwrap_err();
        assert!(error.to_string().contains("template"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unknown_buildflags_refuse_by_name() {
        use buildcrab_core::contract::{BuildMetadata, DistroConfig};
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let backend = RpmBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        let flagged = |flags: Vec<&str>| {
            request.clone().with_distro(
                DistroConfig::new("example")
                    .unwrap()
                    .with_setting(
                        "buildflags",
                        flags.iter().map(|flag| (*flag).to_owned()).collect(),
                    )
                    .unwrap(),
            )
        };
        // Scheduler/publisher-decided flags pass; anything that
        // changes what the build produces, or is unknown,
        // refuses naming the flag.
        assert!(plan(&flagged(vec!["genmetaalgo:1"])).is_ok());
        // Publisher/product-compose flags change nothing
        // rpmbuild produces for a spec recipe: SBOM files are
        // generated by the publisher from the repository, and
        // onlydirectrepos constrains product composition.
        assert!(plan(&flagged(vec!["sbom:spdx"])).is_ok());
        assert!(plan(&flagged(vec!["sbom:cyclonedx"])).is_ok());
        assert!(plan(&flagged(vec!["productcompose-onlydirectrepos"])).is_ok());
        // bs_worker generates the SLSA provenance files.
        assert!(plan(&flagged(vec!["slsaprovenance"])).is_ok());
        for flag in [
            "sbom:banana",
            "productcompose-onlydirectrepos:x",
            "slsaprovenance:x",
            "frobnicate:1",
            "cumulaterpms",
        ] {
            let error = plan(&flagged(vec![flag])).unwrap_err();
            let name = flag.split(':').next().unwrap();
            assert!(error.to_string().contains(name), "{flag}: {error}");
        }
        // setvcs asks the scheduler to set the vcs stamp; with
        // no stamp there is nothing to define, as stock.
        // useccache naming another package does not apply to
        // this build; naming this package needs sccache.
        assert!(plan(&flagged(vec!["setvcs"])).is_ok());
        assert!(plan(&flagged(vec!["setvcs:x"])).is_err());
        // Package-scoped flags need a known identity: the
        // metadata package here, the disturl stamp below.
        let named = |flag: &str| {
            flagged(vec![flag])
                .with_metadata(BuildMetadata::default().with_package("demo").unwrap())
        };
        assert!(plan(&named("useccache:other")).is_ok());
        assert!(plan(&named("useccache:webkitgtk:gtk3")).is_ok());
        assert!(plan(&flagged(vec!["useccache:other"])).is_err());
        let with_vcs = flagged(vec!["setvcs"])
            .with_metadata(BuildMetadata::default().with_vcs("abc123").unwrap());
        assert!(plan(&with_vcs).is_ok());
        assert!(plan(&named("useccache:demo")).is_err());
        // useccache:<package>:<flavor> names the package in
        // the first segment only: another package's flavor
        // named like this package does not apply, and this
        // package with a flavor does.
        assert!(plan(&named("useccache:other:demo")).is_ok());
        // excludebuild is package[:flavor] too, flavor-scoped
        // under the rpm policy: naming this package bare
        // excludes it, naming it with a flavor does not,
        // empty segments are malformed, another package
        // does not apply.
        assert!(plan(&named("excludebuild:other")).is_ok());
        assert!(plan(&named("excludebuild:other:demo")).is_ok());
        assert!(plan(&named("excludebuild:demo")).is_err());
        assert!(plan(&named("excludebuild:demo:flavor")).is_ok());
        assert!(plan(&named("excludebuild:demo:")).is_err());
        assert!(plan(&named("excludebuild::flavor")).is_err());
        assert!(plan(&named("useccache:demo:other")).is_err());
        // A known flag name with a malformed value refuses
        // naming the flag instead of passing on the name alone:
        // empty values where a value is the flag's argument,
        // non-numeric numeric flags, a value on the bare
        // setvcs flag, and a changelogfulltimestamps value
        // other than 0 or 1.
        for flag in [
            "genmetaalgo:",
            "genmetaalgo:banana",
            "excludebuild",
            "excludebuild:",
            "vmfstype:",
            "vmfsoptions:",
            "signflavor:",
            "dockerarg:",
            "logidlelimit:",
            "logidlelimit:banana",
            "obsgendiff:banana",
            "changelogfulltimestamps:banana",
            "changelogfulltimestamps:2",
            "useccache:",
        ] {
            let error = plan(&flagged(vec![flag])).unwrap_err();
            let name = flag.split(':').next().unwrap();
            assert!(error.to_string().contains(name), "{flag}: {error}");
        }
        // excludebuild naming this package refuses; naming
        // another passes only with a known package identity,
        // unknown identity refuses instead of guessing from
        // the recipe stem.
        let error = plan(&named("excludebuild:demo")).unwrap_err();
        assert!(error.to_string().contains("excludebuild"), "{error}");
        assert!(plan(&named("excludebuild:other")).is_ok());
        assert!(plan(&flagged(vec!["excludebuild:other"])).is_err());
        let stamped = |flag: &str| {
            flagged(vec![flag]).with_metadata(
                BuildMetadata::default()
                    .with_disturl(
                        "obs://build.example.invalid/prj/standard/0123456789abcdef0123456789abcdef-demo",
                    )
                    .unwrap(),
            )
        };
        assert!(plan(&stamped("excludebuild:other")).is_ok());
        assert!(plan(&stamped("excludebuild:demo")).is_err());
        let setvcs_value = flagged(vec!["setvcs:abc123"])
            .with_metadata(BuildMetadata::default().with_vcs("abc123").unwrap());
        assert!(plan(&setvcs_value).is_err());
        // Well-formed scheduler/publisher values pass.
        for flag in [
            "vmfstype:ext4",
            "vmfsoptions:noatime",
            "signflavor:demo",
            "dockerarg:TARGETARCH=amd64",
            "logidlelimit:5400",
            "obsgendiff",
            "changelogfulltimestamps:0",
        ] {
            assert!(plan(&flagged(vec![flag])).is_ok(), "{flag}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn variant_substitutes_the_build_flavor_token() {
        let (dir, request) = plan_fixture(
            "%define flavor @BUILD_FLAVOR@\nName: demo%{?flavor:-%{flavor}}\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n",
        );
        let backend = RpmBackend::new();
        assert!(
            backend.supported_request_fields().contains(&"variant"),
            "{:?}",
            backend.supported_request_fields()
        );
        let flavored = request.clone().with_variant("extra").unwrap();
        let plan = backend
            .plan(&PlanContext::new(&flavored, ExecutionMode::EngineRoot))
            .unwrap();
        let recipe = plan
            .config_files()
            .iter()
            .find(|file| file.path.ends_with("SPECS/demo.spec"))
            .expect("substituted recipe is a config file");
        assert!(
            recipe.contents.contains("%define flavor extra"),
            "{}",
            recipe.contents
        );
        assert!(
            !recipe.contents.contains("@BUILD_FLAVOR@"),
            "{}",
            recipe.contents
        );
        // The substituted definition derives the exact
        // flavor artifact names in the plan.
        let patterns: Vec<String> = plan
            .artifact_specs()
            .iter()
            .map(|spec| format!("{spec:?}"))
            .collect();
        assert!(
            patterns
                .iter()
                .any(|pattern| pattern.contains("demo-extra-1-1.x86_64.rpm")),
            "{patterns:?}"
        );
        assert!(
            patterns
                .iter()
                .any(|pattern| pattern.contains("demo-extra-1-1.src.rpm")),
            "{patterns:?}"
        );
        // No variant: the token stays literal, as stock
        // substitutedeps leaves it without a flavor, and the
        // macro-bearing name derives no artifact names.
        assert!(
            backend
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ccachetype_buildflag_is_judged_with_useccache() {
        use buildcrab_core::contract::{BuildMetadata, DistroConfig};
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let backend = RpmBackend::new();
        let plan = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
        };
        let flagged = |flags: Vec<&str>| {
            request
                .clone()
                .with_distro(
                    DistroConfig::new("example")
                        .unwrap()
                        .with_setting(
                            "buildflags",
                            flags.iter().map(|flag| (*flag).to_owned()).collect(),
                        )
                        .unwrap(),
                )
                .with_metadata(BuildMetadata::default().with_package("demo").unwrap())
        };
        // The project config carries ccachetype beside the
        // package-scoped useccache: for another package it
        // changes nothing here, and for this package the
        // sccache type is honoured only with sccache enabled.
        assert!(plan(&flagged(vec!["ccachetype:sccache", "useccache:other"])).is_ok());
        assert!(plan(&flagged(vec!["ccachetype:sccache", "useccache:demo"])).is_err());
        let sccache = flagged(vec!["ccachetype:sccache", "useccache:demo"])
            .with_required_capabilities(vec!["sccache".to_owned()])
            .unwrap();
        assert!(plan(&sccache).is_ok());
        // A non-sccache type applying to this package refuses
        // even with sccache enabled: the engine would build
        // with a different cache than the project selected.
        let wrong_type = flagged(vec!["ccachetype:ccache", "useccache:demo"])
            .with_required_capabilities(vec!["sccache".to_owned()])
            .unwrap();
        let error = plan(&wrong_type).unwrap_err();
        assert!(error.to_string().contains("ccachetype"), "{error}");
        assert!(plan(&flagged(vec!["ccachetype:"])).is_err());
        assert!(plan(&flagged(vec!["ccachetype"])).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn installonly_and_vminstall_dependencies_install() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) =
            plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let dependency = DependencyRef::new("gcc")
            .unwrap()
            .with_installonly(true)
            .with_location("gcc.rpm")
            .unwrap();
        let request = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(!plan.install().is_empty());
        let dependency = DependencyRef::new("grep")
            .unwrap()
            .with_vminstall(true)
            .with_location("grep.rpm")
            .unwrap();
        let request = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(!plan.install().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn container_executor_resolves_topdir_under_mount_point() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::contract::{DistroConfig, RootLayout};
        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // Host layout root, engine bind source, and mount point
        // differ: `_topdir` must
        // address the topdir as the container sees it, or
        // rpmbuild writes outside the collected tree.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("TOPDIR/SOURCES")
            .unwrap()
            .with_build("TOPDIR/BUILD")
            .unwrap()
            .with_other("TOPDIR/OTHER")
            .unwrap()
            .with_rpms("TOPDIR/RPMS")
            .unwrap()
            .with_srpms("TOPDIR/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let built = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();

        #[derive(Clone, Default)]
        struct Recording(Arc<Mutex<Vec<Invocation>>>);
        impl ProcessExecutor for Recording {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.lock().unwrap().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        let recording = Recording::default();
        let root = RootSpec::new(
            crate::test_engine_root(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/rpm:latest",
            root,
            Box::new(recording.clone()),
        )
        .unwrap();
        // The rpmbuild step declares a login shell, which
        // the container executor refuses (image profile, not
        // root profile); topdir resolution is exercised on
        // the same step without the declaration.
        let rpmbuild = built
            .build_steps()
            .iter()
            .find(|step| step.id == "rpmbuild")
            .unwrap();
        let error = executor.run_step(rpmbuild, None).unwrap_err();
        assert!(error.message.contains("login shell"), "{}", error.message);
        assert!(recording.0.lock().unwrap().is_empty());
        let step = rpmbuild.clone().with_login_shell(false);
        executor.run_step(&step, None).unwrap();
        let invocations = recording.0.lock().unwrap();
        let args = &invocations[0].args;
        assert!(
            args.contains(&"_topdir /buildroot/TOPDIR".to_owned()),
            "{args:?}"
        );
        assert!(
            args.contains(
                &"--mount=type=bind,source=/srv/root,target=/buildroot,relabel=shared".to_owned()
            ),
            "{args:?}"
        );
        // The bind mount source names the engine root; no step
        // argument may name either root prefix.
        for root in [crate::test_root(), crate::test_engine_root()] {
            let leaked_topdir = format!("_topdir {}", root.display());
            assert!(
                !args.iter().any(|arg| arg.contains(&leaked_topdir)),
                "{args:?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn container_executor_refuses_expansion_unsafe_mount_point_for_topdir() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::contract::{DistroConfig, RootLayout};
        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, PosixPath, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // `_topdir` expands into spec shell sections, so an
        // unsafe mount point refuses before rpmbuild runs, the
        // same shape as the apk signing environment.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("TOPDIR/SOURCES")
            .unwrap()
            .with_build("TOPDIR/BUILD")
            .unwrap()
            .with_other("TOPDIR/OTHER")
            .unwrap()
            .with_rpms("TOPDIR/RPMS")
            .unwrap()
            .with_srpms("TOPDIR/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let built = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();

        #[derive(Clone, Default)]
        struct Recording(Arc<Mutex<Vec<Invocation>>>);
        impl ProcessExecutor for Recording {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.lock().unwrap().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        // `/build%nil` is shell-safe text but RPM macro
        // syntax: `_topdir /build%nil/TOPDIR` expands to
        // `/build/TOPDIR`, outside the mount, so it refuses
        // the same way a whitespace mount point does.
        for mount in ["/build root", "/build%nil"] {
            let recording = Recording::default();
            let root = RootSpec::new(
                crate::test_engine_root(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap()
            .with_mount_point(PosixPath::new(mount).unwrap())
            .unwrap();
            let mut executor = ContainerExecutor::new(
                ContainerEngine::Podman,
                "example.invalid/rpm:latest",
                root,
                Box::new(recording.clone()),
            )
            .unwrap();
            let step = built
                .build_steps()
                .iter()
                .find(|step| step.id == "rpmbuild")
                .unwrap()
                .clone()
                .with_login_shell(false);
            let error = executor.run_step(&step, None).unwrap_err();
            assert!(
                error.message.contains("expansion-safe"),
                "{mount}: {}",
                error.message
            );
            assert!(recording.0.lock().unwrap().is_empty(), "{mount}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_accepts_tilde_layout_topdir() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // The layout topdir is root-relative, so a first
        // component starting with `~` renders under the
        // executor prefix as a plain name character.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("~top/SOURCES")
            .unwrap()
            .with_build("~top/BUILD")
            .unwrap()
            .with_other("~top/OTHER")
            .unwrap()
            .with_rpms("~top/RPMS")
            .unwrap()
            .with_srpms("~top/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        assert!(
            RpmBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plan_baselibs_tilde_layout_topdir() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // The accepted ~top layout with generation enabled:
        // the baselibs step carries /~top, the same
        // expansion-safe path the generation script accepts,
        // never a step guaranteed to fail after the build.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-rpm-baselibs-tilde-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("demo.spec"),
            "Name: demo\nVersion: 1\nRelease: 1\nSummary: demo\nLicense: MIT\n",
        )
        .unwrap();
        std::fs::write(dir.join("baselibs.conf"), "targettype 32bit package demo\n").unwrap();
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("~top/SOURCES")
            .unwrap()
            .with_build("~top/BUILD")
            .unwrap()
            .with_other("~top/OTHER")
            .unwrap()
            .with_rpms("~top/RPMS")
            .unwrap()
            .with_srpms("~top/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "i586",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap()
        .with_baselibs_internal(true);
        let plan = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let baselibs = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "baselibs")
            .unwrap();
        let args: Vec<String> = baselibs
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        assert!(
            args.iter().any(|arg| arg == "/~top"),
            "baselibs topdir is /~top: {args:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_refuses_macro_syntax_in_layout_topdir() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};

        // The layout topdir becomes the `_topdir` macro body;
        // `%nil` in it would expand away before rpmbuild uses
        // the path, so planning refuses it.
        let (dir, _) = plan_fixture("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n");
        let layout = RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("TOP%nil/SOURCES")
            .unwrap()
            .with_build("TOP%nil/BUILD")
            .unwrap()
            .with_other("TOP%nil/OTHER")
            .unwrap()
            .with_rpms("TOP%nil/RPMS")
            .unwrap()
            .with_srpms("TOP%nil/SRPMS")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            dir.clone(),
            "x86_64",
            DistroConfig::new("example").unwrap(),
            layout,
        )
        .unwrap();
        let error = RpmBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("expansion-safe"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
