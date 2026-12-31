//! Flatpak recipe backend: manifest declaration plus delegated
//! `flatpak-builder` / `flatpak build-bundle` argv construction.
//!
//! The backend never builds anything itself. It declares the
//! runtime and SDK as build dependencies, the manifest and its
//! archive/local sources as inputs, and one unsigned `.flatpak`
//! bundle under the root layout other directory as the only
//! output. Signing is not supported: no `--gpg-sign` or
//! `--gpg-keys` argument is ever constructed, and the bundle is
//! unsigned.
//!
//! The build command passes `--disable-download` and needs the
//! manifest sources as local files. A plan therefore binds the
//! manifest runtime, SDK, and runtime version to the request
//! distro and release. An active archive/file URL source is
//! declared for host-side materialization and plans offline:
//! the materialized file stages beside the manifest and the
//! builder runs over a staged copy of the manifest naming it
//! as a local `path` instead of the URL, every other source
//! key (`sha256`, `dest`, `dest-filename`, ...) preserved.
//! Inactive URL sources are not built and stage nothing.
//! Resolved runtime/SDK dependencies staged as `.flatpak`
//! bundles install offline
//! into the prepared root's flatpak system directory
//! (`var/lib/flatpak`); the install and builder steps pin
//! every flatpak installation directory inside the root
//! (`FLATPAK_SYSTEM_DIR`, `FLATPAK_USER_DIR`,
//! `FLATPAK_CONFIG_DIR`), so no pre-held copy in a user or
//! extra system installation shadows the staged refs. The
//! OBS closure shape (every dependency an `.rpm`) installs
//! the cumulated closure and unpacks the runtime/SDK
//! tarballs with typed tar extraction (see
//! `tar_extract_step`), pinning the same
//! installation directories and cleaning pre-held refs
//! first. Any other resolved
//! dependency — an undeclared name, a missing runtime or
//! SDK, a tarball location, a mixed shape — refuses naming
//! the construct. With no
//! resolved dependencies the prepared root must already hold
//! the refs, as before.
//!
//! The build plan carries both build steps in order: the
//! `flatpak-builder` invocation, then `flatpak build-bundle`.
//! No shell chaining is constructed here.
//!
//! `flatpak-builder` sandboxes modules with bubblewrap, which
//! creates a nested user namespace inside the engine container.
//! The builder step declares that (`Step::nested_userns`); the
//! container executor disables the SELinux label and unmasks
//! /proc for that invocation alone, which an enforcing host
//! requires for bwrap's devpts/proc mounts. No sandbox-
//! disabling argument is ever passed to flatpak-builder
//! itself. The OBS shape resolves the whole base-system
//! rpm closure
//! (flatpak-builder plus the runtime/SDK tarball packages),
//! installs it cumulated like the rpm backend, and unpacks
//! the runtime/SDK tarballs into `var/lib/flatpak/runtime`,
//! the stock `call-flatpak-builder` shape. The staged-bundle
//! pair shape stays for callers that resolve only the pair;
//! it and the no-dependency shape stay modelled. Provider-owns-root runs the same
//! `flatpak-builder` and bundle steps with no engine root
//! preparation: the no-dependency shape reads the runtime
//! and SDK refs from the host flatpak installation, the
//! staged-bundle pair installs from bundle files under the
//! root layout into the pinned installation directories as
//! build steps, and the rpm-closure shape refuses, as
//! flatpak-builder cannot install an rpm closure.
//!
//! A declared `source_date_epoch` arms the reproducible
//! profile in both modes: the builder argv carries
//! `--override-source-date-epoch=<epoch>` (replacing the
//! builder default epoch: the manifest file's
//! modification time before flatpak-builder 1.5, the
//! fixed epoch 1321009871 since) and `--disable-cache`,
//! so no cached module result from an earlier build is
//! reused; clean steps remove the OSTree repository and
//! the builder state directory before the builder runs,
//! so the export carries no parent commit from a reused
//! root and no earlier builder state is read back. The
//! clean steps run as the builder does, as root in the
//! rpm-closure shape. Jobs pin to one when the request
//! declares none, and the builder and bundle steps
//! carry the canonical build environment, as do the
//! rpm-closure install steps in the OBS closure shape
//! (under the canonical umask), so closure install
//! scriptlets see the declared epoch instead of ambient values. AppStream
//! composition is not pinned to the epoch, so a manifest
//! that does not set `appstream-compose: false` refuses
//! under the profile, as does an active module setting
//! `no-python-timestamp-fix`. A manifest
//! `build-options` env entry naming a canonical
//! profile key with a non-profile value refuses naming
//! the key, at top level and per module, in the flat
//! mapping and in the `arch` entry for the request arch,
//! as does a canonical `secret-env` host transfer (in
//! `build-options` or directly on a module) and a
//! canonical `--env=` / `--unset-env=` carrier in
//! `build-args`, whose `--env-fd=` contents cannot be
//! judged and fail closed; other-arch and inactive
//! entries never reach the build and pass. The step
//! environment fixes the builder and bundle processes,
//! and the canonical profile reaches the module sandbox
//! through the manifest: flatpak-builder spells no CLI
//! env carrier, so an engine-root plan under a declared
//! epoch always stages a rewritten manifest injecting
//! the canonical profile into every active
//! `build-options.env` scope itself -- top level, its
//! existing request-arch entry, every active module
//! (nested included), and each module's existing
//! request-arch entry -- merged over the entries
//! already there (a consistent canonical entry stays
//! as written), every other key carried whole through
//! a generic value rewrite that refuses a shape it
//! cannot carry whole. The carrier does not rest on
//! the builder merging env across scopes. The same
//! staged manifest localises active URL sources when
//! any exist; one rewrite carries both.
//! Provider-owns-root stages nothing, so under a
//! declared epoch it refuses naming the sandbox env
//! carrier and the missing scope unless the manifest
//! already carries every canonical key in every
//! active scope, in which case no carrier is needed
//! and the recipe delegates as written.
//! `test-args` affect tests only, and `config-opts`,
//! `secret-opts`, and `build-commands` are the recipe's
//! own configure/build arguments, not judged env
//! carriers. An epoch-less plan is the stock
//! shape exactly; no epoch is invented.

pub mod manifest;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Claimed, ConfigFile, Declaration, Dependency, Input,
    InputSource, Output, PlanContext, RecipeBackend, StagingEntry, StagingSource, inside_sources,
    staged_dependencies, validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step, StepOp};
use buildcrab_core::metrics::Metrics;
use buildcrab_core::runner::{PosixPath, RunAs, StepText};

pub use manifest::{BuildOptions, Manifest, ManifestFormat, Module, Source, parse_manifest};

use super::{
    provider_declaration_check, provider_dirs_step, provider_local_packages,
    provider_mode_requested, provider_plan, provider_root_arg, validate_declared_source_url,
    validate_distro_settings,
};

/// Build directory name under the root layout build directory:
/// flatpak-builder writes the application tree there.
pub const BUILD_DIR: &str = "build-dir";
/// OSTree repository name under the root layout build directory:
/// flatpak-builder exports to it and the bundle is created from
/// it.
pub const REPO_DIR: &str = "repo";
/// Runtime repository recorded in the unsigned bundle.
pub const RUNTIME_REPO_URL: &str = "https://dl.flathub.org/repo/flathub.flatpakrepo";
/// Flatpak system directory inside the prepared root: resolved
/// runtime/SDK bundles install there and the builder step
/// reads the refs from there, never from the container image's
/// own system installation.
pub const SYSTEM_DIR: &str = "var/lib/flatpak";
/// Flatpak per-user directory inside the prepared root,
/// pinned on the install and builder steps and cleaned
/// before the staged pair installs: flatpak searches the
/// user installation before the system one, so an unpinned
/// or pre-held user directory could shadow the staged refs
/// with a copy from the root or image home.
pub const USER_DIR: &str = "var/lib/flatpak-user";
/// Flatpak configuration directory inside the prepared root,
/// pinned on the install and builder steps with its
/// `installations.d` removed before the staged pair
/// installs: extra system installations are declared there,
/// and one with priority could shadow the staged refs in
/// the system directory.
pub const CONFIG_DIR: &str = "var/lib/flatpak-config";
/// Longest file-name component in bytes (`NAME_MAX`); a bundle
/// name over it cannot be created under the other directory.
const NAME_MAX: usize = 255;
/// In-root path of the bwrap wrapper the closure shape
/// points `FLATPAK_BWRAP` at; see the builder step.
const BWRAP_SHIM_PATH: &str = "/usr/lib/buildcrab/bwrap-no-userns";
/// Dependency flags the OBS rpm-closure shape honours: they
/// select the cumulated install phases exactly as on the
/// rpm backend. Advertised as supported, but only the
/// closure shape gives them semantics; the staged-bundle
/// pair refuses every one (see
/// `validate_dependency_shape_flags`).
const CLOSURE_DEPENDENCY_FLAGS: &[&str] = &[
    "preinstall",
    "runscripts",
    "noinstall",
    "vminstall",
    "installonly",
];

/// The flatpak backend. Detection claims exactly the manifest
/// names `flatpak.yaml`, `flatpak.yml`, and `flatpak.json`.
#[derive(Debug)]
pub struct FlatpakBackend {
    metrics: Arc<Metrics>,
}

impl FlatpakBackend {
    pub fn with_metrics(metrics: Arc<Metrics>) -> Self {
        Self { metrics }
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    fn plan_inner(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return provider_flatpak_plan(self, request);
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "flatpak declaration is static; declaration-less mode is not supported".into(),
            ));
        }
        super::validate_metadata(request)?;
        validate_request_fields(request, self.supported_request_fields())?;
        validate_dependency_flags(request, CLOSURE_DEPENDENCY_FLAGS)?;
        validate_distro_settings(request, &[])?;
        let (manifest, manifest_text, manifest_format) = load_manifest_with_text(request)?;
        let declaration = declaration(&manifest, request)?;
        validate_runtime_binding(&manifest, request)?;
        let recipe = validated_recipe(request)?;
        // Judge the recipe as written before any rewrite:
        // an inconsistent canonical carrier refuses naming
        // the key, never masked by the profile injection
        // below merging over it.
        if let Some(epoch) = request.source_date_epoch() {
            judge_manifest_profile_env(&manifest, request.arch(), epoch)?;
            judge_manifest_profile_shape(&manifest, request.arch())?;
        }
        // Active URL sources plan offline through a staged
        // rewritten manifest, and a declared epoch stages
        // the same rewritten manifest carrying the
        // canonical profile into the module sandbox;
        // without either, the delegated manifest is the
        // recipe as written.
        let rewrite = staged_manifest_rewrite(
            &manifest,
            &manifest_text,
            manifest_format,
            request,
            &recipe,
            &declaration,
        )?;
        let manifest = match &rewrite {
            Some(rewrite) => &rewrite.manifest,
            None => &manifest,
        };
        // The engine stages the source tree under the layout
        // sources directory; build steps run at the root, so the
        // manifest, build, repo, and bundle paths are all
        // layout-derived root-relative paths. An OBS layout
        // (TOPDIR sources/build/other) plans the bundle under
        // TOPDIR/OTHER, not a fixed root-level OTHER.
        let manifest_path = match &rewrite {
            Some(rewrite) => rewrite.manifest_path.clone(),
            None => request.root_layout().sources().join(&recipe),
        };
        // The bwrap shim is installed only in the rpm-closure
        // shape, so its directory is reserved only there:
        // a staged-bundle or no-dependency layout may place
        // a directory at the shim path, which that shape
        // never installs. The builder state directory is
        // written in every shape and stays reserved.
        let reserve_shim = validate_dependency_shape_flags(request)? == DependencyShape::RpmClosure;
        let paths = LayoutPaths::from_layout(request.root_layout(), reserve_shim)?;
        let (builder, bundle) =
            builder_and_bundle_commands(manifest, request, &manifest_path, &paths)?;
        let install = runtime_install_plan(manifest, request, &paths)?;
        let mut directories = vec![
            paths.other_dir.clone(),
            request.root_layout().build().to_owned(),
        ];
        // Bubblewrap nested user namespace: declared on the
        // step, never a sandbox-disabling builder argument.
        let builder_step = Step::build("flatpak-builder", builder).with_nested_userns(true);
        // Both resolved shapes pin the installation
        // directories inside the root (below); the
        // no-dependency shape leaves the prepared root
        // as the caller staged it.
        let profile_env = reproducible_step_env(request)?;
        let closure = install.as_ref().is_some_and(|install| !install.bundle_pair);
        let builder_step = if install.as_ref().is_some_and(|install| install.bundle_pair) {
            directories.extend([SYSTEM_DIR, USER_DIR, CONFIG_DIR].map(PathBuf::from));
            let mut env = installation_env();
            env.extend(profile_env.clone());
            builder_step.with_env(env)
        } else if closure {
            // The chroot shape stock builds in: the kernel
            // refuses user namespaces to a chrooted process,
            // so the builder runs as root (the stock
            // call-flatpak-builder shape) with bwrap wrapped
            // by the no-userns shim below. Mount/network/pid
            // isolation stays; only the uid mapping goes, so
            // no nested user namespace is declared. The
            // installation directories pin inside the root
            // like the bundle shape: a pre-held user or extra
            // installation must not shadow the unpacked refs.
            directories.extend([USER_DIR, CONFIG_DIR].map(PathBuf::from));
            let mut env = installation_env();
            // Root-relative like the installation
            // directories: the shim is installed inside the
            // prepared root, so under a container mount
            // prefix the literal in-root path would name
            // the image's /usr/lib, not the shim.
            env.extend(profile_env.clone());
            env.insert(
                "FLATPAK_BWRAP".to_owned(),
                StepText::root_path(
                    PosixPath::new(BWRAP_SHIM_PATH).expect("shim path is a plain path"),
                ),
            );
            builder_step
                .with_nested_userns(false)
                .with_run_as(RunAs::Root)
                .with_env(env)
        } else if profile_env.is_empty() {
            builder_step
        } else {
            builder_step.with_env(profile_env.clone())
        };
        let spec = ArtifactSpec::new(
            "flatpak-bundle",
            format!(
                "{}/{}",
                paths.other_posix,
                bundle_file_name(manifest, request.release())?
            ),
        )
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let bundle_step = if profile_env.is_empty() {
            Step::build("flatpak-bundle", bundle)
        } else {
            Step::build("flatpak-bundle", bundle).with_env(profile_env)
        };
        let mut build_steps = reproducible_clean_steps(request, &paths, builder_step.run_as)?;
        if closure {
            // The engine helper binary installs under the
            // shim name; argv0 dispatch runs the typed
            // Rust bwrap wrapper. The helper must match
            // the root architecture, as every helper use.
            build_steps.push(
                Step::op(
                    "flatpak-bwrap-shim",
                    StepOp::InstallHelper {
                        destination: PosixPath::new(BWRAP_SHIM_PATH)
                            .expect("shim path is a plain path"),
                    },
                )
                .with_run_as(RunAs::Root),
            );
        }
        build_steps.push(builder_step);
        build_steps.push(bundle_step);
        let mut config_files = Vec::new();
        let mut staging = Vec::new();
        if let Some(rewrite) = rewrite {
            config_files.push(rewrite.config);
            staging = rewrite.staging;
        }
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install.map_or_else(
                || InstallPlan::new(Vec::new()).expect("empty install plan is valid"),
                |install| install.plan,
            ))
            .with_config_files(config_files)
            .with_staging(staging)
            .with_directories(directories)
            .with_build_steps(build_steps)
            .with_artifact_specs(vec![spec]);
        plan.validate()?;
        Ok(plan)
    }
}

impl Default for FlatpakBackend {
    fn default() -> Self {
        Self::with_metrics(Metrics::new())
    }
}

/// The rpm-closure refusal in provider-owns-root mode,
/// shared by `validate_init` and plan.
fn provider_rpm_closure_refusal() -> BackendError {
    BackendError::Unsupported(
        "flatpak rpm-closure dependency shape cannot be honoured in \
         provider-owns-root mode: flatpak-builder cannot install an rpm \
         closure or unpack the runtime/SDK tarballs; engine root \
         preparation owns that shape"
            .into(),
    )
}

/// The builder and bundle commands both plan shapes run:
/// `flatpak-builder` with its state directory pinned under
/// the layout build directory and jobs honoured, then
/// `flatpak build-bundle` into the layout other directory.
/// The builder state directory defaults to
/// `.flatpak-builder` under the working directory, which is
/// the root itself: pin it under the layout build
/// directory, the writable tree stock cds into
/// (FLATPAK_ROOT) before invoking the builder.
fn builder_and_bundle_commands(
    manifest: &Manifest,
    request: &BuildRequest,
    manifest_path: &Path,
    paths: &LayoutPaths,
) -> Result<(BuildCommand, BuildCommand), BackendError> {
    let builder = builder_command(
        manifest,
        request.arch(),
        manifest_path,
        &paths.build_dir,
        &paths.repo_dir,
    )?;
    let builder = builder.with_leading_arg(format!(
        "--state-dir={}",
        validate_argv_dir("builder state directory", &paths.state_dir)?
    ))?;
    // The reproducible profile arms on a declared epoch:
    // the epoch override travels in argv, replacing the
    // builder default (manifest mtime before
    // flatpak-builder 1.5, fixed epoch since), and its
    // default job count follows
    // the CPU count, so an undeclared job count pins to
    // one. Declared jobs are a declared input and stay
    // honoured. The manifest build-options env is judged
    // against the profile here, where both plan shapes
    // pass, so engine-root and provider-owns-root cannot
    // drift; engine-root additionally judged the recipe
    // as written before staging its rewritten manifest,
    // so the injection there cannot mask an override.
    let builder = match request.source_date_epoch() {
        Some(epoch) => {
            judge_manifest_profile_env(manifest, request.arch(), epoch)?;
            judge_manifest_profile_shape(manifest, request.arch())?;
            builder
                .with_leading_arg(format!("--override-source-date-epoch={epoch}"))?
                .with_leading_arg("--disable-cache")?
        }
        None => builder,
    };
    let builder = match (request.jobs(), request.source_date_epoch()) {
        (Some(jobs), _) => builder.with_leading_arg(format!("--jobs={jobs}"))?,
        (None, Some(_)) => builder.with_leading_arg("--jobs=1")?,
        (None, None) => builder,
    };
    let bundle = bundle_command(
        manifest,
        request.arch(),
        request.release(),
        &paths.repo_dir,
        &paths.other_dir,
    )?;
    Ok((builder, bundle))
}

/// The reproducible profile's fresh-state steps: remove
/// the OSTree repository and the builder state directory
/// before the builder runs, so a reused root carries no
/// parent commit into the export and no earlier builder
/// state is read back beside `--disable-cache`, which
/// stops cache reuse but leaves the state tree itself in
/// place. Empty without a declared epoch: the epoch-less
/// plan is the stock shape. The steps run as the builder
/// step does, as root in the rpm-closure shape, so they
/// can remove trees an earlier profile build left under
/// the same identity. Both paths are the exact paths the
/// builder argv carries, layout-validated disjoint from
/// the sources, builder build, other, home, rpms, and
/// srpms directories.
fn reproducible_clean_steps(
    request: &BuildRequest,
    paths: &LayoutPaths,
    run_as: RunAs,
) -> Result<Vec<Step>, BackendError> {
    if request.source_date_epoch().is_none() {
        return Ok(Vec::new());
    }
    let repo_dir = validate_argv_dir("repo directory", &paths.repo_dir)?;
    let state_dir = validate_argv_dir("builder state directory", &paths.state_dir)?;
    let mut steps = Vec::new();
    for (id, path) in [
        ("clean-ostree-repo", repo_dir),
        ("clean-builder-state", state_dir),
    ] {
        steps.push(
            Step::build(id, BuildCommand::new("rm", vec!["-rf".into(), path])?).with_run_as(run_as),
        );
    }
    Ok(steps)
}

/// Judge the manifest shapes the reproducible profile does
/// not pin: AppStream composition (the manifest
/// `appstream-compose` key, defaulting to on) composes
/// release dates, screenshot media, and icons outside the
/// epoch override, and an active module's
/// `no-python-timestamp-fix` leaves `*.py[oc]` header
/// timestamps unfixed. Both refuse under a declared epoch
/// instead of passing unjudged; an inactive module never
/// reaches the build and passes.
fn judge_manifest_profile_shape(manifest: &Manifest, arch: &str) -> Result<(), BackendError> {
    if manifest.appstream_compose != Some(false) {
        return Err(BackendError::Unsupported(
            "flatpak manifest does not set appstream-compose: false: \
             AppStream composition is not pinned to the declared \
             source_date_epoch"
                .into(),
        ));
    }
    fn judge_modules(modules: &[Module], arch: &str) -> Result<(), BackendError> {
        for module in modules {
            if !module.is_active(arch) {
                continue;
            }
            if module.no_python_timestamp_fix {
                return Err(BackendError::Unsupported(format!(
                    "flatpak module {:?} sets no-python-timestamp-fix: \
                     *.py[oc] header timestamps are not pinned to the \
                     declared source_date_epoch",
                    module.name
                )));
            }
            judge_modules(&module.modules, arch)?;
        }
        Ok(())
    }
    judge_modules(&manifest.modules, arch)
}

/// Provider-owns-root plan: `flatpak-builder` owns the
/// bubblewrap sandbox and no engine root preparation runs,
/// so the plan carries build steps only. The
/// no-dependency shape reads the declared runtime and SDK
/// refs from the host flatpak installation, with
/// `--disable-download` keeping the build offline. The
/// staged-bundle pair installs from bundle files the caller
/// places under the root layout into the pinned
/// installation directories, clean steps first, exactly as
/// the engine-root install plan shapes it but as build
/// steps naming the layout locations staging would have
/// produced. The rpm-closure shape refuses: flatpak-builder
/// cannot install an rpm closure. Jobs and the release
/// suffix are honoured through the shared builder/bundle
/// commands. Under a declared epoch the manifest itself
/// must carry the canonical profile in every active
/// `build-options.env` scope: this mode stages no rewritten
/// manifest to inject the sandbox env carrier through,
/// so a manifest missing any canonical key refuses
/// naming the carrier.
fn provider_flatpak_plan(
    backend: &FlatpakBackend,
    request: &BuildRequest,
) -> Result<BuildPlan, BackendError> {
    super::validate_metadata(request)?;
    validate_request_fields(request, backend.supported_request_fields())?;
    validate_distro_settings(request, &[])?;
    let shape = validate_dependency_shape_flags(request)?;
    if shape == DependencyShape::RpmClosure {
        return Err(provider_rpm_closure_refusal());
    }
    let manifest = load_manifest(request)?;
    let declaration = declaration(&manifest, request)?;
    // Staging is skipped in this mode, so a declared URL
    // input refuses here: no materialized file or rewritten
    // manifest can reach the wrapper.
    provider_declaration_check(&declaration, "flatpak")?;
    validate_runtime_binding(&manifest, request)?;
    let recipe = validated_recipe(request)?;
    let manifest_path = request.root_layout().sources().join(&recipe);
    let paths = LayoutPaths::from_layout(request.root_layout(), false)?;
    let (builder, bundle) =
        builder_and_bundle_commands(&manifest, request, &manifest_path, &paths)?;
    // The builder commands judged the recipe as written;
    // only then does the carrier check refuse a manifest
    // whose sandbox env cannot reach the module, so an
    // inconsistent carrier or unpinned shape keeps its
    // own refusal.
    if let Some(epoch) = request.source_date_epoch() {
        judge_provider_sandbox_env(&manifest, request.arch(), epoch)?;
    }
    let mut directories = vec![
        paths.other_dir.clone(),
        request.root_layout().build().to_owned(),
    ];
    let mut steps = Vec::new();
    let builder_step = Step::build("flatpak-builder", builder).with_nested_userns(true);
    let builder_step = match shape {
        DependencyShape::None => {
            provider_local_packages(request, "flatpak", None)?;
            builder_step
        }
        DependencyShape::StagedBundle => {
            validate_pinned_overlap(request, &paths)?;
            provider_local_packages(request, "flatpak", Some("--bundle"))?;
            directories.extend([SYSTEM_DIR, USER_DIR, CONFIG_DIR].map(PathBuf::from));
            steps.extend(provider_bundle_pair_steps(&manifest, request)?);
            builder_step.with_env(installation_env())
        }
        DependencyShape::RpmClosure => return Err(provider_rpm_closure_refusal()),
    };
    // The profile spelling travels in provider mode too:
    // the builder argv override and the step environment
    // are the same flatpak-builder invocation the engine
    // root runs. The sandbox env carrier is the manifest
    // itself, judged above: provider mode stages no
    // rewritten manifest to inject it through.
    let profile_env = reproducible_step_env(request)?;
    let builder_step = if profile_env.is_empty() {
        builder_step
    } else {
        let mut env = builder_step.env.clone();
        env.extend(profile_env.clone());
        builder_step.with_env(env)
    };
    let bundle_step = if profile_env.is_empty() {
        Step::build("flatpak-bundle", bundle)
    } else {
        Step::build("flatpak-bundle", bundle).with_env(profile_env)
    };
    steps.insert(0, provider_dirs_step(&directories)?);
    steps.extend(reproducible_clean_steps(
        request,
        &paths,
        builder_step.run_as,
    )?);
    steps.push(builder_step);
    steps.push(bundle_step);
    let spec = ArtifactSpec::new(
        "flatpak-bundle",
        format!(
            "{}/{}",
            paths.other_posix,
            bundle_file_name(&manifest, request.release())?
        ),
    )
    .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    provider_plan(declaration, steps, vec![spec])
}

/// The staged-bundle pair as provider build steps: clean
/// the pinned system and user installations and any
/// extra-installation configuration, then install exactly
/// the declared runtime and SDK bundles, runtime before
/// SDK, from the root-layout locations the caller placed
/// them at. An undeclared, duplicated, missing, or
/// non-bundle dependency refuses naming the construct, as
/// in the engine-root install plan.
fn provider_bundle_pair_steps(
    manifest: &Manifest,
    request: &BuildRequest,
) -> Result<Vec<Step>, BackendError> {
    let expected = [
        (
            "install-runtime",
            manifest.runtime.as_str(),
            format!("{}-v{}", manifest.runtime, manifest.runtime_version),
        ),
        (
            "install-sdk",
            manifest.sdk.as_str(),
            format!("{}-v{}", manifest.sdk, manifest.runtime_version),
        ),
    ];
    let mut files: [Option<PathBuf>; 2] = [None, None];
    for dependency in request.dependencies().iter() {
        let Some(index) = expected
            .iter()
            .position(|(_, _, name)| name == dependency.name())
        else {
            return Err(BackendError::Unsupported(format!(
                "flatpak dependency {:?} is not the declared runtime/SDK \
                 pair {}/{} version {}; only that pair installs",
                dependency.name(),
                manifest.runtime,
                manifest.sdk,
                manifest.runtime_version
            )));
        };
        if files[index].is_some() {
            return Err(BackendError::Unsupported(format!(
                "flatpak runtime/SDK dependency {:?} is resolved more than once",
                dependency.name()
            )));
        }
        let location = dependency
            .location()
            .expect("provider local-package check refused a locationless dependency");
        let bundle = location
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".flatpak"));
        if !bundle {
            return Err(BackendError::Unsupported(format!(
                "flatpak runtime/SDK dependency {:?} is not a .flatpak \
                 bundle file under the root layout; RPM/tarball runtime \
                 unpack is not supported in provider-owns-root mode",
                dependency.name()
            )));
        }
        files[index] = Some(location.to_owned());
    }
    let mut steps = vec![
        Step::build(
            "clean-system",
            BuildCommand::new(
                "flatpak",
                vec![
                    "uninstall".into(),
                    "--system".into(),
                    "--all".into(),
                    "--noninteractive".into(),
                    "--assumeyes".into(),
                ],
            )?,
        )
        .with_env(installation_env()),
        Step::build(
            "clean-user",
            BuildCommand::new(
                "flatpak",
                vec![
                    "uninstall".into(),
                    "--user".into(),
                    "--all".into(),
                    "--noninteractive".into(),
                    "--assumeyes".into(),
                ],
            )?,
        )
        .with_env(installation_env()),
        Step::build(
            "clean-config",
            BuildCommand::new(
                "rm",
                vec!["-rf".into(), format!("{CONFIG_DIR}/installations.d")],
            )?,
        )
        .with_env(installation_env()),
    ];
    for ((id, ref_id, _), file) in expected.iter().zip(files) {
        let Some(file) = file else {
            return Err(BackendError::Unsupported(format!(
                "flatpak runtime/SDK dependency runtime/{}/{}/{} is not \
                 resolved; both the runtime and the SDK bundle install \
                 or neither does",
                ref_id,
                request.arch(),
                manifest.runtime_version
            )));
        };
        steps.push(
            Step::build(
                *id,
                BuildCommand::new_typed(
                    "flatpak",
                    vec![
                        StepText::literal("install"),
                        StepText::literal("--system"),
                        StepText::literal("--bundle"),
                        StepText::literal("--reinstall"),
                        StepText::literal("--noninteractive"),
                        StepText::literal("--assumeyes"),
                        StepText::literal("--no-deps"),
                        StepText::literal("--no-related"),
                        StepText::literal(format!("--arch={}", request.arch())),
                        provider_root_arg(&file)?,
                    ],
                )?,
            )
            .with_env(installation_env()),
        );
    }
    Ok(steps)
}

impl RecipeBackend for FlatpakBackend {
    fn id(&self) -> &'static str {
        "flatpak"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["flatpak.yaml", "flatpak.yml", "flatpak.json"]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        // metadata travels for the OBS adapter (.buildenv
        // incarnation/disturl/buildtime), as bs_worker
        // passes --disturl for every backend; a host_arch
        // differing from the target refuses in
        // validate_metadata, never silently native. A
        // declared source_date_epoch arms the reproducible
        // profile on the builder and bundle steps in both
        // execution modes, and on the module sandbox
        // through the staged or manifest-carried
        // build-options env.
        &["release", "metadata", "source_date_epoch", "jobs"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        super::refuse_modulemd_sidecar(request, "flatpak")?;
        // `release` is advertised as supported, so a suffix
        // the bundle name cannot carry refuses at init, before
        // an adapter touches the build root: `--clean
        // --release 1-2` must not delete an unmarked root and
        // only then refuse in declare/plan. The bundle name
        // re-checks through the same helper.
        validate_release_suffix(request.release())?;
        super::validate_metadata(request)?;
        // The five closure flags are advertised, so the
        // shared init check passes them on any shape; the
        // shape check refuses a flagged staged pair and a
        // mixed shape here, before root adoption, through
        // the same helper plan uses. The closure pair is
        // judged whole here too (presence, uniqueness, and
        // noinstall, through the helper planning uses): a
        // closure missing or duplicating the runtime/SDK
        // pair must refuse before an adapter adopts
        // (--clean deletes) the root, not in plan after it.
        let shape = validate_dependency_shape_flags(request)?;
        if provider_mode_requested(request) {
            if shape == DependencyShape::RpmClosure {
                return Err(provider_rpm_closure_refusal());
            }
            provider_local_packages(request, "flatpak", Some("--bundle"))?;
        }
        if shape == DependencyShape::RpmClosure {
            let manifest = load_manifest(request)?;
            validate_closure_pair(&manifest, request)?;
            return Ok(());
        }
        Ok(())
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        CLOSURE_DEPENDENCY_FLAGS
    }

    fn claimed(&self) -> &'static [Claimed] {
        // The waived differences are the intentional
        // divergences from stock for this entry.
        static CLAIMED: &[Claimed] = &[Claimed {
            format: "flatpak",
            distro: "org.freedesktop.Platform",
            release: Some("24.08"),
            arches: &["x86_64"],
            mode: ExecutionMode::EngineRoot,
            waived_differences: &[
                "scheduler release incarnation (counter and bcnt) in the bundle file name",
                "_statistics values and download subtree, shape compared and domain-checked per arm",
                "_buildenv content beyond presence and per-arm identity checks",
                "build log text beyond canonical stage markers",
                "bundle payload mtimes and ostree commit timestamps",
                "manifest.json source-date-epoch (each arm build time), rest of manifest compared",
            ],
        }];
        CLAIMED
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        super::refuse_modulemd_sidecar(request, "flatpak")?;
        if let Err(error) = super::validate_metadata(request) {
            self.metrics.increment("builds.flatpak.declare.error");
            return Err(error);
        }
        let result = load_manifest(request).and_then(|manifest| declaration(&manifest, request));
        self.metrics.increment(match &result {
            Ok(_) => "builds.flatpak.declare.ok",
            Err(_) => "builds.flatpak.declare.error",
        });
        result
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["flatpak"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        super::refuse_modulemd_sidecar(context.request(), "flatpak")?;
        let request = context.request();
        let result = self.plan_inner(context);
        self.metrics.increment(match &result {
            Ok(_) => "builds.flatpak.plan.ok",
            Err(_) => "builds.flatpak.plan.error",
        });
        let _ = request;
        result
    }
}

/// The recipe as a source-tree-relative path: a relative recipe
/// must stay inside the tree, and an absolute recipe must name a
/// file inside an absolute source tree and is reduced to its
/// relative form. Declaration and argv both use this form, so the
/// declared `File` input and the delegated manifest path name the
/// same in-tree file.
fn validated_recipe(request: &BuildRequest) -> Result<PathBuf, BackendError> {
    // Directory-only spellings name no file: a trailing separator
    // or final dot component is refused on the original spelling,
    // before component normalization erases the ending. Applies to
    // absolute recipes too, whose stripped form would lose it.
    if let Some(text) = request.recipe().to_str()
        && (text.ends_with(['/', '\\']) || text.ends_with("/.") || text.ends_with("\\."))
    {
        return Err(BackendError::InvalidRecipe(
            "flatpak recipe must name a file, not a directory".into(),
        ));
    }
    let relative = if request.recipe().is_absolute() {
        request
            .recipe()
            .strip_prefix(request.sources())
            .map_err(|_| {
                BackendError::InvalidRecipe("flatpak recipe is outside the source tree".into())
            })?
    } else {
        request.recipe()
    };
    // Rebuild from components so a native Windows separator in a
    // stripped absolute recipe becomes the source-tree-relative
    // forward-slash form declaration and argv both use. A backslash
    // inside one component (a Linux file name) survives the rebuild
    // and is still rejected by the validation below.
    let normalized = relative
        .components()
        .map(|component| {
            component.as_os_str().to_str().ok_or_else(|| {
                BackendError::Unsupported("flatpak recipe is not valid UTF-8".into())
            })
        })
        .collect::<Result<Vec<_>, _>>()?
        .join("/");
    manifest::validate_source_path("recipe", Path::new(&normalized))?;
    Ok(PathBuf::from(normalized))
}

/// Read and parse the request's manifest from inside its source
/// tree. Containment is checked on canonical paths before
/// reading, so a symlinked recipe cannot pull a manifest from
/// outside the tree.
fn load_manifest(request: &BuildRequest) -> Result<Manifest, BackendError> {
    load_manifest_with_text(request).map(|(manifest, _, _)| manifest)
}

/// The parsed manifest with its text and format: planning
/// rewrites active URL sources in a staged copy of the
/// text, so the plan reads the manifest once.
fn load_manifest_with_text(
    request: &BuildRequest,
) -> Result<(Manifest, String, ManifestFormat), BackendError> {
    let recipe = validated_recipe(request)?;
    let format = ManifestFormat::from_path(&recipe)?;
    // Physical containment before reading, shared with every
    // backend metadata read: a symlinked manifest cannot pull
    // content from outside the source tree.
    let path = inside_sources(request, &recipe, "flatpak recipe")?;
    let content = super::read_bounded_text(&path, "flatpak manifest")?;
    let manifest = parse_manifest(format, &content)?;
    Ok((manifest, content, format))
}

/// Declaration for a parsed manifest: runtime/SDK build
/// dependencies, manifest and source inputs, one unsigned bundle
/// output under the root layout other directory. Local inputs
/// are declared under the manifest's parent directory: flatpak-builder resolves them
/// relative to the manifest, so a nested manifest's inputs name
/// the files beside it, in source-tree-relative form. Recipe
/// containment is lexical here:
/// the recipe must name a file inside the source tree, and an
/// absolute recipe is reduced to its relative form only against
/// an absolute source tree. The backend entry points additionally
/// check canonical containment before reading the manifest, so a
/// symlinked recipe cannot escape the tree.
pub fn declaration(
    manifest: &Manifest,
    request: &BuildRequest,
) -> Result<Declaration, BackendError> {
    validate_arch(request.arch())?;
    manifest::validate_manifest(manifest)?;
    validate_manifest_paths(manifest, request.arch())?;
    let recipe = validated_recipe(request)?;
    let base = recipe.parent().unwrap_or(Path::new("")).to_owned();
    let mut inputs = vec![Input {
        name: "manifest".into(),
        source: InputSource::File(recipe),
    }];
    if let Some(metadata) = &manifest.metadata {
        inputs.push(Input {
            name: "metadata".into(),
            source: local_input(&base, Path::new(metadata)),
        });
    }
    for module in &manifest.modules {
        collect_sources(module, request.arch(), &base, &mut inputs)?;
    }
    Ok(Declaration {
        inputs,
        dependencies: vec![
            Dependency {
                name: format!("{}-v{}", manifest.sdk, manifest.runtime_version),
                constraint: None,
            },
            Dependency {
                name: format!("{}-v{}", manifest.runtime, manifest.runtime_version),
                constraint: None,
            },
        ],
        outputs: vec![Output {
            name: format!(
                "{}/{}",
                validate_argv_dir("other directory", request.root_layout().other())?,
                bundle_file_name(manifest, request.release())?
            ),
            kind: "flatpak-bundle".into(),
            name_is_placeholder: false,
        }],
        ..Default::default()
    })
}

/// Validate every manifest-provided local path active for
/// `arch`: metadata, module subdirectories, and source
/// destinations and local files. Declaration and both argv
/// builders run this so no entry point hands an escaping path
/// to the engine.
fn validate_manifest_paths(manifest: &Manifest, arch: &str) -> Result<(), BackendError> {
    if let Some(metadata) = &manifest.metadata {
        manifest::validate_source_path("metadata", Path::new(metadata))?;
    }
    for module in &manifest.modules {
        validate_module_paths(module, arch)?;
    }
    Ok(())
}

fn validate_module_paths(module: &Module, arch: &str) -> Result<(), BackendError> {
    if !module.is_active(arch) {
        return Ok(());
    }
    if let Some(subdir) = &module.subdir {
        manifest::validate_source_dir(
            &format!("module {:?} subdir", module.name),
            Path::new(subdir),
        )?;
    }
    for license_file in &module.license_files {
        manifest::validate_source_path(
            &format!("module {:?} license-files", module.name),
            Path::new(license_file),
        )?;
    }
    for nested in &module.modules {
        validate_module_paths(nested, arch)?;
    }
    for source in &module.sources {
        if source.is_active(arch) {
            validate_source_paths(module, source)?;
        }
    }
    Ok(())
}

fn validate_source_paths(module: &Module, source: &Source) -> Result<(), BackendError> {
    if let Some(dest) = &source.dest {
        manifest::validate_source_dir(
            &format!("module {:?} source dest", module.name),
            Path::new(dest),
        )?;
    }
    if let Some(dest_filename) = &source.dest_filename {
        manifest::validate_source_path(
            &format!("module {:?} source dest-filename", module.name),
            Path::new(dest_filename),
        )?;
    }
    // Every supplied local path is validated, even when a url
    // takes precedence for the declared input: the original
    // manifest is delegated to the engine either way.
    if let Some(path) = &source.path {
        manifest::validate_source_path(
            &format!("module {:?} source path", module.name),
            Path::new(path),
        )?;
    }
    for path in &source.paths {
        manifest::validate_source_path(
            &format!("module {:?} source paths", module.name),
            Path::new(path),
        )?;
    }
    if !source.mirror_urls.is_empty() {
        return Err(BackendError::Unsupported(format!(
            "flatpak module {:?}: mirror-urls is not supported",
            module.name
        )));
    }
    match source.kind.as_str() {
        "archive" | "file" => {
            archive_input(module, source, Path::new(""))?;
        }
        "patch" => {
            patch_inputs(module, source, Path::new(""))?;
        }
        other => {
            return Err(BackendError::Unsupported(format!(
                "flatpak module {:?}: source type {other:?} is not supported",
                module.name
            )));
        }
    }
    Ok(())
}

fn collect_sources(
    module: &Module,
    arch: &str,
    base: &Path,
    inputs: &mut Vec<Input>,
) -> Result<(), BackendError> {
    if !module.is_active(arch) {
        return Ok(());
    }
    for nested in &module.modules {
        collect_sources(nested, arch, base, inputs)?;
    }
    for source in &module.sources {
        if !source.is_active(arch) {
            continue;
        }
        let input_sources = match source.kind.as_str() {
            "archive" | "file" => vec![archive_input(module, source, base)?],
            "patch" => patch_inputs(module, source, base)?,
            other => {
                return Err(BackendError::Unsupported(format!(
                    "flatpak module {:?}: source type {other:?} is not supported",
                    module.name
                )));
            }
        };
        for input_source in input_sources {
            let index = inputs
                .iter()
                .filter(|input| input.name.starts_with("source:"))
                .count();
            inputs.push(Input {
                name: format!("source:{index}"),
                source: input_source,
            });
        }
    }
    Ok(())
}

/// Join a validated relative path onto a destination, dropping
/// `.` components so the result stays component-clean.
fn join_validated(base: &Path, relative: &Path) -> PathBuf {
    let mut joined = base.to_owned();
    for component in relative.components() {
        if let Component::Normal(part) = component {
            joined.push(part);
        }
    }
    joined
}

/// A manifest-local file declared in source-tree-relative form:
/// flatpak-builder resolves it relative to the manifest parent
/// (`base`), so the declared input carries that prefix.
fn local_input(base: &Path, path: &Path) -> InputSource {
    // Declared inputs are component-clean: a `./` spelling in the
    // manifest names the same file without the dot component.
    InputSource::File(join_validated(base, path))
}

fn archive_input(
    module: &Module,
    source: &Source,
    base: &Path,
) -> Result<InputSource, BackendError> {
    match (&source.url, &source.path) {
        (Some(url), _) => classify_url(module, url, base),
        (None, Some(path)) => {
            manifest::validate_source_path(
                &format!("module {:?} source path", module.name),
                Path::new(path),
            )?;
            Ok(local_input(base, Path::new(path)))
        }
        (None, None) => Err(BackendError::InvalidRecipe(format!(
            "flatpak module {:?}: {} source without url or path",
            module.name, source.kind
        ))),
    }
}

/// Patch sources name local files in `path` and/or `paths`.
fn patch_inputs(
    module: &Module,
    source: &Source,
    base: &Path,
) -> Result<Vec<InputSource>, BackendError> {
    if source.url.is_some() {
        return Err(BackendError::Unsupported(format!(
            "flatpak module {:?}: patch source with url is not supported",
            module.name
        )));
    }
    let mut paths: Vec<&String> = source.path.iter().collect();
    paths.extend(source.paths.iter());
    if paths.is_empty() {
        return Err(BackendError::InvalidRecipe(format!(
            "flatpak module {:?}: patch source without path or paths",
            module.name
        )));
    }
    paths
        .into_iter()
        .map(|path| {
            manifest::validate_source_path(
                &format!("module {:?} patch path", module.name),
                Path::new(path),
            )?;
            Ok(local_input(base, Path::new(path)))
        })
        .collect()
}

/// A local file named through a URL is declared verbatim, so
/// percent-encoding, query, and fragment forms are refused
/// instead of naming a different file than the URL resolves to.
fn validate_local_url(module: &Module, value: &str) -> Result<(), BackendError> {
    if value.contains(['%', '?', '#']) {
        Err(BackendError::InvalidRecipe(format!(
            "flatpak module {:?}: invalid local source url",
            module.name
        )))
    } else {
        Ok(())
    }
}

/// An `http(s)` URL is a declared URL input for the engine to
/// materialize host-side; a relative `file:` URL or a bare file
/// name is a local file. Any other scheme is unsupported.
fn classify_url(module: &Module, value: &str, base: &Path) -> Result<InputSource, BackendError> {
    if let Some(path) = value
        .get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("file:"))
        .and_then(|_| value.get(5..))
    {
        validate_local_url(module, path)?;
        manifest::validate_source_path(
            &format!("module {:?} source path", module.name),
            Path::new(path),
        )?;
        return Ok(local_input(base, Path::new(path)));
    }
    match url::Url::parse(value) {
        Ok(url) => match url.scheme() {
            "http" | "https" => {
                // The declared URL is the manifest value verbatim
                // (the engine matches inputs by exact string), so
                // validation only judges it: no credentials, no
                // form URL parsing would silently rewrite.
                validate_declared_source_url(
                    &format!("flatpak module {:?} source", module.name),
                    value,
                    &["http", "https"],
                )?;
                Ok(InputSource::Url(value.to_owned()))
            }
            "file" => {
                let path = url.to_file_path().map_err(|()| {
                    BackendError::InvalidRecipe(format!(
                        "flatpak module {:?}: invalid file url",
                        module.name
                    ))
                })?;
                manifest::validate_source_path(
                    &format!("module {:?} source path", module.name),
                    &path,
                )?;
                Ok(local_input(base, &path))
            }
            scheme => Err(BackendError::Unsupported(format!(
                "flatpak module {:?}: source url scheme {scheme:?} is not supported",
                module.name
            ))),
        },
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            validate_local_url(module, value)?;
            manifest::validate_source_path(
                &format!("module {:?} source path", module.name),
                Path::new(value),
            )?;
            Ok(local_input(base, Path::new(value)))
        }
        Err(_) => Err(BackendError::InvalidRecipe(format!(
            "flatpak module {:?}: invalid source url",
            module.name
        ))),
    }
}

/// Layout-derived paths a plan builds in: the bundle under the
/// layout other directory, the flatpak-builder build directory
/// and OSTree repo under the layout build directory.
struct LayoutPaths {
    other_dir: PathBuf,
    other_posix: String,
    build_dir: PathBuf,
    repo_dir: PathBuf,
    state_dir: PathBuf,
}

impl LayoutPaths {
    fn from_layout(
        layout: &buildcrab_core::contract::RootLayout,
        reserve_shim: bool,
    ) -> Result<Self, BackendError> {
        let other_dir = layout.other().to_owned();
        let other_posix = validate_argv_dir("other directory", &other_dir)?;
        let build_dir = layout.build().join(BUILD_DIR);
        validate_argv_dir("build directory", &build_dir)?;
        let repo_dir = layout.build().join(REPO_DIR);
        validate_argv_dir("repo directory", &repo_dir)?;
        // flatpak-builder --force-clean wipes the build
        // directory, and the other directory is collected as
        // artifacts: sources, build, repo, and other must be
        // disjoint, or the build deletes its inputs/output or
        // pollutes the collected directory.
        let dirs: [(&str, &Path); 4] = [
            ("sources directory", layout.sources()),
            ("build directory", &build_dir),
            ("repo directory", &repo_dir),
            ("other directory", &other_dir),
        ];
        for (index, (what, dir)) in dirs.iter().enumerate() {
            for (earlier_what, earlier) in &dirs[..index] {
                if dir.starts_with(earlier) || earlier.starts_with(dir) {
                    return Err(BackendError::Unsupported(format!(
                        "flatpak {what} overlaps the {earlier_what} in the \
                         root layout"
                    )));
                }
            }
        }
        // The remaining layout directories are engine-owned; the
        // force-cleaned build directory, the OSTree repo the
        // builder exports to, and the collected other directory
        // must not contain or be contained by them.
        for (what, dir) in [
            ("home directory", layout.home()),
            ("rpms directory", layout.rpms()),
            ("srpms directory", layout.srpms()),
        ] {
            for (earlier_what, earlier) in [
                ("build directory", &build_dir),
                ("repo directory", &repo_dir),
                ("other directory", &other_dir),
            ] {
                if dir.starts_with(earlier) || earlier.starts_with(dir) {
                    return Err(BackendError::Unsupported(format!(
                        "flatpak {what} overlaps the {earlier_what} in the \
                         root layout"
                    )));
                }
            }
        }
        // The builder state directory under the layout
        // build directory is written by every plan shape,
        // and the bwrap shim directory by the rpm-closure
        // shape (the only shape carrying the shim config
        // file, `reserve_shim`): a layout directory inside
        // a reserved directory (or containing it) would be
        // polluted by builder state or overwritten by the
        // shim config file. Shapes that never write the
        // shim do not reserve its directory.
        let state_dir = layout.build().join(".flatpak-builder");
        validate_argv_dir("builder state directory", &state_dir)?;
        let shim_dir = Path::new(BWRAP_SHIM_PATH.trim_start_matches('/'))
            .parent()
            .expect("shim path has a parent directory")
            .to_owned();
        let mut reserved_dirs: Vec<(&str, &Path)> = vec![("builder state directory", &state_dir)];
        if reserve_shim {
            reserved_dirs.push(("bwrap shim directory", &shim_dir));
        }
        for (what, reserved) in reserved_dirs {
            for (dir_what, dir) in [
                ("sources directory", layout.sources()),
                ("build directory", build_dir.as_path()),
                ("repo directory", repo_dir.as_path()),
                ("other directory", other_dir.as_path()),
                ("home directory", layout.home()),
                ("rpms directory", layout.rpms()),
                ("srpms directory", layout.srpms()),
            ] {
                if dir.starts_with(reserved) || reserved.starts_with(dir) {
                    return Err(BackendError::Unsupported(format!(
                        "flatpak {what} overlaps the {dir_what} in the \
                         root layout"
                    )));
                }
            }
        }
        Ok(Self {
            other_dir,
            other_posix,
            build_dir,
            repo_dir,
            state_dir,
        })
    }
}

/// A layout directory as a root-relative POSIX argv path. The
/// layout is caller data: an option-shaped first component would
/// reach flatpak-builder as a flag, and glob characters in the
/// other directory would turn the artifact spec pattern into a
/// different match than the declared bundle path.
fn validate_argv_dir(what: &str, path: &Path) -> Result<String, BackendError> {
    let posix = buildcrab_core::backend::posix_path(path)?;
    if posix.is_empty()
        || posix.starts_with('-')
        || posix.contains(['*', '?', '[', ']', '{', '}', '\\'])
    {
        return Err(BackendError::Unsupported(format!(
            "flatpak {what} is not a plain root-relative directory"
        )));
    }
    Ok(posix)
}

/// Environment pinning every flatpak installation directory
/// inside the prepared root: the system directory the staged
/// bundles install into, plus the user and configuration
/// directories the clean steps empty, so no user or extra
/// system installation can shadow the staged refs at builder
/// lookup. Extra installations are read from the pinned
/// configuration directory (`FLATPAK_CONFIG_DIR` honoured by
/// flatpak's config-dir lookup), never the stock
/// `/etc/flatpak/installations.d`, so only the pinned
/// directory's `installations.d` is cleaned. The values are
/// root-relative paths: the executor resolves them against
/// the root as the step sees it (container mount point or
/// prepared root directory), never the host layout root, and
/// refuses an expansion-unsafe resolved prefix before the
/// step runs.
fn installation_env() -> BTreeMap<String, StepText> {
    [
        ("FLATPAK_SYSTEM_DIR", SYSTEM_DIR),
        ("FLATPAK_USER_DIR", USER_DIR),
        ("FLATPAK_CONFIG_DIR", CONFIG_DIR),
    ]
    .into_iter()
    .map(|(key, dir)| {
        (
            key.into(),
            StepText::root_path(
                PosixPath::new(format!("/{dir}")).expect("installation directory is a plain path"),
            ),
        )
    })
    .collect()
}

/// The flatpak reproducible profile environment for the
/// builder and bundle steps, when an epoch is declared.
/// Without a declared epoch the map is empty and no
/// profile is invented.
fn reproducible_step_env(
    request: &BuildRequest,
) -> Result<BTreeMap<String, StepText>, BackendError> {
    match request.source_date_epoch() {
        Some(epoch) => Ok(
            buildcrab_core::reproducible::flatpak_profile_environment(epoch)
                .map_err(|error| BackendError::Unsupported(error.to_string()))?
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect(),
        ),
        None => Ok(BTreeMap::new()),
    }
}

/// Judge the manifest `build-options` env carriers
/// against the reproducible profile: an entry naming a
/// canonical profile key (`SOURCE_DATE_EPOCH`, `TZ`,
/// locale, hostname, hash seeds) with a value other than
/// the profile value refuses naming the key, at top
/// level and in every module active for the arch, nested
/// included, in the flat mapping and in the `arch`
/// entry for the request arch (per-arch build-options
/// override the main ones for that arch, so the flat
/// mapping alone does not judge the build). `secret-env`
/// transfers a host variable into the
/// build-commands/post-install environment, in
/// `build-options` or directly on a module: the value is
/// host-side and unjudged, so any canonical name refuses
/// under a declared epoch. `build-args` are extra
/// options passed to `flatpak build`, so a canonical
/// `--env=` / `--unset-env=` carrier there judges the
/// same way in the same scopes, an unparsable carrier
/// fails closed, and `--env-fd=` fails closed because
/// the environment it reads cannot be judged. A
/// consistent value passes; a non-canonical key is the recipe's own
/// environment and passes; other-arch entries and
/// inactive modules never reach the sandbox and pass.
/// The builder applies build-options env inside the
/// module sandbox, so an inconsistent entry would
/// override the profile where the payload is built,
/// whatever order the builder itself stamps the epoch
/// in.
fn judge_manifest_profile_env(
    manifest: &Manifest,
    arch: &str,
    epoch: u64,
) -> Result<(), BackendError> {
    let profile = buildcrab_core::reproducible::flatpak_profile_environment(epoch)
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    judge_build_options(&manifest.build_options, arch, &profile, "manifest")?;
    fn judge_modules(
        modules: &[Module],
        arch: &str,
        profile: &BTreeMap<String, String>,
    ) -> Result<(), BackendError> {
        for module in modules {
            if !module.is_active(arch) {
                continue;
            }
            let module_where = format!("module {:?}", module.name);
            judge_build_options(&module.build_options, arch, profile, &module_where)?;
            judge_profile_secret_env(&module.secret_env, profile, &module_where)?;
            judge_modules(&module.modules, arch, profile)?;
        }
        Ok(())
    }
    judge_modules(&manifest.modules, arch, &profile)
}

/// Whether a manifest env value carries the profile value
/// for its key: the exact string, or a number spelling the
/// same digits (an unquoted epoch or hash seed in YAML).
/// Anything else is a non-profile value.
fn profile_env_value_consistent(value: &serde_json::Value, expected: &str) -> bool {
    match value {
        serde_json::Value::String(text) => text == expected,
        serde_json::Value::Number(number) => {
            number.as_u64().is_some_and(|n| n.to_string() == expected)
        }
        _ => false,
    }
}

/// Judge the provider-owns-root sandbox env carrier under
/// a declared epoch. Provider mode stages no rewritten
/// manifest, and flatpak-builder spells no CLI env
/// carrier, so the canonical profile reaches the module
/// sandbox only when the manifest already carries every
/// canonical key in every active scope itself: top-level
/// `build-options.env`, its request-arch entry when one
/// travels, every active module's `build-options.env`
/// (nested included), and each module's request-arch
/// entry. The carrier does not rest on the builder
/// merging env across scopes. A scope missing any key
/// refuses naming the scope and the missing keys instead
/// of building with flatpak-builder's sandbox defaults
/// stamped reproducible.
fn judge_provider_sandbox_env(
    manifest: &Manifest,
    arch: &str,
    epoch: u64,
) -> Result<(), BackendError> {
    let profile = buildcrab_core::reproducible::flatpak_profile_environment(epoch)
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    fn scopes<'a>(
        options: &'a BuildOptions,
        arch: &str,
        where_: String,
        out: &mut Vec<(String, &'a BTreeMap<String, serde_json::Value>)>,
    ) {
        out.push((where_.clone(), &options.env));
        if let Some(arch_options) = options.arch.get(arch) {
            out.push((format!("{where_} arch {arch:?}"), &arch_options.env));
        }
    }
    fn module_scopes<'a>(
        modules: &'a [Module],
        arch: &str,
        out: &mut Vec<(String, &'a BTreeMap<String, serde_json::Value>)>,
    ) {
        for module in modules {
            if !module.is_active(arch) {
                continue;
            }
            scopes(
                &module.build_options,
                arch,
                format!("module {:?}", module.name),
                out,
            );
            module_scopes(&module.modules, arch, out);
        }
    }
    let mut all = Vec::new();
    scopes(
        &manifest.build_options,
        arch,
        "manifest".to_owned(),
        &mut all,
    );
    module_scopes(&manifest.modules, arch, &mut all);
    let missing: Vec<String> = all
        .iter()
        .filter_map(|(where_, env)| {
            let keys: Vec<&str> = profile
                .iter()
                .filter(|(key, expected)| {
                    !env.get(*key)
                        .is_some_and(|value| profile_env_value_consistent(value, expected))
                })
                .map(|(key, _)| key.as_str())
                .collect();
            (!keys.is_empty()).then(|| format!("{where_} build-options env: {}", keys.join(", ")))
        })
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!(
            "flatpak provider-owns-root plan cannot stage the reproducible \
             profile environment into the module sandbox: the manifest \
             does not carry every canonical key in every active \
             build-options env scope ({}), and flatpak-builder spells no \
             CLI env carrier; refusing under the declared \
             source_date_epoch instead of building with sandbox defaults \
             (engine-root stages a rewritten manifest carrying the \
             profile in every active scope, or the manifest carries \
             every canonical key in every active scope itself)",
            missing.join("; ")
        )))
    }
}

fn judge_build_options(
    options: &BuildOptions,
    arch: &str,
    profile: &BTreeMap<String, String>,
    where_: &str,
) -> Result<(), BackendError> {
    judge_profile_env(&options.env, profile, where_)?;
    judge_profile_secret_env(
        &options.secret_env,
        profile,
        &format!("{where_} build-options"),
    )?;
    judge_profile_build_args(&options.build_args, profile, where_)?;
    if let Some(arch_options) = options.arch.get(arch) {
        let arch_where = format!("{where_} arch {arch:?}");
        if !arch_options.arch.is_empty() {
            // An arch mapping inside the arch-scoped
            // mapping is not a documented shape; refuse
            // rather than guess which entry the builder
            // applies.
            return Err(BackendError::Unsupported(format!(
                "flatpak {arch_where} build-options carries a nested arch \
                 mapping; refusing instead of building stamped reproducible \
                 with an unjudged override"
            )));
        }
        judge_profile_env(&arch_options.env, profile, &arch_where)?;
        judge_profile_secret_env(
            &arch_options.secret_env,
            profile,
            &format!("{arch_where} build-options"),
        )?;
        judge_profile_build_args(&arch_options.build_args, profile, &arch_where)?;
    }
    Ok(())
}

fn judge_profile_env(
    env: &BTreeMap<String, serde_json::Value>,
    profile: &BTreeMap<String, String>,
    where_: &str,
) -> Result<(), BackendError> {
    for (key, value) in env {
        let Some(expected) = profile.get(key) else {
            continue;
        };
        if !profile_env_value_consistent(value, expected) {
            return Err(BackendError::Unsupported(format!(
                "flatpak {where_} build-options env {key} is inconsistent \
                 with the reproducible profile value {expected:?}; refusing \
                 instead of building stamped reproducible with an override"
            )));
        }
    }
    Ok(())
}

/// Judge `secret-env`: a canonical key transferred from
/// the host environment refuses naming the key, because
/// the transferred value is host-side and cannot be
/// shown consistent with the profile; a non-string entry
/// or a name that is not a plain variable name cannot be
/// judged and fails closed. Non-canonical names are the
/// recipe's own transfer and pass.
fn judge_profile_secret_env(
    names: &[serde_json::Value],
    profile: &BTreeMap<String, String>,
    where_: &str,
) -> Result<(), BackendError> {
    for name in names {
        let Some(name) = name.as_str().filter(|name| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) else {
            return Err(BackendError::Unsupported(format!(
                "flatpak {where_} secret-env entry is not a plain \
                 variable name and cannot be judged; refusing instead \
                 of building stamped reproducible with an unjudged \
                 host transfer"
            )));
        };
        if profile.contains_key(name) {
            return Err(BackendError::Unsupported(format!(
                "flatpak {where_} secret-env {name} transfers a \
                 canonical profile key from the host environment; \
                 refusing instead of building stamped reproducible \
                 with an override"
            )));
        }
    }
    Ok(())
}

/// Judge `build-args` `--env` / `--unset-env` carriers
/// (both `--env=KEY=value` and the separate-argument
/// form `flatpak build` also accepts) against the
/// profile. `--env-fd` reads the environment from a
/// file descriptor, so its contents cannot be judged
/// and it fails closed in either form. A carrier that
/// cannot be parsed, or an entry that is not a string
/// at all, fails closed:
/// the carrier reaches the sandbox, so passing it
/// unjudged would stamp the build reproducible with an
/// override the judge never saw. Arguments after `--`
/// are not options and pass.
fn judge_profile_build_args(
    build_args: &[serde_json::Value],
    profile: &BTreeMap<String, String>,
    where_: &str,
) -> Result<(), BackendError> {
    let unparsable = |detail: &str| {
        BackendError::Unsupported(format!(
            "flatpak {where_} build-options build-args {detail}; refusing \
             instead of building stamped reproducible with an unjudged \
             env carrier"
        ))
    };
    let mut args = build_args.iter();
    while let Some(entry) = args.next() {
        let Some(arg) = entry.as_str() else {
            return Err(unparsable("entry is not a string"));
        };
        if arg == "--" {
            break;
        }
        let (unset, payload) = if let Some(payload) = arg.strip_prefix("--env=") {
            (false, payload.to_owned())
        } else if let Some(payload) = arg.strip_prefix("--unset-env=") {
            (true, payload.to_owned())
        } else if arg == "--env" || arg == "--unset-env" {
            let payload = args
                .next()
                .and_then(|entry| entry.as_str())
                .filter(|payload| !payload.starts_with('-'))
                .ok_or_else(|| unparsable(&format!("{arg} carries no value")))?;
            (arg == "--unset-env", payload.to_owned())
        } else if arg == "--env-fd" || arg.starts_with("--env-fd=") {
            return Err(unparsable(
                "--env-fd carries environment that cannot be judged",
            ));
        } else if arg.starts_with("--env") || arg.starts_with("--unset-env") {
            return Err(unparsable("env carrier is not a judged form"));
        } else {
            continue;
        };
        if unset {
            if payload.is_empty()
                || payload.contains('=')
                || payload.chars().any(char::is_whitespace)
            {
                return Err(unparsable("--unset-env names no plain key"));
            }
            if profile.contains_key(&payload) {
                return Err(BackendError::Unsupported(format!(
                    "flatpak {where_} build-options build-args \
                     --unset-env={payload} removes a canonical profile key; \
                     refusing instead of building stamped reproducible \
                     with an override"
                )));
            }
        } else {
            let Some((key, value)) = payload.split_once('=') else {
                // Name a plain key, never echo a value.
                let detail = if !payload.is_empty()
                    && payload
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    format!("--env={payload} carries no value for {payload}")
                } else {
                    "--env carries no value".to_owned()
                };
                return Err(unparsable(&detail));
            };
            if key.is_empty() || key.chars().any(char::is_whitespace) {
                return Err(unparsable("--env names no plain key"));
            }
            if let Some(expected) = profile.get(key)
                && value != expected
            {
                return Err(BackendError::Unsupported(format!(
                    "flatpak {where_} build-options build-args env {key} \
                         is inconsistent with the reproducible profile value \
                         {expected:?}; refusing instead of building stamped \
                         reproducible with an override"
                )));
            }
        }
    }
    Ok(())
}

/// The pinned installation directories are written,
/// cleaned, and read by the install and builder steps:
/// they must not overlap the directories the builder
/// force-cleans, exports to, collects from, or reads
/// sources from, nor the engine-owned home/rpms/srpms
/// trees the clean steps would recursively remove.
/// Checked before either resolved shape dispatches: the
/// all-rpm closure cleans the user installation exactly
/// like the staged pair, so a layout placing home under
/// `var/lib/flatpak-user` refuses in both shapes.
fn validate_pinned_overlap(
    request: &BuildRequest,
    paths: &LayoutPaths,
) -> Result<(), BackendError> {
    for pinned in [SYSTEM_DIR, USER_DIR, CONFIG_DIR] {
        let pinned_dir = Path::new(pinned);
        for (what, dir) in [
            ("sources directory", request.root_layout().sources()),
            ("build directory", paths.build_dir.as_path()),
            ("repo directory", paths.repo_dir.as_path()),
            ("other directory", paths.other_dir.as_path()),
            ("home directory", request.root_layout().home()),
            ("rpms directory", request.root_layout().rpms()),
            ("srpms directory", request.root_layout().srpms()),
        ] {
            if pinned_dir.starts_with(dir) || dir.starts_with(pinned_dir) {
                return Err(BackendError::Unsupported(format!(
                    "flatpak installation directory {pinned} overlaps the \
                     {what} in the root layout"
                )));
            }
        }
    }
    Ok(())
}

/// The install plan plus which resolved shape produced it:
/// the staged-bundle pair installs the pair into the pinned
/// system directory; the rpm closure unpacks the tarballs
/// there. Both pin the installation directories on the
/// builder step.
struct RuntimeInstall {
    plan: InstallPlan,
    bundle_pair: bool,
}

/// The resolved-dependency shape a request carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DependencyShape {
    /// No resolved dependencies: the prepared root must
    /// already hold the refs.
    None,
    /// Every dependency an `.rpm`: the OBS base closure.
    RpmClosure,
    /// No `.rpm` dependency: the staged-bundle pair.
    StagedBundle,
}

/// Dependency shape and flag validation, shared by
/// `validate_init` and plan so a refusal plan would make
/// lands before an adapter adopts the root. A mixed shape
/// refuses naming it. Closure flags select install phases;
/// the staged-bundle pair has no phase semantics, so a
/// flag there refuses instead of being silently ignored
/// (a noinstall pair would still install).
fn validate_dependency_shape_flags(
    request: &BuildRequest,
) -> Result<DependencyShape, BackendError> {
    if request.dependencies().is_empty() {
        return Ok(DependencyShape::None);
    }
    let suffix = |dependency: &buildcrab_core::contract::DependencyRef| {
        dependency
            .location()
            .and_then(|location| location.file_name())
            .and_then(|name| name.to_str())
            .and_then(|name| name.rsplit_once('.').map(|(_, suffix)| suffix.to_owned()))
    };
    let rpm = request
        .dependencies()
        .iter()
        .filter(|dependency| suffix(dependency).as_deref() == Some("rpm"))
        .count();
    if rpm == request.dependencies().len() {
        validate_dependency_flags(request, CLOSURE_DEPENDENCY_FLAGS)?;
        Ok(DependencyShape::RpmClosure)
    } else if rpm > 0 {
        Err(BackendError::Unsupported(
            "flatpak dependencies mix the rpm closure and staged-bundle shapes; \
             resolve one shape or the other"
                .into(),
        ))
    } else {
        validate_dependency_flags(request, &[])?;
        Ok(DependencyShape::StagedBundle)
    }
}

/// The declared runtime/SDK pair in the closure, judged
/// whole: each resolved exactly once and installed. A
/// missing pair leaves the builder without refs, a
/// duplicated pair names two tarballs for one ref, and a
/// `noinstall` pair's tarball would never reach the root.
/// Shared by `validate_init` (before root adoption) and
/// the closure install plan, so both surfaces refuse the
/// same requests with the same refusal.
fn validate_closure_pair(manifest: &Manifest, request: &BuildRequest) -> Result<(), BackendError> {
    for (what, id) in [("runtime", &manifest.runtime), ("SDK", &manifest.sdk)] {
        let name = format!("{id}-v{}", manifest.runtime_version);
        let resolved: Vec<_> = request
            .dependencies()
            .iter()
            .filter(|dependency| dependency.name() == name)
            .collect();
        match resolved.as_slice() {
            [] => {
                return Err(BackendError::Unsupported(format!(
                    "flatpak {what} dependency {name:?} is not resolved in the \
                     rpm closure; the tarball package must be in the closure"
                )));
            }
            [only] => {
                if only.is_noinstall() {
                    return Err(BackendError::Unsupported(format!(
                        "flatpak {what} dependency {name:?} is noinstall; its \
                         tarball would never reach the root"
                    )));
                }
            }
            _ => {
                return Err(BackendError::Unsupported(format!(
                    "flatpak {what} dependency {name:?} is resolved more than once"
                )));
            }
        }
    }
    Ok(())
}

/// Install plan for the resolved dependencies, or `None`
/// when none are resolved and the prepared root must already
/// hold the refs. Two resolved shapes install: the OBS rpm
/// closure (every dependency an `.rpm`: the base system,
/// flatpak-builder, and the runtime/SDK tarball packages,
/// installed cumulated and unpacked stock-shaped) and the
/// staged-bundle pair below. A mixed or other shape refuses
/// naming it: staging half of each would build against
/// whatever runtime the root already holds. Exactly the declared pair installs,
/// staged as `.flatpak` bundles under `deps/`, runtime before
/// SDK: clean steps first uninstall every ref the root's
/// system and user directories already hold and remove any
/// extra-installation configuration, so the staged pair is
/// the only content the builder can find. `flatpak install
/// --bundle` is offline and the bundle itself carries the ref
/// it installs, so a bundle for another ref installs under
/// that other ref and the builder lookup for the declared
/// ref then fails instead of building against the wrong
/// runtime/SDK. `--reinstall` replaces any pre-held copy of
/// the ref the clean step left: plain install ignores an
/// already-installed ref, so the builder would use whatever
/// commit the root already held instead of the staged one.
/// `--no-deps` and `--no-related` keep the install from
/// fetching the runtime dependency or related extensions
/// from a remote. An undeclared, duplicated, missing, or
/// non-bundle dependency refuses naming the construct: staging
/// it under `deps/` with nothing consuming it would build
/// against whatever runtime the root already holds.
fn runtime_install_plan(
    manifest: &Manifest,
    request: &BuildRequest,
    paths: &LayoutPaths,
) -> Result<Option<RuntimeInstall>, BackendError> {
    if request.dependencies().is_empty() {
        return Ok(None);
    }
    validate_pinned_overlap(request, paths)?;
    if validate_dependency_shape_flags(request)? == DependencyShape::RpmClosure {
        return rpm_closure_install_plan(manifest, request).map(Some);
    }
    let expected = [
        (
            "install-runtime",
            manifest.runtime.as_str(),
            format!("{}-v{}", manifest.runtime, manifest.runtime_version),
        ),
        (
            "install-sdk",
            manifest.sdk.as_str(),
            format!("{}-v{}", manifest.sdk, manifest.runtime_version),
        ),
    ];
    let staged = staged_dependencies(request)?;
    let mut files: [Option<String>; 2] = [None, None];
    for (_, dependency, path) in &staged {
        let Some(index) = expected
            .iter()
            .position(|(_, _, name)| name == dependency.name())
        else {
            return Err(BackendError::Unsupported(format!(
                "flatpak dependency {:?} is not the declared runtime/SDK \
                 pair {}/{} version {}; only that pair installs",
                dependency.name(),
                manifest.runtime,
                manifest.sdk,
                manifest.runtime_version
            )));
        };
        if files[index].is_some() {
            return Err(BackendError::Unsupported(format!(
                "flatpak runtime/SDK dependency {:?} is resolved more than once",
                dependency.name()
            )));
        }
        let bundle = dependency
            .location()
            .and_then(|location| location.file_name())
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".flatpak"));
        if !bundle {
            return Err(BackendError::Unsupported(format!(
                "flatpak runtime/SDK dependency {:?} is not staged as a \
                 .flatpak bundle; RPM/tarball runtime unpack is not supported",
                dependency.name()
            )));
        }
        files[index] = Some(buildcrab_core::backend::posix_path(path)?);
    }
    // Clean first: every ref the system and user directories
    // already hold goes, and any extra-installation
    // configuration with it, so a wrong-ref bundle cannot
    // leave a pre-held declared ref for the builder to find
    // and no sibling installation can shadow the staged pair.
    // Uninstalling from an empty installation succeeds.
    let mut steps = vec![
        Step::install(
            "clean-system",
            InstallPhase::Bulk,
            BuildCommand::new(
                "flatpak",
                vec![
                    "uninstall".into(),
                    "--system".into(),
                    "--all".into(),
                    "--noninteractive".into(),
                    "--assumeyes".into(),
                ],
            )?,
        )
        .with_env(installation_env()),
        Step::install(
            "clean-user",
            InstallPhase::Bulk,
            BuildCommand::new(
                "flatpak",
                vec![
                    "uninstall".into(),
                    "--user".into(),
                    "--all".into(),
                    "--noninteractive".into(),
                    "--assumeyes".into(),
                ],
            )?,
        )
        .with_env(installation_env()),
        Step::install(
            "clean-config",
            InstallPhase::Bulk,
            BuildCommand::new(
                "rm",
                vec!["-rf".into(), format!("{CONFIG_DIR}/installations.d")],
            )?,
        )
        .with_env(installation_env()),
    ];
    for ((id, ref_id, _), file) in expected.iter().zip(files) {
        let Some(file) = file else {
            return Err(BackendError::Unsupported(format!(
                "flatpak runtime/SDK dependency runtime/{}/{}/{} is not \
                 resolved; both the runtime and the SDK bundle install \
                 or neither does",
                ref_id,
                request.arch(),
                manifest.runtime_version
            )));
        };
        steps.push(
            Step::install(
                *id,
                InstallPhase::Bulk,
                BuildCommand::new(
                    "flatpak",
                    vec![
                        "install".into(),
                        "--system".into(),
                        "--bundle".into(),
                        "--reinstall".into(),
                        "--noninteractive".into(),
                        "--assumeyes".into(),
                        "--no-deps".into(),
                        "--no-related".into(),
                        format!("--arch={}", request.arch()),
                        file,
                    ],
                )?,
            )
            .with_env(installation_env()),
        );
    }
    Ok(Some(RuntimeInstall {
        plan: InstallPlan::new(steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        bundle_pair: true,
    }))
}

/// The OBS closure shape: install the cumulated rpm set
/// (shared with the rpm backend), then unpack the declared
/// runtime/SDK tarballs from `var/lib/flatpak/tars` into
/// `var/lib/flatpak/runtime`, the stock
/// `call-flatpak-builder` shape. The declared pair must be
/// resolved exactly once each and installed (a `noinstall`
/// pair leaves the builder without refs); every other
/// closure member is base-system data the solver resolved.
fn rpm_closure_install_plan(
    manifest: &Manifest,
    request: &BuildRequest,
) -> Result<RuntimeInstall, BackendError> {
    validate_closure_pair(manifest, request)?;
    let mut steps = super::rpm_closure_install_steps(request, request.source_date_epoch())?;
    // Clean pre-held refs and extra-installation config
    // before unpacking: tar merges over a stale runtime
    // tree, and a user/extra installation could shadow the
    // declared refs at builder lookup.
    for (id, path) in [
        ("clean-runtime", format!("{SYSTEM_DIR}/runtime")),
        ("clean-user-installation", USER_DIR.to_owned()),
        (
            "clean-extra-installations",
            format!("{CONFIG_DIR}/installations.d"),
        ),
    ] {
        steps.push(Step::install(
            id,
            InstallPhase::Finalize,
            BuildCommand::new("rm", vec!["-rf".into(), path])?,
        ));
    }
    // The pinned user directory itself must exist for the
    // ownership hand-over; recreate it empty after cleaning.
    steps.push(Step::install(
        "user-dir",
        InstallPhase::Finalize,
        BuildCommand::new("mkdir", vec!["-p".into(), USER_DIR.to_owned()])?,
    ));
    steps.push(Step::install(
        "runtime-dir",
        InstallPhase::Finalize,
        BuildCommand::new("mkdir", vec!["-p".into(), format!("{SYSTEM_DIR}/runtime")])?,
    ));
    for (id, ref_id) in [
        ("unpack-runtime", &manifest.runtime),
        ("unpack-sdk", &manifest.sdk),
    ] {
        steps.push(super::tar_extract_step(
            id.to_owned(),
            InstallPhase::Finalize,
            "flatpak runtime",
            PosixPath::new(format!(
                "/{SYSTEM_DIR}/tars/{ref_id}-{}.tar.gz",
                manifest.runtime_version
            ))
            .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            PosixPath::new(format!("/{SYSTEM_DIR}/runtime"))
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
            &[],
        ));
    }
    Ok(RuntimeInstall {
        plan: InstallPlan::new(steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        bundle_pair: false,
    })
}

/// Bind the manifest runtime, SDK, and runtime version to the
/// request distro and release. The plan may only build against
/// exactly this runtime — installed from the staged bundles
/// or already held by the prepared root: the distro
/// id is the manifest runtime id, the distro release is the
/// runtime version, and the SDK is the runtime's `Sdk`
/// counterpart (`org.example.Platform` / `org.example.Sdk`).
/// Anything else is unsupported rather than a build against
/// whatever runtime the root happens to hold. Declaration is
/// not bound: it is how the solver learns the dependencies.
fn validate_runtime_binding(
    manifest: &Manifest,
    request: &BuildRequest,
) -> Result<(), BackendError> {
    let counterpart = manifest
        .runtime
        .strip_suffix(".Platform")
        .map(|prefix| format!("{prefix}.Sdk"));
    let bound = counterpart.as_deref() == Some(manifest.sdk.as_str())
        && request.distro().id() == manifest.runtime
        && request.distro().release() == Some(manifest.runtime_version.as_str());
    if bound {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!(
            "flatpak runtime/SDK {}/{} version {} is not bound to the \
             request distro/release; the distro id must be the runtime \
             id, the distro release the runtime version, and the SDK \
             the runtime Sdk counterpart",
            manifest.runtime, manifest.sdk, manifest.runtime_version
        )))
    }
}

/// A staged rewrite of the manifest: the effective
/// manifest with active URL sources localised and, under
/// a declared epoch, the canonical profile injected into
/// every active `build-options.env` scope, the staging entries for
/// the materialized URL files, and the rewritten manifest
/// as a config file beside the recipe.
struct StagedManifestRewrite {
    manifest: Manifest,
    staging: Vec<StagingEntry>,
    config: ConfigFile,
    manifest_path: PathBuf,
}

/// Inject the canonical profile into one typed
/// build-options scope and its existing request-arch
/// entry, merged over the entries already there: a
/// consistent canonical entry stays as written, a
/// recipe-own entry carries over. The arch entry is
/// never created where none travels: creating one
/// could override the flat options under replace
/// semantics, the merge judgement this injection
/// exists to avoid.
fn inject_typed_profile(
    options: &mut BuildOptions,
    profile: &BTreeMap<String, String>,
    arch: &str,
) {
    for (key, value) in profile {
        options
            .env
            .entry(key.clone())
            .or_insert_with(|| serde_json::Value::String(value.clone()));
    }
    if let Some(arch_options) = options.arch.get_mut(arch) {
        for (key, value) in profile {
            arch_options
                .env
                .entry(key.clone())
                .or_insert_with(|| serde_json::Value::String(value.clone()));
        }
    }
}

/// Stage a rewritten manifest when the plan needs one:
/// active archive/file URL sources localise to staged
/// local files, and a declared `source_date_epoch`
/// injects the canonical profile into every active
/// `build-options.env` scope, the carrier that reaches
/// the module sandbox without resting on env merging
/// across scopes. Both rewrites land in the one staged
/// manifest, never two. The materialized file for each
/// distinct active URL stages beside the manifest under
/// a claimed name no source-tree or declared local file
/// carries, and the staged copy names that file as the
/// source `path` in place of the `url`. The profile
/// injection merges over the entries already there: a
/// consistent canonical entry stays as written (the
/// caller judged the recipe as written first, so an
/// inconsistent entry already refused naming the key),
/// a recipe-own entry carries over, and every other key
/// is preserved through the generic value rewrite. The
/// rewritten text must re-parse to the effective
/// manifest, whose typed build-options scopes carry the
/// same merged profile; a manifest shape the rewrite
/// cannot carry whole (a merge-key source or carrier, a
/// non-string key) refuses instead of building from a
/// different manifest than the recipe describes.
/// Inactive sources stage nothing; one naming an active
/// URL localises with it, any other stays as written for
/// the builder to skip. `None` when neither rewrite
/// applies: the recipe delegates as written, the
/// epoch-less stock shape exactly.
fn staged_manifest_rewrite(
    manifest: &Manifest,
    text: &str,
    format: ManifestFormat,
    request: &BuildRequest,
    recipe: &Path,
    declaration: &Declaration,
) -> Result<Option<StagedManifestRewrite>, BackendError> {
    let mut urls: Vec<String> = Vec::new();
    for module in &manifest.modules {
        collect_active_urls(module, request.arch(), &mut urls)?;
    }
    let profile = match request.source_date_epoch() {
        Some(epoch) => Some(
            buildcrab_core::reproducible::flatpak_profile_environment(epoch)
                .map_err(|error| BackendError::Unsupported(error.to_string()))?,
        ),
        None => None,
    };
    if urls.is_empty() && profile.is_none() {
        return Ok(None);
    }
    let base = recipe.parent().unwrap_or(Path::new("")).to_owned();
    // Names beside the manifest the staged files must not
    // claim: declared local inputs there, whether or not
    // the caller staged them, and each name claimed here.
    // A name already in the source tree is likewise taken:
    // staging over it would overwrite a staged source file.
    let mut taken: Vec<String> = declaration
        .inputs
        .iter()
        .filter_map(|input| match &input.source {
            InputSource::File(path) if path.parent() == Some(base.as_path()) => path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned),
            _ => None,
        })
        .collect();
    let claim = |taken: &mut Vec<String>, candidate: String| -> String {
        let mut name = candidate.clone();
        let mut attempt = 0;
        while taken.iter().any(|seen| seen == &name)
            || request
                .sources()
                .join(&base)
                .join(&name)
                .symlink_metadata()
                .is_ok()
        {
            attempt += 1;
            name = format!(".buildcrab-{attempt}-{candidate}");
        }
        taken.push(name.clone());
        name
    };
    let staged: Vec<(String, String)> = urls
        .iter()
        .enumerate()
        .map(|(index, url)| {
            let name = claim(&mut taken, staged_source_name(url, index));
            (url.clone(), name)
        })
        .collect();
    let extension = recipe
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("yaml");
    let stem = recipe
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| stem.len() + extension.len() + 21 <= 255)
        .unwrap_or(".buildcrab-manifest");
    let rewritten_name = claim(
        &mut taken,
        format!("{stem}.buildcrab-rewritten.{extension}"),
    );
    manifest::validate_source_path("rewritten manifest", Path::new(&rewritten_name))?;

    // The effective manifest: every source naming a staged
    // URL localises, active or not, so the delegated argv
    // judgement and the rewritten text agree, and the
    // canonical profile merges into every active scope
    // (the typed top-level build-options env, each
    // active module, and their arch scopes) the same
    // way the generic text rewrite merges it,
    // consistent entries staying as written in both.
    let mut effective = manifest.clone();
    let mut typed_rewritten = 0;
    for module in &mut effective.modules {
        typed_rewritten += localise_module_sources(module, &staged);
    }
    if let Some(profile) = &profile {
        inject_typed_profile(&mut effective.build_options, profile, request.arch());
        fn inject_modules(modules: &mut [Module], profile: &BTreeMap<String, String>, arch: &str) {
            for module in modules {
                if !module.is_active(arch) {
                    continue;
                }
                inject_typed_profile(&mut module.build_options, profile, arch);
                inject_modules(&mut module.modules, profile, arch);
            }
        }
        inject_modules(&mut effective.modules, profile, request.arch());
    }
    let rewritten = rewrite_manifest_text(
        text,
        format,
        &staged,
        typed_rewritten,
        profile.as_ref(),
        manifest,
        request.arch(),
    )?;
    let rewritten = match format {
        // The BuildVersion comment is an OBS extension the
        // bundle name already judged; carry it on the
        // staged copy so nothing reading it sees a
        // different manifest. A recipe that stated none
        // keeps stating none: the stock `0` default is
        // not stamped onto the staged copy as a stated
        // version.
        ManifestFormat::Yaml if manifest.build_version_declared => {
            format!("#!BuildVersion: {}\n{rewritten}", manifest.build_version)
        }
        ManifestFormat::Yaml | ManifestFormat::Json => rewritten,
    };
    if parse_manifest(format, &rewritten)? != effective {
        return Err(BackendError::Unsupported(
            "flatpak manifest cannot be rewritten whole; refusing".into(),
        ));
    }
    let staging = staged
        .iter()
        .enumerate()
        .map(|(index, (url, name))| StagingEntry {
            label: format!("flatpak-source-{index}"),
            source: StagingSource::Materialized(url.clone()),
            destination: join_validated(request.root_layout().sources(), &base.join(name)),
        })
        .collect();
    let manifest_path =
        join_validated(request.root_layout().sources(), &base.join(&rewritten_name));
    Ok(Some(StagedManifestRewrite {
        manifest: effective,
        staging,
        config: ConfigFile {
            path: manifest_path.clone(),
            contents: rewritten,
            mode: 0o644,
        },
        manifest_path,
    }))
}

/// Distinct active archive/file URL sources, in manifest
/// order. Inactive modules and sources are not built and
/// stage nothing.
fn collect_active_urls(
    module: &Module,
    arch: &str,
    urls: &mut Vec<String>,
) -> Result<(), BackendError> {
    if !module.is_active(arch) {
        return Ok(());
    }
    for nested in &module.modules {
        collect_active_urls(nested, arch, urls)?;
    }
    for source in &module.sources {
        if source.is_active(arch)
            && matches!(source.kind.as_str(), "archive" | "file")
            && let InputSource::Url(url) = archive_input(module, source, Path::new(""))?
            && !urls.iter().any(|seen| seen == &url)
        {
            urls.push(url);
        }
    }
    Ok(())
}

/// The staged file name for a materialized URL source: the
/// URL file name under a claimed prefix, so the builder
/// still judges the archive shape by its name and two URLs
/// sharing a file name stage apart. A URL with no usable
/// file name stages under a plain name carrying its
/// extension suffix when it has one.
fn staged_source_name(url: &str, index: usize) -> String {
    let segment = url::Url::parse(url)
        .ok()
        .and_then(|parsed| {
            parsed
                .path_segments()
                .and_then(|mut segments| segments.next_back().map(str::to_owned))
        })
        .unwrap_or_default();
    let usable = !segment.is_empty()
        && segment.len() <= 180
        && segment != "."
        && segment != ".."
        && !segment.contains(['/', '\\'])
        && !segment.chars().any(char::is_control);
    if usable {
        format!(".buildcrab-source-{index}-{segment}")
    } else {
        let suffix = segment
            .find('.')
            .map(|dot| &segment[dot..])
            .filter(|suffix| {
                suffix.len() <= 40
                    && suffix.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~')
                    })
            })
            .unwrap_or_default();
        format!(".buildcrab-source-{index}{suffix}")
    }
}

/// Localise every source naming a staged URL in the typed
/// manifest, returning how many rewrote.
fn localise_module_sources(module: &mut Module, staged: &[(String, String)]) -> usize {
    let mut rewritten = 0;
    for nested in &mut module.modules {
        rewritten += localise_module_sources(nested, staged);
    }
    for source in &mut module.sources {
        if let Some(url) = &source.url
            && let Some((_, name)) = staged.iter().find(|(staged_url, _)| staged_url == url)
        {
            source.url = None;
            source.path = Some(name.clone());
            rewritten += 1;
        }
    }
    rewritten
}

/// The manifest text with every staged URL source
/// localised and, under a declared epoch, the canonical
/// profile injected into every active
/// `build-options.env` scope, through a generic value
/// so every unmodelled key
/// carries over whole. The rewrite count must match the
/// typed manifest: a source the generic walk cannot
/// reach whole refuses instead of delegating a manifest
/// still naming the URL.
fn rewrite_manifest_text(
    text: &str,
    format: ManifestFormat,
    staged: &[(String, String)],
    expected: usize,
    profile: Option<&BTreeMap<String, String>>,
    manifest: &Manifest,
    arch: &str,
) -> Result<String, BackendError> {
    let refuse =
        || BackendError::Unsupported("flatpak manifest cannot be rewritten whole; refusing".into());
    let mut value: serde_json::Value = match format {
        ManifestFormat::Json => {
            buildcrab_core::reproducible::judge_duplicate_json_keys(
                text.as_bytes(),
                "flatpak manifest",
            )
            .map_err(BackendError::Unsupported)?;
            serde_json::from_str(text).map_err(|_| refuse())?
        }
        ManifestFormat::Yaml => {
            let value: yaml_serde::Value =
                yaml_serde::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| refuse())?;
            yaml_to_json(value)?
        }
    };
    let rewritten = value
        .get_mut("modules")
        .map(|modules| rewrite_json_modules(modules, staged))
        .unwrap_or(0);
    if rewritten != expected {
        return Err(refuse());
    }
    if let Some(profile) = profile {
        inject_profile_env(&mut value, profile, manifest, arch)?;
    }
    match format {
        ManifestFormat::Json => serde_json::to_string_pretty(&value)
            .map(|text| format!("{text}\n"))
            .map_err(|_| refuse()),
        ManifestFormat::Yaml => yaml_serde::to_string(&value).map_err(|_| refuse()),
    }
}

/// Inject the canonical profile into every active
/// scope of the generic manifest: top-level
/// `build-options.env`, its existing request-arch
/// entry, every active module's `build-options.env`
/// (nested included, activity judged from the typed
/// manifest), and each module's existing request-arch
/// entry. The carrier does not rest on the builder
/// merging env across scopes. Injection merges over
/// the entries already there: a consistent canonical
/// entry stays as written (the caller judged the
/// recipe as written first), a recipe-own entry
/// carries over, and every other build option is
/// untouched. The spelling the recipe used
/// (`build-options` or its `build_options` alias) is
/// the spelling kept; a missing or null mapping
/// stages as a fresh one, and an arch entry is never
/// created where none travels. A shape that cannot
/// carry the carrier whole refuses naming it: both
/// spellings at once, a non-mapping root, module,
/// build-options, arch, or env, or a YAML merge key
/// on the carrier path, whose merged entries the
/// typed judge never saw and the builder may or may
/// not apply.
fn inject_profile_env(
    value: &mut serde_json::Value,
    profile: &BTreeMap<String, String>,
    manifest: &Manifest,
    arch: &str,
) -> Result<(), BackendError> {
    fn refuse() -> BackendError {
        BackendError::Unsupported(
            "flatpak manifest build-options shape cannot carry the reproducible \
             profile environment into the module sandbox whole; refusing"
                .into(),
        )
    }
    fn inject_env(
        options: &mut serde_json::Map<String, serde_json::Value>,
        profile: &BTreeMap<String, String>,
    ) -> Result<(), BackendError> {
        if options.contains_key("<<") {
            return Err(refuse());
        }
        let env = options
            .entry("env".to_owned())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if env.is_null() {
            *env = serde_json::Value::Object(serde_json::Map::new());
        }
        let env = env.as_object_mut().ok_or_else(refuse)?;
        if env.contains_key("<<") {
            return Err(refuse());
        }
        for (key, profile_value) in profile {
            env.entry(key.clone())
                .or_insert_with(|| serde_json::Value::String(profile_value.clone()));
        }
        Ok(())
    }
    fn inject_options(
        parent: &mut serde_json::Map<String, serde_json::Value>,
        profile: &BTreeMap<String, String>,
        arch: &str,
    ) -> Result<(), BackendError> {
        if parent.contains_key("<<") {
            return Err(refuse());
        }
        let options_key = match (
            parent.contains_key("build-options"),
            parent.contains_key("build_options"),
        ) {
            (true, true) => return Err(refuse()),
            (true, false) => "build-options",
            (false, true) => "build_options",
            (false, false) => {
                parent.insert(
                    "build-options".to_owned(),
                    serde_json::Value::Object(serde_json::Map::new()),
                );
                "build-options"
            }
        };
        let options = parent.get_mut(options_key).ok_or_else(refuse)?;
        if options.is_null() {
            *options = serde_json::Value::Object(serde_json::Map::new());
        }
        let options = options.as_object_mut().ok_or_else(refuse)?;
        inject_env(options, profile)?;
        // The existing request-arch entry carries the
        // profile itself; no arch entry is created.
        if let Some(arch_map) = options.get_mut("arch") {
            if arch_map.is_null() {
                return Ok(());
            }
            let arch_map = arch_map.as_object_mut().ok_or_else(refuse)?;
            if arch_map.contains_key("<<") {
                return Err(refuse());
            }
            if let Some(arch_options) = arch_map.get_mut(arch) {
                if arch_options.is_null() {
                    *arch_options = serde_json::Value::Object(serde_json::Map::new());
                }
                let arch_options = arch_options.as_object_mut().ok_or_else(refuse)?;
                inject_env(arch_options, profile)?;
            }
        }
        Ok(())
    }
    fn inject_modules(
        generic: &mut serde_json::Value,
        typed: &[Module],
        profile: &BTreeMap<String, String>,
        arch: &str,
    ) -> Result<(), BackendError> {
        let modules = generic.as_array_mut().ok_or_else(refuse)?;
        if modules.len() != typed.len() {
            return Err(refuse());
        }
        for (module, typed) in modules.iter_mut().zip(typed) {
            if !typed.is_active(arch) {
                continue;
            }
            let module = module.as_object_mut().ok_or_else(refuse)?;
            inject_options(module, profile, arch)?;
            if let Some(nested) = module.get_mut("modules") {
                inject_modules(nested, &typed.modules, profile, arch)?;
            } else if !typed.modules.is_empty() {
                return Err(refuse());
            }
        }
        Ok(())
    }
    let root = value.as_object_mut().ok_or_else(refuse)?;
    inject_options(root, profile, arch)?;
    if let Some(modules) = root.get_mut("modules") {
        inject_modules(modules, &manifest.modules, profile, arch)?;
    }
    Ok(())
}

/// Localise staged URL sources in a generic module list,
/// returning how many rewrote.
fn rewrite_json_modules(modules: &mut serde_json::Value, staged: &[(String, String)]) -> usize {
    let Some(modules) = modules.as_array_mut() else {
        return 0;
    };
    let mut rewritten = 0;
    for module in modules {
        let Some(module) = module.as_object_mut() else {
            continue;
        };
        if let Some(nested) = module.get_mut("modules") {
            rewritten += rewrite_json_modules(nested, staged);
        }
        if let Some(sources) = module
            .get_mut("sources")
            .and_then(|sources| sources.as_array_mut())
        {
            for source in sources {
                let Some(source) = source.as_object_mut() else {
                    continue;
                };
                let name = source
                    .get("url")
                    .and_then(|url| url.as_str())
                    .and_then(|url| {
                        staged
                            .iter()
                            .find(|(staged_url, _)| staged_url == url)
                            .map(|(_, name)| name.clone())
                    });
                if let Some(name) = name {
                    source.remove("url");
                    source.insert("path".into(), serde_json::Value::String(name));
                    rewritten += 1;
                }
            }
        }
    }
    rewritten
}

/// A YAML value as a JSON value, refusing shapes JSON
/// cannot carry whole (non-string keys, tagged values)
/// instead of dropping them from the staged manifest.
fn yaml_to_json(value: yaml_serde::Value) -> Result<serde_json::Value, BackendError> {
    let refuse =
        || BackendError::Unsupported("flatpak manifest cannot be rewritten whole; refusing".into());
    Ok(match value {
        yaml_serde::Value::Null => serde_json::Value::Null,
        yaml_serde::Value::Bool(value) => serde_json::Value::Bool(value),
        yaml_serde::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                serde_json::Value::Number(value.into())
            } else if let Some(value) = number.as_u64() {
                serde_json::Value::Number(value.into())
            } else if let Some(value) = number.as_f64() {
                serde_json::Number::from_f64(value)
                    .map(serde_json::Value::Number)
                    .ok_or_else(refuse)?
            } else {
                return Err(refuse());
            }
        }
        yaml_serde::Value::String(value) => serde_json::Value::String(value),
        yaml_serde::Value::Sequence(values) => serde_json::Value::Array(
            values
                .into_iter()
                .map(yaml_to_json)
                .collect::<Result<_, _>>()?,
        ),
        yaml_serde::Value::Mapping(mapping) => {
            let mut object = serde_json::Map::new();
            for (key, value) in mapping {
                let yaml_serde::Value::String(key) = key else {
                    return Err(refuse());
                };
                object.insert(key, yaml_to_json(value)?);
            }
            serde_json::Value::Object(object)
        }
        yaml_serde::Value::Tagged(_) => return Err(refuse()),
    })
}

/// Refuse active archive/file URL sources in delegated argv
/// construction. Argv alone stages nothing, so a manifest
/// still naming a URL cannot build offline under
/// `--disable-download`; a build plan rewrites active URL
/// sources to staged local files first and passes the
/// rewritten manifest here. Inactive modules and sources
/// are not built and do not block the argv.
fn validate_offline_sources(manifest: &Manifest, arch: &str) -> Result<(), BackendError> {
    fn check_module(module: &Module, arch: &str) -> Result<(), BackendError> {
        if !module.is_active(arch) {
            return Ok(());
        }
        for nested in &module.modules {
            check_module(nested, arch)?;
        }
        for source in &module.sources {
            if !source.is_active(arch) {
                continue;
            }
            if matches!(source.kind.as_str(), "archive" | "file")
                && matches!(
                    archive_input(module, source, Path::new(""))?,
                    InputSource::Url(_)
                )
            {
                return Err(BackendError::Unsupported(format!(
                    "flatpak module {:?}: {} source URL is not supported \
                     offline in delegated argv; a build plan stages the \
                     materialized file and rewrites the manifest first",
                    module.name, source.kind
                )));
            }
        }
        Ok(())
    }
    for module in &manifest.modules {
        check_module(module, arch)?;
    }
    Ok(())
}

/// A release suffix the bundle file name can carry: nonempty,
/// ASCII alphanumerics and `.`/`_`/`~`/`+` only. Shared by
/// `validate_init` and the bundle name so init and plan
/// refuse the same values.
fn validate_release_suffix(release: Option<&str>) -> Result<(), BackendError> {
    match release {
        None => Ok(()),
        Some(release)
            if !release.is_empty()
                && release
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+')) =>
        {
            Ok(())
        }
        Some(_) => Err(BackendError::Unsupported(
            "flatpak bundle release is not a valid release suffix".into(),
        )),
    }
}

/// Bundle file name: `<app-id>-<build-version>[-<release>].flatpak`.
pub fn bundle_file_name(
    manifest: &Manifest,
    release: Option<&str>,
) -> Result<String, BackendError> {
    manifest::validate_id("app-id", &manifest.app_id)?;
    manifest::validate_branch("build-version", &manifest.build_version)?;
    validate_release_suffix(release)?;
    let name = match release {
        None => format!("{}-{}.flatpak", manifest.app_id, manifest.build_version),
        Some(release) => format!(
            "{}-{}-{release}.flatpak",
            manifest.app_id, manifest.build_version
        ),
    };
    // The bundle is one file-name component under the other
    // directory; the
    // final name, suffix included, must be creatable.
    if name.len() > NAME_MAX {
        return Err(BackendError::InvalidRecipe(format!(
            "flatpak bundle file name is {} bytes, over the {NAME_MAX}-byte file name limit",
            name.len()
        )));
    }
    Ok(name)
}

/// Delegated `flatpak-builder` argv for a root-relative manifest
/// path, building in `build_dir` and exporting to `repo_dir`
/// (both root-relative, layout-derived by the caller).
/// `--disable-download` keeps the build offline, so a
/// manifest still naming an active archive/file URL source
/// is refused here; a build plan passes the staged
/// rewritten manifest instead.
/// `--disable-rofiles-fuse` drops the FUSE cache mount, which
/// container roots commonly cannot provide. No signing argument
/// is constructed.
pub fn builder_command(
    manifest: &Manifest,
    arch: &str,
    manifest_path: &Path,
    build_dir: &Path,
    repo_dir: &Path,
) -> Result<BuildCommand, BackendError> {
    validate_arch(arch)?;
    manifest::validate_manifest(manifest)?;
    validate_manifest_paths(manifest, arch)?;
    validate_offline_sources(manifest, arch)?;
    let build_dir = validate_argv_dir("build directory", build_dir)?;
    let repo_dir = validate_argv_dir("repo directory", repo_dir)?;
    let Some(raw) = manifest_path.to_str() else {
        return Err(BackendError::Unsupported(
            "flatpak manifest path is not valid UTF-8".into(),
        ));
    };
    if raw.ends_with('/') || raw.ends_with("/.") || raw.ends_with("\\.") {
        return Err(BackendError::InvalidRecipe(
            "flatpak manifest: recipe must be a nonempty source-tree-relative path".into(),
        ));
    }
    // A leading `./` names the same in-root file; argv carries the
    // component-clean form.
    let mut cleaned = PathBuf::new();
    for component in manifest_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => cleaned.push(part),
            _ => {
                return Err(BackendError::InvalidRecipe(
                    "flatpak manifest: recipe must be a nonempty source-tree-relative path".into(),
                ));
            }
        }
    }
    let manifest_path = buildcrab_core::backend::posix_path(&cleaned)?;
    manifest::validate_source_path("recipe", Path::new(&manifest_path))?;
    let manifest_path = manifest_path.as_str();
    if manifest_path.is_empty() || manifest_path.starts_with('-') || manifest_path.contains('\0') {
        return Err(BackendError::Unsupported(
            "flatpak manifest path is not valid".into(),
        ));
    }
    // The argv runs inside the prepared root; the manifest path is
    // source-tree-relative, as declared.
    BuildCommand::new(
        "flatpak-builder",
        vec![
            format!("--arch={arch}"),
            format!("--default-branch={}", manifest.build_version),
            "--force-clean".into(),
            "--disable-download".into(),
            "--disable-rofiles-fuse".into(),
            format!("--repo={repo_dir}"),
            build_dir,
            manifest_path.to_owned(),
        ],
    )
}

/// Delegated `flatpak build-bundle` argv for the unsigned bundle
/// declared under `other_dir`, created from `repo_dir` (both
/// root-relative, layout-derived by the caller). No `--gpg-keys`
/// argument is constructed; the bundle is unsigned.
pub fn bundle_command(
    manifest: &Manifest,
    arch: &str,
    release: Option<&str>,
    repo_dir: &Path,
    other_dir: &Path,
) -> Result<BuildCommand, BackendError> {
    validate_arch(arch)?;
    manifest::validate_manifest(manifest)?;
    validate_manifest_paths(manifest, arch)?;
    let repo_dir = validate_argv_dir("repo directory", repo_dir)?;
    let other_dir = validate_argv_dir("other directory", other_dir)?;
    BuildCommand::new(
        "flatpak",
        vec![
            "build-bundle".into(),
            format!("--arch={arch}"),
            format!("--runtime-repo={RUNTIME_REPO_URL}"),
            repo_dir,
            format!("{other_dir}/{}", bundle_file_name(manifest, release)?),
            manifest.app_id.clone(),
            manifest.effective_branch().to_owned(),
        ],
    )
}

fn validate_arch(arch: &str) -> Result<(), BackendError> {
    if arch.is_empty() || !arch.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(BackendError::Unsupported(
            "flatpak target arch is not valid".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use buildcrab_core::backend::Registry;

    const YAML: &str = "\
#!BuildVersion: 3.38.2
app-id: org.gnome.Mahjongg
runtime: org.gnome.Platform
sdk: org.gnome.Sdk
runtime-version: '3.38'
command: gnome-mahjongg
modules:
- name: gnome-mahjongg
  buildsystem: meson
  sources:
  - type: archive
    url: https://example.org/gnome-mahjongg-3.38.2.tar.xz
  - type: patch
    path: fix.patch
";

    fn manifest() -> Manifest {
        parse_manifest(ManifestFormat::Yaml, YAML).unwrap()
    }

    fn request() -> BuildRequest {
        BuildRequest::new(
            None,
            "flatpak.yaml",
            ".",
            "x86_64",
            buildcrab_core::contract::DistroConfig::new("example").unwrap(),
            buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap()
    }

    fn plan(backend: &FlatpakBackend, request: &BuildRequest) -> Result<BuildPlan, BackendError> {
        backend.plan(&PlanContext::new(request, ExecutionMode::EngineRoot))
    }

    const LOCAL_YAML: &str = r#"#!BuildVersion: 1.2
app-id: org.example.App
runtime: org.example.Platform
sdk: org.example.Sdk
runtime-version: '1'
command: app
appstream-compose: false
modules:
- name: app
  buildsystem: simple
  build-commands: ["install -D hello.txt /app/hello.txt"]
  sources:
  - type: file
    path: hello.txt
"#;

    fn bound_distro() -> buildcrab_core::contract::DistroConfig {
        buildcrab_core::contract::DistroConfig::new("org.example.Platform")
            .unwrap()
            .with_release("1")
            .unwrap()
    }

    fn bound_request() -> BuildRequest {
        request().with_distro(bound_distro())
    }

    fn write_manifest(
        label: &str,
        content: &str,
        request: BuildRequest,
    ) -> (std::path::PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-flatpak-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("flatpak.yaml"), content).unwrap();
        let request = request.with_sources(dir.clone()).unwrap();
        (dir, request)
    }

    fn local_manifest() -> Manifest {
        parse_manifest(ManifestFormat::Yaml, LOCAL_YAML).unwrap()
    }

    fn builder(
        manifest: &Manifest,
        arch: &str,
        manifest_path: &Path,
    ) -> Result<BuildCommand, BackendError> {
        builder_command(
            manifest,
            arch,
            manifest_path,
            Path::new("BUILD/build-dir"),
            Path::new("BUILD/repo"),
        )
    }

    fn bundle(
        manifest: &Manifest,
        arch: &str,
        release: Option<&str>,
    ) -> Result<BuildCommand, BackendError> {
        bundle_command(
            manifest,
            arch,
            release,
            Path::new("BUILD/repo"),
            Path::new("OTHER"),
        )
    }

    #[test]
    fn validate_init_refuses_cross_host_arch() {
        let cross = request().with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_host_arch("aarch64")
                .unwrap(),
        );
        let error = FlatpakBackend::default().validate_init(&cross).unwrap_err();
        assert!(error.to_string().contains("host_arch"), "{error}");
    }

    #[test]
    fn detection_claims_only_flatpak_manifest_names() {
        let mut registry = Registry::new();
        registry
            .register(Box::new(FlatpakBackend::default()))
            .unwrap();
        for name in ["flatpak.yaml", "flatpak.yml", "flatpak.json"] {
            assert_eq!(
                registry.detect(name).unwrap().map(|b| b.id()),
                Some("flatpak"),
                "{name}"
            );
        }
        for name in ["org.gnome.Mahjongg.yaml", "flatpak.toml", "xflatpak.yaml"] {
            assert_eq!(
                registry.detect(name).unwrap().map(|b| b.id()),
                None,
                "{name}"
            );
        }
    }

    #[test]
    fn reproducible_profile_arms_on_declared_epoch() {
        use std::num::NonZeroU32;
        let backend = FlatpakBackend::default();
        // Epoch-less: stock shape, no profile argv or env invented.
        let (dir, request) = write_manifest("repro-epochless", LOCAL_YAML, bound_request());
        let built = plan(&backend, &request).unwrap();
        let args = built.build_steps()[0]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(
            !args.iter().any(|arg| arg.contains("source-date-epoch")),
            "{args:?}"
        );
        assert!(
            !args.iter().any(|arg| arg.starts_with("--jobs")),
            "{args:?}"
        );
        assert!(!args.contains(&"--disable-cache".to_owned()), "{args:?}");
        assert!(
            !built
                .build_steps()
                .iter()
                .any(|step| { step.id == "clean-ostree-repo" || step.id == "clean-builder-state" }),
            "{:?}",
            built.build_steps()
        );
        assert!(built.build_steps()[0].env.is_empty());
        assert!(built.build_steps()[1].env.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
        // Declared epoch: the builder argv carries the epoch
        // override (replacing the builder default epoch),
        // jobs pin to one when the
        // request declares none, and both steps carry the
        // canonical build environment. Engine-root stages
        // the sandbox env carrier; provider-owns-root
        // under an epoch is judged on the manifest carrier
        // in provider_owns_root_epoch_needs_manifest_sandbox_env.
        let (dir, request) = write_manifest("repro-epoch", LOCAL_YAML, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        for mode in [ExecutionMode::EngineRoot] {
            let built = backend.plan(&PlanContext::new(&request, mode)).unwrap();
            let builder = built
                .build_steps()
                .iter()
                .find(|step| step.id == "flatpak-builder")
                .unwrap();
            let args = builder.command.resolved_args("/buildroot").unwrap();
            assert!(
                args.contains(&"--override-source-date-epoch=1767225600".to_owned()),
                "{mode:?} {args:?}"
            );
            assert!(args.contains(&"--jobs=1".to_owned()), "{mode:?} {args:?}");
            assert!(
                args.contains(&"--disable-cache".to_owned()),
                "{mode:?} {args:?}"
            );
            // No screenshot-mirroring or compose argument
            // rewrites declared references; composition
            // itself refuses unless the manifest disables it.
            assert!(
                !args.iter().any(|arg| {
                    arg.starts_with("--mirror-screenshots-url") || arg.starts_with("--compose-")
                }),
                "{mode:?} {args:?}"
            );
            let steps = built.build_steps();
            let ids: Vec<&str> = steps.iter().map(|step| step.id.as_str()).collect();
            let builder_at = ids.iter().position(|id| *id == "flatpak-builder").unwrap();
            assert_eq!(
                &ids[builder_at - 2..builder_at],
                ["clean-ostree-repo", "clean-builder-state"],
                "{mode:?} {ids:?}"
            );
            assert_eq!(builder.run_as, RunAs::BuildUser, "{mode:?}");
            for (id, path) in [
                ("clean-ostree-repo", "BUILD/repo"),
                ("clean-builder-state", "BUILD/.flatpak-builder"),
            ] {
                let clean = steps.iter().find(|step| step.id == id).unwrap();
                assert_eq!(clean.command.program(), "rm", "{mode:?} {id}");
                assert_eq!(
                    clean.command.resolved_args("/buildroot").unwrap(),
                    ["-rf", path],
                    "{mode:?} {id}"
                );
                assert_eq!(clean.run_as, builder.run_as, "{mode:?} {id}");
            }
            let bundle = built
                .build_steps()
                .iter()
                .find(|step| step.id == "flatpak-bundle")
                .unwrap();
            for step in [builder, bundle] {
                for (key, expected) in [
                    ("SOURCE_DATE_EPOCH", "1767225600"),
                    ("TZ", "UTC"),
                    ("LC_ALL", "C.UTF-8"),
                    ("HOSTNAME", "reproducible"),
                    ("PYTHONHASHSEED", "0"),
                ] {
                    assert_eq!(
                        step.env.get(key).map(|value| value.resolve("")),
                        Some(expected.to_owned()),
                        "{mode:?} {} {key}",
                        step.id
                    );
                }
            }
        }
        // The resolved shapes merge the profile environment
        // with the pinned installation directories instead
        // of replacing them: staged bundle pair and rpm
        // closure (which also keeps its bwrap shim) alike.
        for (label, deps) in [
            (
                "repro-pair",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ],
            ),
            (
                "repro-closure",
                vec![
                    dependency("bash", Some("bash.rpm")).with_preinstall(true),
                    dependency("flatpak-builder", Some("flatpak-builder.rpm")),
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ],
            ),
        ] {
            let (dir, request) = write_manifest(label, LOCAL_YAML, bound_request());
            let request = request
                .with_dependencies(deps.into_iter().collect())
                .unwrap()
                .with_source_date_epoch(1_767_225_600)
                .unwrap();
            let built = plan(&backend, &request).unwrap();
            let builder = built
                .build_steps()
                .iter()
                .find(|step| step.id == "flatpak-builder")
                .unwrap();
            for key in [
                "FLATPAK_SYSTEM_DIR",
                "FLATPAK_USER_DIR",
                "FLATPAK_CONFIG_DIR",
                "SOURCE_DATE_EPOCH",
                "TZ",
            ] {
                assert!(builder.env.contains_key(key), "{label} {key}");
            }
            // The closure shape builds as root, so it cleans
            // as root: a repository or state directory a
            // previous closure build left root-owned is
            // still removed. The staged-bundle pair cleans
            // as the build user, as it builds.
            let expected_run_as = if label == "repro-closure" {
                assert!(builder.env.contains_key("FLATPAK_BWRAP"), "{label}");
                RunAs::Root
            } else {
                RunAs::BuildUser
            };
            assert_eq!(builder.run_as, expected_run_as, "{label}");
            for id in ["clean-ostree-repo", "clean-builder-state"] {
                let clean = built
                    .build_steps()
                    .iter()
                    .find(|step| step.id == id)
                    .unwrap();
                assert_eq!(clean.run_as, expected_run_as, "{label} {id}");
            }
            if label == "repro-closure" {
                // The rpm-closure install steps carry the
                // canonical environment under the canonical
                // umask, so closure scriptlets see the
                // declared epoch, not ambient values.
                let install_steps: Vec<_> = built
                    .install()
                    .steps()
                    .iter()
                    .filter(|step| matches!(step.id.as_str(), "preinstall" | "install"))
                    .collect();
                assert_eq!(install_steps.len(), 2, "{label}");
                for step in install_steps {
                    assert_eq!(
                        step.env
                            .get("SOURCE_DATE_EPOCH")
                            .map(|value| value.resolve("")),
                        Some("1767225600".to_owned()),
                        "{label} {} env",
                        step.id
                    );
                    assert_eq!(step.command.program(), "rpm", "{label} {}", step.id);
                    assert_eq!(step.umask, Some(0o022), "{label} {} umask", step.id);
                }
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // Declared jobs are a declared input and stay honoured.
        let request = request.with_jobs(NonZeroU32::new(4).unwrap());
        let built = plan(&backend, &request).unwrap();
        let args = built
            .build_steps()
            .iter()
            .find(|step| step.id == "flatpak-builder")
            .unwrap()
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert!(args.contains(&"--jobs=4".to_owned()), "{args:?}");
        assert!(!args.contains(&"--jobs=1".to_owned()), "{args:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reproducible_clean_steps_remove_reused_root_state() {
        // The clean steps as planned remove a pre-existing
        // repository and builder state from a reused root
        // and leave sibling build content in place.
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("repro-clean-run", LOCAL_YAML, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&backend, &request).unwrap();
        let root = std::env::temp_dir().join(format!(
            "buildcrab-flatpak-repro-clean-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for path in [
            "BUILD/repo/refs/heads/app/org.example.App",
            "BUILD/.flatpak-builder/cache",
            "BUILD/build-dir/files",
        ] {
            std::fs::create_dir_all(root.join(path)).unwrap();
        }
        std::fs::write(
            root.join("BUILD/repo/refs/heads/app/org.example.App/commit"),
            "parent",
        )
        .unwrap();
        std::fs::write(root.join("BUILD/.flatpak-builder/cache/module"), "cached").unwrap();
        std::fs::write(root.join("BUILD/build-dir/files/app"), "built").unwrap();
        for id in ["clean-ostree-repo", "clean-builder-state"] {
            let step = built
                .build_steps()
                .iter()
                .find(|step| step.id == id)
                .unwrap_or_else(|| panic!("{id} step"));
            let status = std::process::Command::new(step.command.program())
                .args(step.command.resolved_args("").unwrap())
                .current_dir(&root)
                .status()
                .unwrap();
            assert!(status.success(), "{id}");
        }
        assert!(!root.join("BUILD/repo").exists());
        assert!(!root.join("BUILD/.flatpak-builder").exists());
        assert!(root.join("BUILD/build-dir/files/app").exists());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reproducible_profile_refuses_unpinned_appstream_and_python_timestamps() {
        let backend = FlatpakBackend::default();
        // AppStream composition defaults on and is not pinned
        // to the epoch: absent and true refuse under a
        // declared epoch in both modes, and pass epoch-less.
        for (label, content) in [
            (
                "repro-appstream-absent",
                LOCAL_YAML.replace("appstream-compose: false\n", ""),
            ),
            (
                "repro-appstream-true",
                LOCAL_YAML.replace("appstream-compose: false", "appstream-compose: true"),
            ),
            (
                "repro-appstream-alias",
                LOCAL_YAML.replace("appstream-compose: false", "appstream_compose: true"),
            ),
        ] {
            let (dir, request) = write_manifest(label, &content, bound_request());
            plan(&backend, &request).unwrap();
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            for mode in [ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot] {
                let error = backend.plan(&PlanContext::new(&request, mode)).unwrap_err();
                assert!(
                    error.to_string().contains("appstream-compose"),
                    "{label} {mode:?}: {error}"
                );
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // An active module leaving *.py[oc] header timestamps
        // unfixed refuses naming the module; an inactive one
        // never reaches the build and passes.
        let active = LOCAL_YAML.replace(
            "  buildsystem: simple\n",
            "  buildsystem: simple\n  no-python-timestamp-fix: true\n",
        );
        let (dir, request) = write_manifest("repro-python-fix", &active, bound_request());
        plan(&backend, &request).unwrap();
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = plan(&backend, &request).unwrap_err();
        assert!(
            error.to_string().contains("no-python-timestamp-fix"),
            "{error}"
        );
        assert!(error.to_string().contains("\"app\""), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
        let inactive = LOCAL_YAML.replace(
            "  buildsystem: simple\n",
            "  buildsystem: simple\n  only-arches: [aarch64]\n  \
             no-python-timestamp-fix: true\n",
        );
        let (dir, request) = write_manifest("repro-python-inactive", &inactive, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // GObject treats `-` and `_` as the same character in
        // property names, so every spelling of the
        // three-separator key refuses, not only the
        // all-hyphen and all-underscore ones.
        for (index, key) in [
            "no-python-timestamp-fix",
            "no-python-timestamp_fix",
            "no-python_timestamp-fix",
            "no-python_timestamp_fix",
            "no_python-timestamp-fix",
            "no_python-timestamp_fix",
            "no_python_timestamp-fix",
            "no_python_timestamp_fix",
        ]
        .iter()
        .enumerate()
        {
            let content = LOCAL_YAML.replace(
                "  buildsystem: simple\n",
                &format!("  buildsystem: simple\n  {key}: true\n"),
            );
            let label = format!("repro-python-spelling-{index}");
            let (dir, request) = write_manifest(&label, &content, bound_request());
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            let error = plan(&backend, &request).unwrap_err();
            assert!(
                error.to_string().contains("no-python-timestamp-fix"),
                "{key}: {error}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // A nested active module setting the key refuses
        // naming the nested module; a disabled module
        // setting it never reaches the build and passes.
        let nested = LOCAL_YAML.replace(
            "  sources:\n",
            "  modules:\n  - name: nested\n    buildsystem: simple\n    \
             no_python-timestamp-fix: true\n    sources:\n    - type: file\n      \
             path: hello.txt\n  sources:\n",
        );
        let (dir, request) = write_manifest("repro-python-nested", &nested, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = plan(&backend, &request).unwrap_err();
        assert!(
            error.to_string().contains("no-python-timestamp-fix"),
            "{error}"
        );
        assert!(error.to_string().contains("\"nested\""), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
        let disabled = LOCAL_YAML.replace(
            "  buildsystem: simple\n",
            "  buildsystem: simple\n  disabled: true\n  \
             no-python-timestamp-fix: true\n",
        );
        let (dir, request) = write_manifest("repro-python-disabled", &disabled, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // The JSON spelling of either key refuses the same
        // way, mixed separators included.
        for (label, content, key) in [
            (
                "repro-json-appstream",
                r#"{"app-id":"org.example.App","runtime":"org.example.Platform","sdk":"org.example.Sdk","runtime-version":"1","command":"app","appstream_compose":true,"modules":[{"name":"app","buildsystem":"simple","build-commands":["install -D hello.txt /app/hello.txt"],"sources":[{"type":"file","path":"hello.txt"}]}]}"#,
                "appstream-compose",
            ),
            (
                "repro-json-python",
                r#"{"app-id":"org.example.App","runtime":"org.example.Platform","sdk":"org.example.Sdk","runtime-version":"1","command":"app","appstream-compose":false,"modules":[{"name":"app","buildsystem":"simple","no_python-timestamp-fix":true,"build-commands":["install -D hello.txt /app/hello.txt"],"sources":[{"type":"file","path":"hello.txt"}]}]}"#,
                "no-python-timestamp-fix",
            ),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-flatpak-{label}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("flatpak.json"), content).unwrap();
            let request = bound_request()
                .with_recipe("flatpak.json")
                .unwrap()
                .with_sources(dir.clone())
                .unwrap()
                .with_source_date_epoch(1_767_225_600)
                .unwrap();
            let error = plan(&backend, &request).unwrap_err();
            assert!(error.to_string().contains(key), "{label}: {error}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn reproducible_profile_refuses_manifest_env_override() {
        let backend = FlatpakBackend::default();
        // A manifest build-options env entry naming a canonical
        // profile key with a non-profile value refuses naming
        // the key, at top level and per module; a consistent
        // value passes.
        for (label, content, key) in [
            (
                "repro-env-top",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  env:\n    SOURCE_DATE_EPOCH: '111'\n",
                ),
                "SOURCE_DATE_EPOCH",
            ),
            (
                "repro-env-module",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    env:\n      TZ: Europe/London\n",
                ),
                "TZ",
            ),
        ] {
            let (dir, request) = write_manifest(label, &content, bound_request());
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            let error = plan(&backend, &request).unwrap_err();
            assert!(error.to_string().contains(key), "{label}: {error}");
            assert!(
                error.to_string().contains("build-options"),
                "{label}: {error}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        let consistent = LOCAL_YAML.replace(
            "command: app\n",
            "command: app\nbuild-options:\n  env:\n    SOURCE_DATE_EPOCH: '1767225600'\n    TZ: UTC\n",
        );
        let (dir, request) = write_manifest("repro-env-ok", &consistent, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // A numeric epoch value judges by its digits, an
        // inactive module's override never reaches the
        // sandbox, and a nested active module's does.
        let numeric = LOCAL_YAML.replace(
            "command: app\n",
            "command: app\nbuild-options:\n  env:\n    SOURCE_DATE_EPOCH: 1767225600\n",
        );
        let (dir, request) = write_manifest("repro-env-numeric", &numeric, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let inactive = LOCAL_YAML.replace(
            "  buildsystem: simple\n",
            "  buildsystem: simple\n  only-arches: [aarch64]\n  build-options:\n    env:\n      TZ: Europe/London\n",
        );
        let (dir, request) = write_manifest("repro-env-inactive", &inactive, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // A nested active module's override refuses too.
        let nested = LOCAL_YAML.replace(
            "  sources:\n",
            "  modules:\n  - name: nested\n    buildsystem: simple\n    build-options:\n      env:\n        LC_ALL: en_US.UTF-8\n    sources:\n    - type: file\n      path: hello.txt\n  sources:\n",
        );
        let (dir, request) = write_manifest("repro-env-nested", &nested, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = plan(&backend, &request).unwrap_err();
        assert!(error.to_string().contains("LC_ALL"), "{error}");
        assert!(error.to_string().contains("nested"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
        // Epoch-less, the same manifest env is the recipe's own
        // shape and no profile judges it.
        let (dir, request) = write_manifest(
            "repro-env-epochless",
            &LOCAL_YAML.replace(
                "command: app\n",
                "command: app\nbuild-options:\n  env:\n    SOURCE_DATE_EPOCH: '111'\n",
            ),
            bound_request(),
        );
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reproducible_profile_refuses_arch_and_build_args_override() {
        let backend = FlatpakBackend::default();
        // Per-arch build-options override the main ones for
        // that arch, top level, per module, and nested: an
        // entry for the request arch naming a canonical key
        // with a non-profile value refuses naming the key,
        // exactly like the flat env entry. build-args reach
        // `flatpak build`, so a canonical --env/--unset-env
        // carrier there refuses the same way.
        for (label, content, key) in [
            (
                "repro-arch-top",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    x86_64:\n      env:\n        TZ: Europe/London\n",
                ),
                "TZ",
            ),
            (
                "repro-arch-module",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    arch:\n      x86_64:\n        env:\n          TZ: Europe/London\n",
                ),
                "TZ",
            ),
            (
                "repro-arch-nested",
                LOCAL_YAML.replace(
                    "  sources:\n",
                    "  modules:\n  - name: nested\n    buildsystem: simple\n    build-options:\n      arch:\n        x86_64:\n          env:\n            LC_ALL: en_US.UTF-8\n    sources:\n    - type: file\n      path: hello.txt\n  sources:\n",
                ),
                "LC_ALL",
            ),
            (
                "repro-build-args-top",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [\"--env=TZ=Europe/London\"]\n",
                ),
                "TZ",
            ),
            (
                "repro-build-args-module-unset",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    build-args: [\"--unset-env=TZ\"]\n",
                ),
                "TZ",
            ),
            (
                "repro-build-args-arch",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    x86_64:\n      build-args: [\"--env\", \"TZ=Europe/London\"]\n",
                ),
                "TZ",
            ),
            (
                "repro-build-args-unset-separate",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    build-args: [\"--unset-env\", \"HOSTNAME\"]\n",
                ),
                "HOSTNAME",
            ),
            (
                "repro-build-args-env-no-value",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [\"--env=TZ\"]\n",
                ),
                "TZ",
            ),
            (
                "repro-build-args-env-dangling",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [\"--env\"]\n",
                ),
                "build-args",
            ),
            (
                "repro-build-args-alias",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild_options:\n  build_args: [\"--env=TZ=Europe/London\"]\n",
                ),
                "TZ",
            ),
            (
                "repro-build-args-non-string",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [42]\n",
                ),
                "build-args",
            ),
            (
                "repro-build-args-unset-empty",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [\"--unset-env=\"]\n",
                ),
                "build-args",
            ),
            (
                "repro-env-null-canonical",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    x86_64:\n      env:\n        TZ:\n",
                ),
                "TZ",
            ),
            // secret-env transfers a host variable into the
            // build-commands/post-install environment: a
            // canonical name refuses in every scope, as the
            // transferred value is host-side and unjudged.
            (
                "repro-secret-env-top",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  secret-env: [TZ]\n",
                ),
                "secret-env",
            ),
            (
                "repro-secret-env-module-options",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    secret-env: [SOURCE_DATE_EPOCH]\n",
                ),
                "SOURCE_DATE_EPOCH",
            ),
            (
                "repro-secret-env-module-direct",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  secret-env: [TZ]\n",
                ),
                "secret-env",
            ),
            (
                "repro-secret-env-arch-module",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    arch:\n      x86_64:\n        secret-env: [SOURCE_DATE_EPOCH]\n",
                ),
                "SOURCE_DATE_EPOCH",
            ),
            (
                "repro-secret-env-nested",
                LOCAL_YAML.replace(
                    "  sources:\n",
                    "  modules:\n  - name: nested\n    buildsystem: simple\n    secret-env: [LC_ALL]\n    sources:\n    - type: file\n      path: hello.txt\n  sources:\n",
                ),
                "LC_ALL",
            ),
            (
                "repro-secret-env-alias",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild_options:\n  secret_env: [TZ]\n",
                ),
                "TZ",
            ),
            (
                "repro-secret-env-non-string",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  secret-env: [42]\n",
                ),
                "secret-env",
            ),
            (
                "repro-secret-env-not-a-name",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  secret-env: ['TZ=UTC']\n",
                ),
                "secret-env",
            ),
            // --env-fd reads the environment from a file
            // descriptor: its contents cannot be judged.
            (
                "repro-build-args-env-fd",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [\"--env-fd=3\"]\n",
                ),
                "env-fd",
            ),
            (
                "repro-build-args-env-fd-separate",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    build-args: [\"--env-fd\", \"3\"]\n",
                ),
                "env-fd",
            ),
            (
                "repro-build-args-env-fd-arch",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    x86_64:\n      build-args: [\"--env-fd=3\"]\n",
                ),
                "env-fd",
            ),
            (
                "repro-build-args-env-fd-dangling",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  build-args: [\"--env-fd\"]\n",
                ),
                "env-fd",
            ),
        ] {
            let (dir, request) = write_manifest(label, &content, bound_request());
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            let error = plan(&backend, &request).unwrap_err();
            assert!(error.to_string().contains(key), "{label}: {error}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // Other-arch entries never reach this build, a
        // consistent arch value passes, and non-canonical or
        // consistent build-args carriers are the recipe's own.
        for (label, content) in [
            (
                "repro-arch-other",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    aarch64:\n      env:\n        TZ: Europe/London\n      build-args: [\"--env=TZ=Europe/London\", \"--unset-env=HOSTNAME\"]\n",
                ),
            ),
            (
                "repro-arch-module-other",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  build-options:\n    arch:\n      aarch64:\n        env:\n          TZ: Europe/London\n",
                ),
            ),
            (
                "repro-arch-consistent",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    x86_64:\n      env:\n        TZ: UTC\n        SOURCE_DATE_EPOCH: 1767225600\n      build-args: [\"--env=TZ=UTC\", \"--env=RECIPE_OWN=1\", \"--unset-env=RECIPE_OWN\"]\n",
                ),
            ),
            (
                "repro-arch-nulls",
                LOCAL_YAML
                    .replace(
                        "command: app\n",
                        "command: app\nbuild-options:\n  arch:\n  build-args:\n  secret-env:\n",
                    )
                    .replace(
                        "  buildsystem: simple\n",
                        "  buildsystem: simple\n  secret-env:\n  build-options:\n    arch:\n      x86_64:\n",
                    ),
            ),
            (
                "repro-secret-env-non-canonical",
                LOCAL_YAML
                    .replace(
                        "command: app\n",
                        "command: app\nbuild-options:\n  secret-env: [RECIPE_OWN]\n  build-args: [\"--env\", \"TZ=UTC\"]\n",
                    )
                    .replace(
                        "  buildsystem: simple\n",
                        "  buildsystem: simple\n  secret-env: [RECIPE_OWN]\n",
                    ),
            ),
            (
                "repro-secret-env-other-arch",
                LOCAL_YAML.replace(
                    "command: app\n",
                    "command: app\nbuild-options:\n  arch:\n    aarch64:\n      secret-env: [TZ]\n      build-args: [\"--env-fd=3\"]\n",
                ),
            ),
            (
                "repro-secret-env-inactive",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  only-arches: [aarch64]\n  secret-env: [TZ]\n  build-options:\n    secret-env: [TZ]\n    build-args: [\"--env-fd=3\"]\n",
                ),
            ),
            (
                "repro-secret-env-disabled-and-skip",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  disabled: true\n  secret-env: [TZ]\n",
                ),
            ),
            (
                "repro-secret-env-nested-under-inactive",
                LOCAL_YAML
                    .replace(
                        "  buildsystem: simple\n",
                        "  buildsystem: simple\n  only-arches: [aarch64]\n",
                    )
                    .replace(
                        "  sources:\n",
                        "  modules:\n  - name: nested\n    buildsystem: simple\n    secret-env: [TZ]\n    build-options:\n      arch:\n        x86_64:\n          env:\n            TZ: Europe/London\n    sources:\n    - type: file\n      path: hello.txt\n  sources:\n",
                    ),
            ),
            (
                "repro-arch-inactive-module",
                LOCAL_YAML.replace(
                    "  buildsystem: simple\n",
                    "  buildsystem: simple\n  only-arches: [aarch64]\n  build-options:\n    arch:\n      x86_64:\n        env:\n          TZ: Europe/London\n    build-args: [\"--env=TZ=Europe/London\"]\n",
                ),
            ),
        ] {
            let (dir, request) = write_manifest(label, &content, bound_request());
            let request = request.with_source_date_epoch(1_767_225_600).unwrap();
            plan(&backend, &request).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // Epoch-less, arch, build-args, and secret-env
        // entries are the recipe's own shape and no
        // profile judges them.
        let (dir, request) = write_manifest(
            "repro-arch-epochless",
            &LOCAL_YAML.replace(
                "command: app\n",
                "command: app\nbuild-options:\n  secret-env: [TZ]\n  arch:\n    x86_64:\n      env:\n        TZ: Europe/London\n      build-args: [\"--env=TZ=Europe/London\", \"--env-fd=3\"]\n",
            ),
            bound_request(),
        );
        plan(&backend, &request).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn canonical_profile_pairs() -> [(&'static str, &'static str); 9] {
        [
            ("SOURCE_DATE_EPOCH", "1767225600"),
            ("TZ", "UTC"),
            ("LC_ALL", "C.UTF-8"),
            ("LANG", "C.UTF-8"),
            ("HOSTNAME", "reproducible"),
            ("PYTHONHASHSEED", "0"),
            ("PERL_HASH_SEED", "0"),
            ("PERL_PERTURB_KEYS", "0"),
            ("ZERO_AR_DATE", "1"),
        ]
    }

    fn canonical_env_manifest() -> String {
        let mut env = String::from("build-options:\n  env:\n");
        for (key, value) in canonical_profile_pairs() {
            env.push_str(&format!("    {key}: '{value}'\n"));
        }
        LOCAL_YAML.replace("command: app\n", &format!("command: app\n{env}"))
    }

    fn staged_env(contents: &str, format: ManifestFormat) -> BTreeMap<String, serde_json::Value> {
        parse_manifest(format, contents).unwrap().build_options.env
    }

    #[test]
    fn reproducible_profile_stages_sandbox_env_manifest() {
        let backend = FlatpakBackend::default();
        // Under a declared epoch the engine-root plan stages
        // a rewritten manifest carrying the canonical
        // profile in top-level build-options env, the
        // carrier that reaches the module sandbox, instead
        // of delegating the recipe as written.
        let (dir, request) = write_manifest("repro-sandbox-env", LOCAL_YAML, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.config_files().len(), 1);
        assert!(built.staging().is_empty());
        let config = &built.config_files()[0];
        assert_eq!(
            config.path,
            PathBuf::from("SOURCES/flatpak.buildcrab-rewritten.yaml")
        );
        let builder = built
            .build_steps()
            .iter()
            .find(|step| step.id == "flatpak-builder")
            .unwrap();
        let args = builder.command.resolved_args("/buildroot").unwrap();
        assert_eq!(
            args.last().map(String::as_str),
            Some("SOURCES/flatpak.buildcrab-rewritten.yaml"),
            "{args:?}"
        );
        let expected: BTreeMap<String, serde_json::Value> = canonical_profile_pairs()
            .into_iter()
            .map(|(key, value)| (key.to_owned(), serde_json::Value::String(value.to_owned())))
            .collect();
        assert_eq!(staged_env(&config.contents, ManifestFormat::Yaml), expected);
        for preserved in [
            "#!BuildVersion: 1.2",
            "command: app",
            "appstream-compose: false",
            "install -D hello.txt /app/hello.txt",
        ] {
            assert!(config.contents.contains(preserved), "{preserved}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        // Existing build-options entries merge: a recipe-own
        // env entry and an unmodelled build option carry
        // over whole, a consistent canonical entry stays,
        // and the underscore spelling the recipe used is
        // the spelling the staged manifest keeps.
        let merged = LOCAL_YAML.replace(
            "command: app\n",
            "command: app\nbuild_options:\n  strip: true\n  env:\n    \
             RECIPE_OWN: '1'\n    TZ: UTC\n",
        );
        let (dir, request) = write_manifest("repro-sandbox-merge", &merged, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&backend, &request).unwrap();
        let config = &built.config_files()[0];
        let mut expected = expected.clone();
        expected.insert(
            "RECIPE_OWN".to_owned(),
            serde_json::Value::String("1".to_owned()),
        );
        assert_eq!(staged_env(&config.contents, ManifestFormat::Yaml), expected);
        assert!(
            config.contents.contains("build_options:"),
            "{}",
            config.contents
        );
        assert!(
            config.contents.contains("strip: true"),
            "{}",
            config.contents
        );
        assert!(
            !config.contents.contains("\nbuild-options:"),
            "{}",
            config.contents
        );
        std::fs::remove_dir_all(&dir).unwrap();
        // A consistent numeric canonical entry stays as
        // written; the missing keys stage as strings.
        let numeric = LOCAL_YAML.replace(
            "command: app\n",
            "command: app\nbuild-options:\n  env:\n    SOURCE_DATE_EPOCH: 1767225600\n",
        );
        let (dir, request) = write_manifest("repro-sandbox-numeric", &numeric, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&backend, &request).unwrap();
        let env = staged_env(&built.config_files()[0].contents, ManifestFormat::Yaml);
        assert_eq!(env["SOURCE_DATE_EPOCH"], serde_json::json!(1767225600));
        assert_eq!(env["TZ"], serde_json::json!("UTC"));
        assert_eq!(env.len(), 9);
        std::fs::remove_dir_all(&dir).unwrap();
        // The JSON spelling stages the same carrier.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-flatpak-repro-sandbox-json-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("flatpak.json"),
            r#"{"app-id":"org.example.App","runtime":"org.example.Platform","sdk":"org.example.Sdk","runtime-version":"1","command":"app","appstream-compose":false,"modules":[{"name":"app","buildsystem":"simple","build-commands":["install -D hello.txt /app/hello.txt"],"sources":[{"type":"file","path":"hello.txt"}]}]}"#,
        )
        .unwrap();
        let request = bound_request()
            .with_recipe("flatpak.json")
            .unwrap()
            .with_sources(dir.clone())
            .unwrap()
            .with_source_date_epoch(1_767_225_600)
            .unwrap();
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.config_files().len(), 1);
        let config = &built.config_files()[0];
        assert_eq!(
            config.path,
            PathBuf::from("SOURCES/flatpak.buildcrab-rewritten.json")
        );
        assert_eq!(
            staged_env(&config.contents, ManifestFormat::Json),
            canonical_profile_pairs()
                .into_iter()
                .map(|(key, value)| {
                    (key.to_owned(), serde_json::Value::String(value.to_owned()))
                })
                .collect::<BTreeMap<_, _>>()
        );
        std::fs::remove_dir_all(&dir).unwrap();
        // Epoch-less, no manifest stages and the recipe
        // delegates as written: the stock shape exactly.
        let (dir, request) = write_manifest("repro-sandbox-epochless", LOCAL_YAML, bound_request());
        let built = plan(&backend, &request).unwrap();
        assert!(built.config_files().is_empty());
        assert!(built.staging().is_empty());
        let args = built.build_steps()[0]
            .command
            .resolved_args("/buildroot")
            .unwrap();
        assert_eq!(
            args.last().map(String::as_str),
            Some("SOURCES/flatpak.yaml")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reproducible_profile_combines_url_localisation_and_sandbox_env() {
        let backend = FlatpakBackend::default();
        // One staged manifest carries both rewrites: the
        // active URL source localises to its materialized
        // file and the canonical profile env stages beside
        // it, never two staged manifests.
        let content = LOCAL_YAML.replace(
            "  sources:\n  - type: file\n    path: hello.txt\n",
            "  sources:\n  - type: archive\n    \
             url: https://example.org/app-1.tar.gz\n    \
             sha256: 'aaaa'\n    dest: vendor\n",
        );
        let (dir, request) = write_manifest("repro-sandbox-url", &content, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.config_files().len(), 1);
        assert_eq!(built.staging().len(), 1);
        let config = &built.config_files()[0];
        let staged_name = built.staging()[0]
            .destination
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            config.contents.contains(&staged_name),
            "{}",
            config.contents
        );
        assert!(
            config.contents.contains("dest: vendor"),
            "{}",
            config.contents
        );
        assert!(
            !config.contents.contains("https://example.org"),
            "{}",
            config.contents
        );
        let env = staged_env(&config.contents, ManifestFormat::Yaml);
        assert_eq!(env.len(), 9);
        assert_eq!(env["LC_ALL"], serde_json::json!("C.UTF-8"));
        std::fs::remove_dir_all(&dir).unwrap();
        // Epoch-less, the URL rewrite stages no profile env.
        let (dir, request) =
            write_manifest("repro-sandbox-url-epochless", &content, bound_request());
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.config_files().len(), 1);
        assert!(staged_env(&built.config_files()[0].contents, ManifestFormat::Yaml).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reproducible_profile_injects_every_active_scope() {
        // The carrier does not rest on flatpak-builder
        // merging env across scopes: the staged manifest
        // carries the canonical profile in every active
        // scope itself -- top level, the request-arch
        // entry, every active module (nested included),
        // and each module's request-arch entry. An
        // inactive module stages as written.
        let backend = FlatpakBackend::default();
        let content = LOCAL_YAML
            .replace(
                "command: app\n",
                "command: app\nbuild-options:\n  arch:\n    x86_64:\n      env:\n        TOP_ARCH_OWN: '1'\n",
            )
            .replace(
                "  buildsystem: simple\n",
                "  buildsystem: simple\n  build-options:\n    env:\n      MODULE_OWN: '1'\n    arch:\n      x86_64:\n        env:\n          MODULE_ARCH_OWN: '1'\n  modules:\n  - name: nested\n    buildsystem: simple\n    build-commands: [\"true\"]\n  - name: inactive\n    only-arches: [aarch64]\n    buildsystem: simple\n    build-commands: [\"true\"]\n    build-options:\n      env:\n        INACTIVE_OWN: '1'\n",
            );
        let (dir, request) = write_manifest("repro-sandbox-scopes", &content, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = plan(&backend, &request).unwrap();
        let staged =
            parse_manifest(ManifestFormat::Yaml, &built.config_files()[0].contents).unwrap();
        let carries = |env: &BTreeMap<String, serde_json::Value>, own: Option<&str>| {
            for (key, value) in canonical_profile_pairs() {
                assert_eq!(
                    env.get(key),
                    Some(&serde_json::Value::String(value.to_owned())),
                    "{key} in {env:?}"
                );
            }
            if let Some(own) = own {
                assert_eq!(env.get(own), Some(&serde_json::json!("1")), "{own}");
            }
        };
        carries(&staged.build_options.env, None);
        carries(
            &staged.build_options.arch["x86_64"].env,
            Some("TOP_ARCH_OWN"),
        );
        let module = &staged.modules[0];
        carries(&module.build_options.env, Some("MODULE_OWN"));
        carries(
            &module.build_options.arch["x86_64"].env,
            Some("MODULE_ARCH_OWN"),
        );
        carries(&module.modules[0].build_options.env, None);
        let inactive = &module.modules[1];
        assert_eq!(inactive.build_options.env.len(), 1, "inactive as written");
        assert!(!inactive.build_options.env.contains_key("TZ"));
        std::fs::remove_dir_all(&dir).unwrap();
        // Provider-owns-root stages nothing, so every
        // active scope must already carry the profile:
        // top level alone refuses naming the module
        // scope, and the full every-scope carrier plans.
        let provider = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::ProviderOwnsRoot))
        };
        let (dir, request) = write_manifest(
            "repro-provider-top-only",
            &canonical_env_manifest(),
            bound_request(),
        );
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("module"), "{error}");
        assert!(error.to_string().contains("LC_ALL"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
        let mut module_env = String::from("  build-options:\n    env:\n");
        for (key, value) in canonical_profile_pairs() {
            module_env.push_str(&format!("      {key}: '{value}'\n"));
        }
        let full = canonical_env_manifest().replace(
            "  buildsystem: simple\n",
            &format!("  buildsystem: simple\n{module_env}"),
        );
        let (dir, request) = write_manifest("repro-provider-scopes", &full, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = provider(&request).unwrap();
        assert!(built.config_files().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn provider_owns_root_epoch_needs_manifest_sandbox_env() {
        let backend = FlatpakBackend::default();
        let provider = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::ProviderOwnsRoot))
        };
        // Provider-owns-root stages nothing, so under a
        // declared epoch a manifest without the canonical
        // profile in top-level build-options env refuses
        // naming the carrier and the missing keys: the
        // sandbox env cannot reach the module otherwise.
        let (dir, request) = write_manifest("repro-provider-env", LOCAL_YAML, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = provider(&request).unwrap_err();
        for named in ["provider-owns-root", "build-options", "sandbox", "LC_ALL"] {
            assert!(error.to_string().contains(named), "{named}: {error}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        // A partial carrier refuses naming what is missing.
        let partial = LOCAL_YAML.replace(
            "command: app\n",
            "command: app\nbuild-options:\n  env:\n    \
             SOURCE_DATE_EPOCH: '1767225600'\n    TZ: UTC\n",
        );
        let (dir, request) = write_manifest("repro-provider-partial", &partial, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("LC_ALL"), "{error}");
        assert!(error.to_string().contains("PYTHONHASHSEED"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
        // A manifest already carrying every canonical key
        // in every active scope needs no staged carrier and
        // plans as written, profile argv and step env
        // included. A numeric epoch entry carries the
        // profile value.
        let mut module_env = String::from("  build-options:\n    env:\n");
        for (key, value) in canonical_profile_pairs() {
            module_env.push_str(&format!("      {key}: '{value}'\n"));
        }
        let full = canonical_env_manifest()
            .replace(
                "SOURCE_DATE_EPOCH: '1767225600'",
                "SOURCE_DATE_EPOCH: 1767225600",
            )
            .replace(
                "  buildsystem: simple\n",
                &format!("  buildsystem: simple\n{module_env}"),
            );
        let (dir, request) = write_manifest("repro-provider-full", &full, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let built = provider(&request).unwrap();
        assert!(built.config_files().is_empty());
        assert!(built.staging().is_empty());
        let builder = built
            .build_steps()
            .iter()
            .find(|step| step.id == "flatpak-builder")
            .unwrap();
        let args = builder.command.resolved_args("/buildroot").unwrap();
        assert_eq!(
            args.last().map(String::as_str),
            Some("SOURCES/flatpak.yaml")
        );
        assert!(
            args.contains(&"--override-source-date-epoch=1767225600".to_owned()),
            "{args:?}"
        );
        assert!(args.contains(&"--jobs=1".to_owned()), "{args:?}");
        assert_eq!(
            builder.env.get("TZ").map(|value| value.resolve("")),
            Some("UTC".to_owned())
        );
        let ids: Vec<&str> = built
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        let builder_at = ids.iter().position(|id| *id == "flatpak-builder").unwrap();
        assert_eq!(
            &ids[builder_at - 2..builder_at],
            ["clean-ostree-repo", "clean-builder-state"],
            "{ids:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        // The full carrier does not waive the judge: a
        // module override inconsistent with the profile
        // still refuses.
        let overridden = full.replace("      TZ: 'UTC'", "      TZ: Europe/London");
        let (dir, request) =
            write_manifest("repro-provider-override", &overridden, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = provider(&request).unwrap_err();
        assert!(error.to_string().contains("TZ"), "{error}");
        assert!(error.to_string().contains("build-options"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reproducible_profile_refuses_uncarryable_sandbox_env_shape() {
        // A carrier shape the generic rewrite cannot carry
        // whole refuses naming the build-options carrier
        // instead of staging a manifest whose sandbox env
        // differs from the judged typed manifest.
        let profile: BTreeMap<String, String> = canonical_profile_pairs()
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        for (label, text, format) in [
            (
                "both spellings",
                r#"{"build-options":{},"build_options":{}}"#,
                ManifestFormat::Json,
            ),
            (
                "non-mapping build-options",
                r#"{"build-options":[]}"#,
                ManifestFormat::Json,
            ),
            (
                "non-mapping env",
                r#"{"build-options":{"env":[]}}"#,
                ManifestFormat::Json,
            ),
            ("non-mapping root", "[]", ManifestFormat::Json),
            (
                "merge-key carrier",
                "build-options:\n  <<: {env: {TZ: Europe/London}}\n",
                ManifestFormat::Yaml,
            ),
            (
                "merge-key env",
                "build-options:\n  env:\n    <<: {TZ: Europe/London}\n",
                ManifestFormat::Yaml,
            ),
        ] {
            let error = rewrite_manifest_text(
                text,
                format,
                &[],
                0,
                Some(&profile),
                &local_manifest(),
                "x86_64",
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("build-options"),
                "{label}: {error}"
            );
            assert!(error.to_string().contains("sandbox"), "{label}: {error}");
        }
        // A duplicate JSON key refuses instead of
        // collapsing in the generic rewrite.
        let error = rewrite_manifest_text(
            r#"{"build-options":{},"build-options":{}}"#,
            ManifestFormat::Json,
            &[],
            0,
            Some(&profile),
            &local_manifest(),
            "x86_64",
        )
        .unwrap_err();
        assert!(error.to_string().contains("duplicate"), "{error}");
        // Null mappings stage as fresh carriers.
        let rewritten = rewrite_manifest_text(
            "build-options:\n",
            ManifestFormat::Yaml,
            &[],
            0,
            Some(&profile),
            &local_manifest(),
            "x86_64",
        )
        .unwrap();
        assert!(rewritten.contains("TZ: UTC"), "{rewritten}");
        let rewritten = rewrite_manifest_text(
            r#"{"build-options":{"env":null}}"#,
            ManifestFormat::Json,
            &[],
            0,
            Some(&profile),
            &local_manifest(),
            "x86_64",
        )
        .unwrap();
        assert!(rewritten.contains("\"TZ\": \"UTC\""), "{rewritten}");
        // At plan level a merge-key carrier refuses the
        // same way: its merged entries never reached the
        // typed judge.
        let backend = FlatpakBackend::default();
        let merged = LOCAL_YAML.replace(
            "command: app\n",
            "command: app\nbuild-options:\n  <<: {env: {TZ: Europe/London}}\n",
        );
        let (dir, request) = write_manifest("repro-sandbox-merge-key", &merged, bound_request());
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let error = plan(&backend, &request).unwrap_err();
        assert!(error.to_string().contains("build-options"), "{error}");
        assert!(error.to_string().contains("sandbox"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn provider_owns_root_builder_plan_shape() {
        use std::num::NonZeroU32;
        let backend = FlatpakBackend::default();
        assert_eq!(
            backend.execution_modes(),
            [ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
        );
        assert!(
            backend
                .claimed()
                .iter()
                .all(|claimed| claimed.mode == ExecutionMode::EngineRoot)
        );
        // No resolved dependencies: flatpak-builder reads the
        // declared refs from the host installation, offline.
        let (dir, request) = write_manifest("provider-no-deps", LOCAL_YAML, bound_request());
        let request = request.with_jobs(NonZeroU32::new(4).unwrap());
        let built = backend
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        assert_eq!(built.mode(), ExecutionMode::ProviderOwnsRoot);
        assert!(built.install().steps().is_empty());
        assert!(built.staging().is_empty());
        assert!(built.config_files().is_empty());
        assert!(built.directories().is_empty());
        let steps = built.build_steps();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].id, "provider-dirs");
        assert_eq!(
            steps[0].command.resolved_args("/buildroot").unwrap(),
            ["-p", "/buildroot/OTHER", "/buildroot/BUILD"]
        );
        assert_eq!(steps[1].id, "flatpak-builder");
        assert!(steps[1].nested_userns);
        assert!(steps[1].env.is_empty());
        assert_eq!(
            steps[1].command.resolved_args("/buildroot").unwrap(),
            [
                "--jobs=4",
                "--state-dir=BUILD/.flatpak-builder",
                "--arch=x86_64",
                "--default-branch=1.2",
                "--force-clean",
                "--disable-download",
                "--disable-rofiles-fuse",
                "--repo=BUILD/repo",
                "BUILD/build-dir",
                "SOURCES/flatpak.yaml",
            ]
        );
        assert_eq!(steps[2].id, "flatpak-bundle");
        assert_eq!(
            steps[2].command.resolved_args("/buildroot").unwrap(),
            [
                "build-bundle",
                "--arch=x86_64",
                "--runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo",
                "BUILD/repo",
                "OTHER/org.example.App-1.2.flatpak",
                "org.example.App",
                "1.2",
            ]
        );
        assert_eq!(built.artifact_specs().len(), 1);
        assert_eq!(built.artifact_specs()[0].kind(), "flatpak-bundle");
        assert_eq!(
            built.artifact_specs()[0].pattern(),
            "OTHER/org.example.App-1.2.flatpak"
        );
        assert!(built.artifact_specs()[0].required());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn provider_owns_root_staged_bundle_pair_installs_as_build_steps() {
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("provider-pair", LOCAL_YAML, bound_request());
        let request = request
            .with_dependencies(
                [
                    dependency("org.example.Sdk-v1", Some("bundles/sdk.flatpak")),
                    dependency("org.example.Platform-v1", Some("bundles/platform.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let built = backend
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap();
        assert!(built.install().steps().is_empty());
        assert!(built.staging().is_empty());
        let steps = built.build_steps();
        let ids: Vec<&str> = steps.iter().map(|step| step.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "provider-dirs",
                "clean-system",
                "clean-user",
                "clean-config",
                "install-runtime",
                "install-sdk",
                "flatpak-builder",
                "flatpak-bundle",
            ]
        );
        assert_eq!(
            steps[0].command.resolved_args("/buildroot").unwrap(),
            [
                "-p",
                "/buildroot/OTHER",
                "/buildroot/BUILD",
                "/buildroot/var/lib/flatpak",
                "/buildroot/var/lib/flatpak-user",
                "/buildroot/var/lib/flatpak-config",
            ]
        );
        // Runtime before SDK, from the root-layout locations,
        // into the pinned installation directories.
        assert_eq!(
            steps[4].command.resolved_args("/buildroot").unwrap(),
            [
                "install",
                "--system",
                "--bundle",
                "--reinstall",
                "--noninteractive",
                "--assumeyes",
                "--no-deps",
                "--no-related",
                "--arch=x86_64",
                "/buildroot/bundles/platform.flatpak",
            ]
        );
        assert_eq!(
            steps[5]
                .command
                .resolved_args("/buildroot")
                .unwrap()
                .last()
                .map(String::as_str),
            Some("/buildroot/bundles/sdk.flatpak")
        );
        for step in &steps[1..7] {
            assert!(step.env.contains_key("FLATPAK_SYSTEM_DIR"), "{}", step.id);
            assert!(step.env.contains_key("FLATPAK_USER_DIR"), "{}", step.id);
            assert!(step.env.contains_key("FLATPAK_CONFIG_DIR"), "{}", step.id);
        }
        assert!(steps[6].nested_userns);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn provider_owns_root_refuses_rpm_closure_and_flagged_pair() {
        let backend = FlatpakBackend::default();
        let (dir, base) = write_manifest("provider-refusals", LOCAL_YAML, bound_request());
        let provider = |request: &BuildRequest| {
            backend.plan(&PlanContext::new(request, ExecutionMode::ProviderOwnsRoot))
        };
        // The rpm closure refuses in provider mode, at plan
        // and at init, naming the shape.
        let closure = base
            .clone()
            .with_dependencies(
                [
                    dependency("bash", Some("bash.rpm")).with_preinstall(true),
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = provider(&closure).unwrap_err();
        assert!(error.to_string().contains("rpm-closure"), "{error}");
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        let closure = closure.with_execution_mode(ExecutionMode::ProviderOwnsRoot);
        let error = backend.validate_init(&closure).unwrap_err();
        assert!(error.to_string().contains("rpm-closure"), "{error}");
        // A flagged staged pair refuses naming the flag.
        let flagged = base
            .clone()
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("bundles/platform.flatpak"))
                        .with_noinstall(true),
                    dependency("org.example.Sdk-v1", Some("bundles/sdk.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = provider(&flagged).unwrap_err();
        assert!(error.to_string().contains("noinstall"), "{error}");
        // A lone SDK bundle refuses naming the missing runtime.
        let lone = base
            .with_dependencies(
                [dependency(
                    "org.example.Sdk-v1",
                    Some("bundles/sdk.flatpak"),
                )]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = provider(&lone).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("runtime/org.example.Platform/x86_64/1"),
            "{error}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn declaration_names_runtime_sdk_sources_and_unsigned_bundle() {
        let declaration = declaration(&manifest(), &request()).unwrap();
        assert_eq!(
            declaration.dependencies,
            vec![
                Dependency {
                    name: "org.gnome.Sdk-v3.38".into(),
                    constraint: None,
                },
                Dependency {
                    name: "org.gnome.Platform-v3.38".into(),
                    constraint: None,
                },
            ]
        );
        assert_eq!(
            declaration.inputs,
            vec![
                Input {
                    name: "manifest".into(),
                    source: InputSource::File("flatpak.yaml".into()),
                },
                Input {
                    name: "source:0".into(),
                    source: InputSource::Url(
                        "https://example.org/gnome-mahjongg-3.38.2.tar.xz".into()
                    ),
                },
                Input {
                    name: "source:1".into(),
                    source: InputSource::File("fix.patch".into()),
                },
            ]
        );
        assert_eq!(
            declaration.outputs,
            vec![Output {
                name: "OTHER/org.gnome.Mahjongg-3.38.2.flatpak".into(),
                kind: "flatpak-bundle".into(),
                name_is_placeholder: false,
            }]
        );
    }

    #[test]
    fn builder_argv_is_delegated_offline_and_unsigned() {
        let command = builder(&local_manifest(), "x86_64", Path::new("flatpak.yaml")).unwrap();
        assert_eq!(command.program(), "flatpak-builder");
        assert_eq!(
            command.args(),
            [
                "--arch=x86_64",
                "--default-branch=1.2",
                "--force-clean",
                "--disable-download",
                "--disable-rofiles-fuse",
                "--repo=BUILD/repo",
                "BUILD/build-dir",
                "flatpak.yaml",
            ]
        );
        assert!(!command.args().iter().any(|arg| arg.contains("gpg")));
    }

    #[test]
    fn bundle_argv_is_unsigned_with_release_suffix() {
        let command = bundle(&manifest(), "aarch64", Some("1")).unwrap();
        assert_eq!(command.program(), "flatpak");
        assert_eq!(
            command.args(),
            [
                "build-bundle",
                "--arch=aarch64",
                "--runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo",
                "BUILD/repo",
                "OTHER/org.gnome.Mahjongg-3.38.2-1.flatpak",
                "org.gnome.Mahjongg",
                "3.38.2",
            ]
        );
        assert!(!command.args().iter().any(|arg| arg.contains("gpg")));
        assert!(bundle(&manifest(), "x86_64", Some("../1")).is_err());
    }

    #[test]
    fn validate_init_refuses_invalid_release_suffix() {
        // `release` is advertised as supported, so a suffix
        // the bundle name cannot carry refuses at init, before
        // an adapter touches the build root: `--clean
        // --release 1-2` must not delete an unmarked root and
        // only then refuse in declare/plan.
        let backend = FlatpakBackend::default();
        for bad in ["1-2", "../1", "a b"] {
            let request = request().with_release(bad).unwrap();
            let error = backend.validate_init(&request).unwrap_err();
            assert!(error.to_string().contains("release"), "{bad:?}: {error}");
        }
        assert!(
            backend
                .validate_init(&request().with_release("1.2").unwrap())
                .is_ok()
        );
        assert!(backend.validate_init(&request()).is_ok());
    }

    #[test]
    fn validate_init_and_plan_refuse_cross_host_arch() {
        // `metadata` is advertised: a host arch differing
        // from the target is a cross build and refuses at
        // init and in plan, before a native rpm closure is
        // prepared for it. The same arch passes both.
        let backend = FlatpakBackend::default();
        let cross = request().with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_host_arch("aarch64")
                .unwrap(),
        );
        let error = backend.validate_init(&cross).unwrap_err();
        assert!(error.to_string().contains("host_arch"), "{error}");
        let (dir, cross) = write_manifest(
            "cross-host-arch",
            LOCAL_YAML,
            bound_request().with_metadata(
                buildcrab_core::contract::BuildMetadata::default()
                    .with_host_arch("aarch64")
                    .unwrap(),
            ),
        );
        let error = plan(&backend, &cross).unwrap_err();
        assert!(error.to_string().contains("host_arch"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
        let native = request().with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_host_arch("x86_64")
                .unwrap(),
        );
        assert!(backend.validate_init(&native).is_ok());
    }

    #[test]
    fn manifest_branch_selects_bundle_branch() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nbranch: stable\n",
        )
        .unwrap();
        let command = bundle(&manifest, "x86_64", None).unwrap();
        assert_eq!(
            command.args().last().and_then(|arg| arg.as_literal()),
            Some("stable")
        );
        assert_eq!(
            bundle_file_name(&manifest, None).unwrap(),
            "org.example.App-0.flatpak"
        );
    }

    #[test]
    fn unsupported_source_types_fail_loudly() {
        for kind in ["git", "dir", "script", "extra-data", "bzr"] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n\
                 modules:\n- name: app\n  sources:\n  - type: {kind}\n    url: https://example.org/app.git\n"
            );
            let manifest = parse_manifest(ManifestFormat::Yaml, &content).unwrap();
            let err = declaration(&manifest, &request()).unwrap_err();
            assert!(matches!(err, BackendError::Unsupported(_)), "{kind}: {err}");
        }
    }

    #[test]
    fn inactive_modules_do_not_declare_sources() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n\
             - name: off\n  disabled: true\n  sources:\n  - type: git\n    url: https://example.org/off.git\n\
             - name: arm-only\n  only-arches: [aarch64]\n  sources:\n  - type: git\n    url: https://example.org/arm.git\n\
             - name: app\n  skip-arches: [x86_64]\n  sources:\n  - type: git\n    url: https://example.org/app.git\n",
        )
        .unwrap();
        let declaration = declaration(&manifest, &request()).unwrap();
        assert_eq!(declaration.inputs.len(), 1);
    }

    #[test]
    fn nested_module_sources_are_declared() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources:\n  - type: archive\n    url: app-1.tar.gz\n\
             \x20\x20modules:\n    - name: lib\n      sources:\n      - type: archive\n        path: lib-1.tar.gz\n",
        )
        .unwrap();
        let declaration = declaration(&manifest, &request()).unwrap();
        assert_eq!(
            declaration.inputs[1].source,
            InputSource::File("lib-1.tar.gz".into())
        );
        assert_eq!(
            declaration.inputs[2].source,
            InputSource::File("app-1.tar.gz".into())
        );
    }

    #[test]
    fn archive_url_schemes_are_classified() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources:\n  - type: archive\n    url: ftp://example.org/app.tar.gz\n",
        )
        .unwrap();
        let err = declaration(&manifest, &request()).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
    }

    #[test]
    fn empty_arch_fails_loudly() {
        assert!(builder(&manifest(), "", Path::new("flatpak.yaml")).is_err());
        assert!(bundle(&manifest(), "x86 64", None).is_err());
        let request = request().with_arch("x86-64").unwrap();
        assert!(declaration(&manifest(), &request).is_err());
    }

    #[test]
    fn patch_paths_source_arches_and_metadata_are_declared() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nmetadata: app.metadata\n\
             modules:\n- name: app\n  sources:\n\
             \x20 - type: patch\n    paths: [a.patch, b.patch]\n\
             \x20 - type: archive\n    only-arches: [aarch64]\n    url: https://example.org/arm.tar.gz\n\
             \x20 - type: file\n    path: local.txt\n    url: https://example.org/remote.txt\n",
        )
        .unwrap();
        let declaration = declaration(&manifest, &request()).unwrap();
        let sources: Vec<&InputSource> = declaration
            .inputs
            .iter()
            .map(|input| &input.source)
            .collect();
        assert_eq!(
            sources,
            vec![
                &InputSource::File("flatpak.yaml".into()),
                &InputSource::File("app.metadata".into()),
                &InputSource::File("a.patch".into()),
                &InputSource::File("b.patch".into()),
                &InputSource::Url("https://example.org/remote.txt".into()),
            ]
        );
        assert_eq!(declaration.inputs[2].name, "source:0");
    }

    #[test]
    fn local_paths_outside_source_tree_fail_loudly() {
        for extra in [
            "metadata: ../app.metadata\n",
            "metadata: /absolute/app.metadata\n",
            "metadata: ''\n",
            "metadata: .\n",
            "modules:\n- name: app\n  sources:\n  - type: patch\n    paths: ['../fix.patch', '']\n",
            "modules:\n- name: app\n  sources:\n  - type: patch\n    path: a/../../fix.patch\n",
            "modules:\n- name: app\n  sources:\n  - type: file\n    path: /absolute/example\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    path: ../app.tar.gz\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: ../app.tar.gz\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: /absolute/app.tar.gz\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: ''\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: file:///absolute/app.tar.gz\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: 'file:../app.tar.gz'\n",
            "modules:\n- name: app\n  sources:\n  - type: file\n    url: https://example.org/a\n    path: ../outside\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: https://example.org/a.tar.gz\n    path: /absolute/outside\n",
            "modules:\n- name: app\n  sources:\n  - type: file\n    url: https://example.org/a\n    paths: ['../outside']\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    path: app.tar.gz\n    paths: ['']\n",
        ] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n{extra}"
            );
            let manifest = parse_manifest(ManifestFormat::Yaml, &content).unwrap();
            let err = declaration(&manifest, &request()).unwrap_err();
            assert!(
                matches!(err, BackendError::InvalidRecipe(_)),
                "{extra}: {err}"
            );
        }
    }

    #[test]
    fn source_tree_relative_local_paths_are_declared() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nmetadata: sub/app.metadata\n\
             modules:\n- name: app\n  sources:\n\
             \x20 - type: patch\n    path: ./fix.patch\n\
             \x20 - type: archive\n    url: sub/app.tar.gz\n\
             \x20 - type: file\n    url: abcd\u{e9}.txt\n",
        )
        .unwrap();
        let declaration = declaration(&manifest, &request()).unwrap();
        let sources: Vec<&InputSource> = declaration
            .inputs
            .iter()
            .map(|input| &input.source)
            .collect();
        assert_eq!(
            sources,
            vec![
                &InputSource::File("flatpak.yaml".into()),
                &InputSource::File("sub/app.metadata".into()),
                &InputSource::File("fix.patch".into()),
                &InputSource::File("sub/app.tar.gz".into()),
                &InputSource::File("abcd\u{e9}.txt".into()),
            ]
        );
    }

    #[test]
    fn directly_constructed_manifest_is_validated_before_use() {
        let mut invalid = manifest();
        invalid.app_id = "org.App".into();
        assert!(declaration(&invalid, &request()).is_err());
        assert!(bundle(&invalid, "x86_64", None).is_err());

        let mut invalid = manifest();
        invalid.branch = Some("stable/test".into());
        assert!(bundle(&invalid, "x86_64", None).is_err());

        let mut invalid = manifest();
        invalid.build_version = "../1".into();
        assert!(builder(&invalid, "x86_64", Path::new("flatpak.yaml")).is_err());
        assert!(bundle(&invalid, "x86_64", None).is_err());

        let mut invalid = manifest();
        invalid.metadata = Some("../evil".into());
        assert!(builder(&invalid, "x86_64", Path::new("flatpak.yaml")).is_err());
        assert!(bundle(&invalid, "x86_64", None).is_err());
    }

    #[test]
    fn dest_and_mirror_urls_fail_loudly() {
        for extra in [
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: https://example.org/app.tar.gz\n    dest: ../../evil\n",
            "modules:\n- name: app\n  sources:\n  - type: file\n    path: local.txt\n    dest-filename: ../evil.txt\n",
            "modules:\n- name: app\n  sources:\n  - type: file\n    path: local.txt\n    dest-filename: /absolute/evil.txt\n",
            "modules:\n- name: app\n  sources:\n  - type: patch\n    path: fix.patch\n    dest: ../evil\n",
            "modules:\n- name: app\n  subdir: ../evil\n  sources:\n  - type: file\n    path: local.txt\n",
            "metadata: a/.\n",
        ] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n{extra}"
            );
            let manifest = parse_manifest(ManifestFormat::Yaml, &content).unwrap();
            assert!(declaration(&manifest, &request()).is_err(), "{extra}");
        }
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources:\n  - type: archive\n    \
             url: https://example.org/app.tar.gz\n    \
             mirror-urls: [https://mirror.example.org/app.tar.gz]\n",
        )
        .unwrap();
        let err = declaration(&manifest, &request()).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
    }

    #[test]
    fn relative_dest_and_file_urls_are_declared() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  subdir: sub\n  sources:\n\
             \x20 - type: archive\n    url: file:local.tar.gz\n    dest: .\n\
             \x20 - type: file\n    url: file:./local.txt\n    dest: sub/dir\n    dest-filename: renamed.txt\n",
        )
        .unwrap();
        let declaration = declaration(&manifest, &request()).unwrap();
        let sources: Vec<&InputSource> = declaration
            .inputs
            .iter()
            .map(|input| &input.source)
            .collect();
        assert_eq!(
            sources,
            vec![
                &InputSource::File("flatpak.yaml".into()),
                &InputSource::File("local.tar.gz".into()),
                &InputSource::File("local.txt".into()),
            ]
        );
    }

    #[test]
    fn invalid_arch_and_long_id_fail_loudly() {
        for arch in ["..", ".", "x86_64.", ".x86_64", "x86-64", "a.b", ""] {
            assert!(
                builder(&manifest(), arch, Path::new("flatpak.yaml")).is_err(),
                "{arch}"
            );
            assert!(bundle(&manifest(), arch, None).is_err(), "{arch}");
        }
        let long_id = format!("org.example.{}", "a".repeat(244));
        assert_eq!(long_id.len(), 256);
        let content = format!(
            "app-id: {long_id}\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n"
        );
        assert!(parse_manifest(ManifestFormat::Yaml, &content).is_err());
    }

    #[test]
    fn underscore_key_aliases_are_not_ignored() {
        for extra in [
            "sdk_extensions: [org.example.Extension]\n",
            "add_extensions: {org.example.Extension: {directory: ext}}\n",
            "add-build_extensions: {org.example.Extension: {directory: ext}}\n",
            "build_runtime: true\n",
            "token_type: 1\n",
            "metadata_platform: ../evil\n",
            "modules:\n- name: app\n  license-files: ['../../etc/passwd']\n",
            "modules:\n- name: app\n  license_files: ['/etc/passwd']\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: https://example.org/app.tar.gz\n    mirror_urls: [https://mirror.example.org/app.tar.gz]\n",
            "modules:\n- name: app\n  sources:\n  - type: file\n    path: local.txt\n    dest_filename: ../evil.txt\n",
        ] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n{extra}"
            );
            if let Ok(manifest) = parse_manifest(ManifestFormat::Yaml, &content) {
                assert!(declaration(&manifest, &request()).is_err(), "{extra}");
            }
        }
        // Underscore forms of modelled keys parse as the same key.
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app_id: org.example.App\nruntime: org.example.Platform\n\
             runtime_version: '1'\nsdk: org.example.Sdk\n",
        )
        .unwrap();
        assert_eq!(manifest.app_id, "org.example.App");
        // Both spellings at once is a duplicate, not a silent pick.
        assert!(
            parse_manifest(
                ManifestFormat::Yaml,
                "app-id: org.example.App\napp_id: org.example.Other\n\
             runtime: org.example.Platform\nruntime-version: '1'\nsdk: org.example.Sdk\n",
            )
            .is_err()
        );
    }

    #[test]
    fn encoded_or_nul_local_paths_fail_loudly() {
        for extra in [
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: 'file:%2fetc%2fpasswd'\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: 'file:local.tar.gz?x=../evil'\n",
            "modules:\n- name: app\n  sources:\n  - type: archive\n    url: '%2e%2e/evil.tar.gz'\n",
            "metadata: \"a\\u0000b\"\n",
        ] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n{extra}"
            );
            let manifest = parse_manifest(ManifestFormat::Yaml, &content).unwrap();
            assert!(declaration(&manifest, &request()).is_err(), "{extra}");
        }
    }

    #[test]
    fn builder_manifest_path_cannot_be_an_option() {
        for path in ["--gpg-sign=key.yaml", "--repo=/tmp/evil.yaml", "--help", ""] {
            assert!(
                builder(&local_manifest(), "x86_64", Path::new(path)).is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn build_version_inside_block_scalar_is_content() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  build-commands:\n  - |\n    echo hi\n#!BuildVersion: 9.9\n",
        )
        .unwrap();
        assert_eq!(manifest.build_version, "0");
    }

    #[test]
    fn build_version_survives_yaml_preamble_shapes() {
        for preamble in [
            "--- # comment\n#!BuildVersion: 1.2\n",
            "%YAML 1.2\n---\n#!BuildVersion: 1.2\n",
            "\u{feff}#!BuildVersion: 1.2\n",
            "---\r\n#!BuildVersion: 1.2\r\n",
        ] {
            let content = format!(
                "{preamble}app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n"
            );
            let manifest = parse_manifest(ManifestFormat::Yaml, &content).unwrap();
            assert_eq!(manifest.build_version, "1.2", "{preamble:?}");
        }
    }

    #[test]
    fn normalized_http_urls_fail_loudly() {
        for url in [
            "https://example.org/app\u{0}.tar.gz",
            "https://example.org/app\t.tar.gz",
            "https://example.org/app .tar.gz",
            "https://example.org\\app.tar.gz",
            "https:///app.tar.gz",
        ] {
            let content = format!(
                "app-id: org.example.App\nruntime: org.example.Platform\n\
                 runtime-version: '1'\nsdk: org.example.Sdk\n\
                 modules:\n- name: app\n  sources:\n  - type: archive\n    url: {url:?}\n"
            );
            let manifest = parse_manifest(ManifestFormat::Yaml, &content).unwrap();
            assert!(declaration(&manifest, &request()).is_err(), "{url:?}");
        }
    }

    #[test]
    fn declared_url_keeps_the_manifest_spelling() {
        // The engine matches materialized inputs by exact URL
        // string, so declaration retains the manifest value; the
        // parsed URL only validates it.
        let content = "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources:\n  - type: archive\n\
             \x20   url: https://EXAMPLE.org:443/src.tar.gz\n";
        let manifest = parse_manifest(ManifestFormat::Yaml, content).unwrap();
        let declaration = declaration(&manifest, &request()).unwrap();
        assert_eq!(
            declaration.inputs[1].source,
            InputSource::Url("https://EXAMPLE.org:443/src.tar.gz".into())
        );
    }

    #[test]
    fn recipe_outside_source_tree_fails_loudly() {
        for recipe in [
            "../flatpak.yaml",
            "a/../../flatpak.yaml",
            "/outside/flatpak.yaml",
            "",
            ".",
            "flatpak.yaml/",
            "flatpak.yaml/.",
            "sub/flatpak.yaml/",
            "sub/flatpak.yaml/.",
        ] {
            // Parent-directory and empty spellings are refused by
            // the contract before the backend sees them.
            let Ok(request) = request().with_recipe(recipe) else {
                continue;
            };
            let err = declaration(&manifest(), &request).unwrap_err();
            assert!(
                matches!(err, BackendError::InvalidRecipe(_)),
                "{recipe}: {err}"
            );
        }
        for path in [
            "../flatpak.yaml",
            "/outside/flatpak.yaml",
            "flatpak.yaml/",
            "flatpak.yaml/.",
        ] {
            assert!(
                builder(&local_manifest(), "x86_64", Path::new(path)).is_err(),
                "{path}"
            );
        }
        // An absolute recipe inside an absolute source tree is
        // declared by its source-tree-relative path. The base is a
        // native absolute path: a rooted path without a drive
        // prefix is not absolute on Windows.
        let tree = std::env::temp_dir().join("buildcrab-flatpak-tree");
        let mut request = request();
        request = request.with_sources(tree.join("src")).unwrap();
        request = request
            .with_recipe(tree.join("src").join("flatpak.yaml"))
            .unwrap();
        let declared = declaration(&manifest(), &request).unwrap();
        assert_eq!(
            declared.inputs[0].source,
            InputSource::File("flatpak.yaml".into())
        );
        request = request
            .with_recipe(tree.join("src2").join("flatpak.yaml"))
            .unwrap();
        assert!(declaration(&manifest(), &request).is_err());
        // Directory-only spellings of an absolute recipe are
        // refused, by the contract or on the original spelling
        // before normalization.
        for suffix in ["/", "/."] {
            let Ok(spelled) = request.clone().with_recipe(PathBuf::from(format!(
                "{}{suffix}",
                tree.join("src").join("flatpak.yaml").display()
            ))) else {
                continue;
            };
            let spelled = spelled.with_sources(tree.join("src")).unwrap();
            assert!(
                declaration(&manifest(), &spelled).is_err(),
                "{:?}",
                spelled.recipe()
            );
        }
    }

    #[test]
    fn backend_refuses_recipe_outside_source_tree() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-flatpak-escape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(dir.join("flatpak.yaml"), YAML).unwrap();
        let backend = FlatpakBackend::default();
        assert!(request().with_recipe("../flatpak.yaml").is_err());
        {
            let recipe = dir.join("flatpak.yaml");
            let request = request()
                .with_recipe(recipe)
                .unwrap()
                .with_sources(src.clone())
                .unwrap();
            assert!(backend.declare(&request).is_err(), "{:?}", request.recipe());
            assert!(plan(&backend, &request).is_err(), "{:?}", request.recipe());
        }
        // An absolute recipe inside the tree works and is declared
        // and delegated by its relative path.
        std::fs::write(src.join("flatpak.yaml"), LOCAL_YAML).unwrap();
        let request = bound_request()
            .with_recipe(src.join("flatpak.yaml"))
            .unwrap()
            .with_sources(src.clone())
            .unwrap();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(
            declaration.inputs[0].source,
            InputSource::File("flatpak.yaml".into())
        );
        let plan = plan(&backend, &request).unwrap();
        assert_eq!(plan.build_steps().len(), 2);
        assert_eq!(
            plan.build_steps()[0]
                .command
                .args()
                .last()
                .and_then(|arg| arg.as_literal()),
            Some("SOURCES/flatpak.yaml")
        );
        assert_eq!(plan.build_steps()[1].command.program(), "flatpak");
        // The nested-userns exception is the builder's alone;
        // widening it to the bundle step fails here.
        assert!(plan.build_steps()[0].nested_userns);
        assert!(!plan.build_steps()[1].nested_userns);
        assert_eq!(plan.artifact_specs()[0].kind(), "flatpak-bundle");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backend_refuses_symlinked_recipe_escaping_source_tree() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-flatpak-escape-link-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(dir.join("flatpak.yaml"), YAML).unwrap();
        std::os::unix::fs::symlink(dir.join("flatpak.yaml"), src.join("flatpak.yaml")).unwrap();
        let request = request().with_sources(src).unwrap();
        let backend = FlatpakBackend::default();
        assert!(backend.declare(&request).is_err());
        assert!(plan(&backend, &request).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nested_manifest_local_inputs_are_declared_beside_the_manifest() {
        // flatpak-builder resolves local files relative to the
        // manifest parent, so every local input form is declared
        // under that parent, not at the source root.
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nmetadata: app.metadata\n\
             modules:\n- name: app\n  sources:\n\
             \x20 - type: patch\n    path: fix.patch\n    paths: [more.patch]\n\
             \x20 - type: archive\n    path: app.tar.gz\n\
             \x20 - type: file\n    path: local.txt\n\
             \x20 - type: archive\n    url: file:vendored.tar.gz\n\
             \x20 - type: file\n    url: bare.txt\n\
             \x20 - type: archive\n    url: https://example.org/remote.tar.gz\n\
             \x20 modules:\n    - name: lib\n      sources:\n\
             \x20     - type: patch\n        path: lib.patch\n",
        )
        .unwrap();
        let mut request = request();
        request = request.with_recipe("sub/flatpak.yaml").unwrap();
        let declared = declaration(&manifest, &request).unwrap();
        let sources: Vec<&InputSource> =
            declared.inputs.iter().map(|input| &input.source).collect();
        assert_eq!(
            sources,
            vec![
                &InputSource::File("sub/flatpak.yaml".into()),
                &InputSource::File("sub/app.metadata".into()),
                &InputSource::File("sub/lib.patch".into()),
                &InputSource::File("sub/fix.patch".into()),
                &InputSource::File("sub/more.patch".into()),
                &InputSource::File("sub/app.tar.gz".into()),
                &InputSource::File("sub/local.txt".into()),
                &InputSource::File("sub/vendored.tar.gz".into()),
                &InputSource::File("sub/bare.txt".into()),
                &InputSource::Url("https://example.org/remote.tar.gz".into()),
            ]
        );
        // An absolute recipe inside an absolute tree reduces to the
        // same nested relative form for the manifest and its inputs.
        let tree = std::env::temp_dir().join("buildcrab-flatpak-tree");
        request = request.with_sources(tree.join("src")).unwrap();
        request = request
            .with_recipe(tree.join("src").join("sub").join("flatpak.yaml"))
            .unwrap();
        let declared = declaration(&manifest, &request).unwrap();
        assert_eq!(
            declared.inputs[1].source,
            InputSource::File("sub/app.metadata".into())
        );
    }

    #[test]
    fn backend_declares_nested_manifest_inputs_beside_the_manifest() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-flatpak-nested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            sub.join("flatpak.yaml"),
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nmetadata: app.metadata\n\
             modules:\n- name: app\n  sources:\n\
             \x20 - type: patch\n    path: fix.patch\n",
        )
        .unwrap();
        std::fs::write(sub.join("app.metadata"), "metadata\n").unwrap();
        std::fs::write(sub.join("fix.patch"), "patch\n").unwrap();
        let request = bound_request()
            .with_recipe("sub/flatpak.yaml")
            .unwrap()
            .with_sources(dir.clone())
            .unwrap();
        let backend = FlatpakBackend::default();
        let declaration = backend.declare(&request).unwrap();
        let sources: Vec<&InputSource> = declaration
            .inputs
            .iter()
            .map(|input| &input.source)
            .collect();
        assert_eq!(
            sources,
            vec![
                &InputSource::File("sub/flatpak.yaml".into()),
                &InputSource::File("sub/app.metadata".into()),
                &InputSource::File("sub/fix.patch".into()),
            ]
        );
        assert_eq!(
            plan(&backend, &request).unwrap().build_steps()[0]
                .command
                .args()
                .last()
                .and_then(|arg| arg.as_literal()),
            Some("SOURCES/sub/flatpak.yaml")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bundle_file_name_over_name_max_fails_loudly() {
        // A 255-byte id is a valid flatpak id; the "-0.flatpak"
        // suffix makes the output component 265 bytes, over the
        // 255-byte file name limit.
        let parse = |app_id: &str| {
            parse_manifest(
                ManifestFormat::Yaml,
                &format!(
                    "app-id: {app_id}\nruntime: org.example.Platform\n\
                     runtime-version: '1'\nsdk: org.example.Sdk\n"
                ),
            )
            .unwrap()
        };
        let long_id = format!("org.example.{}", "a".repeat(243));
        assert_eq!(long_id.len(), 255);
        let manifest = parse(&long_id);
        assert!(bundle_file_name(&manifest, None).is_err());
        assert!(declaration(&manifest, &request()).is_err());
        assert!(bundle(&manifest, "x86_64", None).is_err());
        // Exactly 255 bytes total is writable; one byte more is
        // not, from the id, the release, or the build version.
        let edge_id = format!("org.example.{}", "a".repeat(233));
        let edge = parse(&edge_id);
        assert_eq!(bundle_file_name(&edge, None).unwrap().len(), 255);
        assert!(bundle_file_name(&edge, Some("1")).is_err());
        let over_id = format!("org.example.{}", "a".repeat(234));
        assert!(bundle_file_name(&parse(&over_id), None).is_err());
        let mut long_version = manifest.clone();
        long_version.app_id = "org.example.App".into();
        long_version.build_version = "1".repeat(300);
        assert!(bundle_file_name(&long_version, None).is_err());
    }

    #[test]
    fn credential_source_url_refused_without_echoing_it() {
        let content = "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources:\n  - type: archive\n\
             \x20   url: https://user:secret@example.org/app.tar.gz\n";
        let manifest = parse_manifest(ManifestFormat::Yaml, content).unwrap();
        let error = declaration(&manifest, &request()).unwrap_err();
        assert!(!error.to_string().contains("secret"), "{error}");
        assert!(!error.to_string().contains("user:"), "{error}");
    }

    #[test]
    fn declared_output_honours_release_and_archive_url_plans_offline() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-flatpak-dest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("flatpak.yaml"),
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\n\
             modules:\n- name: app\n  sources:\n  - type: archive\n\
             \x20   url: https://example.org/app.tar.gz\n\
             \x20   dest: vendor\n    dest-filename: renamed.tar.gz\n",
        )
        .unwrap();
        let request = bound_request()
            .with_sources(dir.clone())
            .unwrap()
            .with_release("2")
            .unwrap();
        let backend = FlatpakBackend::default();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(
            declaration.outputs[0].name,
            "OTHER/org.example.App-0-2.flatpak"
        );
        // The archive URL source plans offline: the
        // materialized file stages beside the manifest and
        // the staged manifest names it as a local path,
        // dest/dest-filename preserved.
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.staging().len(), 1);
        assert_eq!(
            built.staging()[0].source,
            StagingSource::Materialized("https://example.org/app.tar.gz".into())
        );
        let staged_name = built.staging()[0]
            .destination
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(staged_name.ends_with("app.tar.gz"), "{staged_name}");
        let rewritten = &built.config_files()[0].contents;
        assert!(rewritten.contains(&staged_name), "{rewritten}");
        assert!(rewritten.contains("dest: vendor"), "{rewritten}");
        assert!(
            rewritten.contains("dest-filename: renamed.tar.gz"),
            "{rewritten}"
        );
        assert!(!rewritten.contains("https://example.org"), "{rewritten}");
        // A lone SDK dependency without its runtime bundle
        // refuses naming the missing runtime ref.
        std::fs::write(dir.join("flatpak.yaml"), LOCAL_YAML).unwrap();
        let dependency = buildcrab_core::contract::DependencyRef::new("org.example.Sdk-v1")
            .unwrap()
            .with_location("sdk.flatpak")
            .unwrap();
        let with_deps = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
        let error = plan(&backend, &with_deps).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("runtime/org.example.Platform/x86_64/1"),
            "{error}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn backend_reads_manifest_from_source_tree_and_records_metrics() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-flatpak-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("flatpak.yaml"), LOCAL_YAML).unwrap();
        let request = bound_request().with_sources(dir.clone()).unwrap();
        let backend = FlatpakBackend::default();
        assert_eq!(backend.declare(&request).unwrap().outputs.len(), 1);
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.build_steps()[0].command.program(), "flatpak-builder");
        // Both build steps carry root-relative argv
        // (`build-dir`, `repo`, `OTHER/...`) and no workdir:
        // they run at the root.
        assert_eq!(built.build_steps().len(), 2);
        for step in built.build_steps() {
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        let missing = request.with_recipe("flatpak.json").unwrap();
        assert!(backend.declare(&missing).is_err());
        let rendered = backend.metrics().render();
        assert!(
            rendered.contains("builds.flatpak.declare.ok count=1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("builds.flatpak.declare.error count=1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("builds.flatpak.plan.ok count=1"),
            "{rendered}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn obs_topdir_layout_plans_with_layout_derived_paths() {
        let layout = buildcrab_core::contract::RootLayout::new(crate::test_root())
            .unwrap()
            .with_sources("usr/src/packages/SOURCES")
            .unwrap()
            .with_build("usr/src/packages/BUILD")
            .unwrap()
            .with_other("usr/src/packages/OTHER")
            .unwrap()
            .with_rpms("usr/src/packages/RPMS")
            .unwrap()
            .with_srpms("usr/src/packages/SRPMS")
            .unwrap()
            .with_home("home/abuild")
            .unwrap();
        let request =
            BuildRequest::new(None, "flatpak.yaml", ".", "x86_64", bound_distro(), layout).unwrap();
        let (dir, request) = write_manifest("obs-layout", LOCAL_YAML, request);
        let backend = FlatpakBackend::default();
        let declaration = backend.declare(&request).unwrap();
        assert_eq!(
            declaration.outputs[0].name,
            "usr/src/packages/OTHER/org.example.App-1.2.flatpak"
        );
        let built = plan(&backend, &request).unwrap();
        assert_eq!(
            built.artifact_specs()[0].pattern(),
            "usr/src/packages/OTHER/org.example.App-1.2.flatpak"
        );
        assert!(
            built
                .directories()
                .contains(&PathBuf::from("usr/src/packages/OTHER")),
            "{:?}",
            built.directories()
        );
        assert!(
            built
                .directories()
                .contains(&PathBuf::from("usr/src/packages/BUILD")),
            "{:?}",
            built.directories()
        );
        let builder = &built.build_steps()[0].command;
        assert!(
            builder
                .args()
                .iter()
                .any(|arg| arg == "--repo=usr/src/packages/BUILD/repo"),
            "{:?}",
            builder.args()
        );
        assert!(
            builder
                .args()
                .iter()
                .any(|arg| arg == "usr/src/packages/BUILD/build-dir"),
            "{:?}",
            builder.args()
        );
        assert_eq!(
            builder.args().last().and_then(|arg| arg.as_literal()),
            Some("usr/src/packages/SOURCES/flatpak.yaml")
        );
        let bundle = &built.build_steps()[1].command;
        assert!(
            bundle
                .args()
                .iter()
                .any(|arg| arg == "usr/src/packages/BUILD/repo"),
            "{:?}",
            bundle.args()
        );
        assert!(
            bundle
                .args()
                .iter()
                .any(|arg| arg == "usr/src/packages/OTHER/org.example.App-1.2.flatpak"),
            "{:?}",
            bundle.args()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn steps_run_under_expansion_unsafe_mount_point() {
        // No resolved runtime/SDK dependency in this plan, so
        // no step text carries a root-relative path: builder
        // and bundle argv are layout-relative paths run at the
        // typed root workdir, so an expansion-unsafe mount point
        // changes only the typed `--workdir`/`--mount` values.
        // A resolved pair adds pinned installation-directory
        // root-path environment and refuses such a mount point
        // instead.
        let backend = FlatpakBackend::default();
        let (dir, bound) = write_manifest("unsafe-mount", LOCAL_YAML, bound_request());
        let built = plan(&backend, &bound).unwrap();
        for mount in ["/build root", "/build%nil"] {
            let invocations =
                super::super::run_steps_under_expansion_unsafe_mount(built.build_steps(), mount);
            assert_eq!(invocations.len(), 2, "{mount}");
            for invocation in &invocations {
                assert!(
                    invocation.args.contains(&format!("--workdir={mount}")),
                    "{mount}: {:?}",
                    invocation.args
                );
                // Typed bind targets name the mount point; no
                // environment value carries it into a shell.
                assert!(
                    !invocation.args.iter().any(|arg| arg.starts_with("--env=")),
                    "{mount}: {:?}",
                    invocation.args
                );
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolved_pair_refuses_expansion_unsafe_mount_point() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, PosixPath, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // A resolved runtime/SDK pair puts the root-relative
        // pinned installation directories on the install and
        // builder steps, so an expansion-unsafe mount point
        // refuses before any of them runs instead of naming a
        // split or macro-expanded installation directory.
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("unsafe-mount-deps", LOCAL_YAML, bound_request());
        let request = request
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let built = plan(&backend, &request).unwrap();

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
        for mount in ["/build root", "/build%nil"] {
            let recording = Recording::default();
            let root = RootSpec::new(
                super::super::test_engine_root(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap()
            .with_mount_point(PosixPath::new(mount).unwrap())
            .unwrap();
            let mut executor = ContainerExecutor::new(
                ContainerEngine::Podman,
                "example.invalid/build:latest",
                root,
                Box::new(recording.clone()),
            )
            .unwrap();
            for step in built
                .install()
                .steps()
                .iter()
                .chain(std::iter::once(&built.build_steps()[0]))
            {
                let error = executor.run_step(step, None).unwrap_err();
                assert!(
                    error.message.contains("expansion-safe"),
                    "{mount} {}: {}",
                    step.id,
                    error.message
                );
            }
            assert!(recording.0.lock().unwrap().is_empty(), "{mount}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn dependency(name: &str, location: Option<&str>) -> buildcrab_core::contract::DependencyRef {
        let dependency = buildcrab_core::contract::DependencyRef::new(name).unwrap();
        match location {
            Some(location) => dependency.with_location(location).unwrap(),
            None => dependency,
        }
    }

    #[test]
    fn plan_installs_runtime_sdk_bundles_into_root_system_dir() {
        // Resolved runtime/SDK bundles install offline into the
        // prepared root's flatpak system directory, runtime
        // before SDK whatever the resolved order, and the
        // builder step names that same directory: the build
        // uses the staged refs, never whatever runtime the
        // container image happens to hold.
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("bundle-install", LOCAL_YAML, bound_request());
        let request = request
            .with_dependencies(
                [
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let built = plan(&backend, &request).unwrap();
        let steps = built.install().steps();
        assert_eq!(steps.len(), 5);
        // Clean first: no pre-held ref or extra-installation
        // configuration survives into the build, in the system
        // directory or any sibling installation.
        for (step, id, program, args) in [
            (
                &steps[0],
                "clean-system",
                "flatpak",
                vec![
                    "uninstall",
                    "--system",
                    "--all",
                    "--noninteractive",
                    "--assumeyes",
                ],
            ),
            (
                &steps[1],
                "clean-user",
                "flatpak",
                vec![
                    "uninstall",
                    "--user",
                    "--all",
                    "--noninteractive",
                    "--assumeyes",
                ],
            ),
            (
                &steps[2],
                "clean-config",
                "rm",
                vec!["-rf", "var/lib/flatpak-config/installations.d"],
            ),
        ] {
            assert_eq!(step.id, id);
            assert_eq!(step.command.program(), program);
            assert_eq!(step.command.args(), args);
            assert_eq!(step.run_as, buildcrab_core::runner::RunAs::Root);
            assert_eq!(step.env, installation_env());
            assert!(!step.nested_userns);
        }
        for (step, id, file) in [
            (&steps[3], "install-runtime", "deps/1-platform.flatpak"),
            (&steps[4], "install-sdk", "deps/0-sdk.flatpak"),
        ] {
            assert_eq!(step.id, id);
            assert_eq!(step.command.program(), "flatpak");
            assert_eq!(
                step.command.args(),
                [
                    "install",
                    "--system",
                    "--bundle",
                    "--reinstall",
                    "--noninteractive",
                    "--assumeyes",
                    "--no-deps",
                    "--no-related",
                    "--arch=x86_64",
                    file,
                ]
            );
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
            // System installation initialization is root's:
            // a build-user install cannot open the fresh
            // system repository.
            assert_eq!(step.run_as, buildcrab_core::runner::RunAs::Root);
            assert_eq!(step.env, installation_env());
            assert!(!step.nested_userns);
        }
        // Every installation directory is pinned inside the
        // root: no user or extra system installation can
        // shadow the staged refs at builder lookup.
        assert_eq!(
            installation_env()
                .iter()
                .map(|(key, value)| (key.as_str(), value.resolve("/buildroot")))
                .collect::<Vec<_>>(),
            [
                (
                    "FLATPAK_CONFIG_DIR",
                    "/buildroot/var/lib/flatpak-config".into()
                ),
                ("FLATPAK_SYSTEM_DIR", "/buildroot/var/lib/flatpak".into()),
                ("FLATPAK_USER_DIR", "/buildroot/var/lib/flatpak-user".into()),
            ]
        );
        for pinned in [
            "var/lib/flatpak",
            "var/lib/flatpak-user",
            "var/lib/flatpak-config",
        ] {
            assert!(
                built
                    .directories()
                    .iter()
                    .any(|dir| dir == Path::new(pinned)),
                "{pinned}: {:?}",
                built.directories()
            );
        }
        assert_eq!(built.build_steps()[0].env, installation_env());
        assert!(built.build_steps()[1].env.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
        // No resolved dependencies: no install step and no
        // installation-directory override, so a root prepared with
        // the refs already installed plans as before.
        let (dir, request) = write_manifest("no-deps", LOCAL_YAML, bound_request());
        let built = plan(&backend, &request).unwrap();
        assert!(built.install().is_empty());
        assert_eq!(built.build_steps()[0].run_as, RunAs::BuildUser);
        assert!(built.config_files().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bundle_pair_dependency_flags_refuse() {
        // Closure phase flags have no bundle-pair semantics:
        // a noinstall pair must refuse, not install anyway.
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("bundle-flags", LOCAL_YAML, bound_request());
        let request = request
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.flatpak"))
                        .with_noinstall(true),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = plan(&backend, &request).unwrap_err();
        assert!(error.to_string().contains("noinstall"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn validate_init_refuses_flagged_bundle_and_mixed_shapes() {
        // The five closure flags are advertised, so the
        // shared init check passes a flagged staged pair;
        // the shape check must refuse it at init, before an
        // adapter adopts (--clean deletes) the root. Mixed
        // shapes refuse at init too. The closure shape keeps
        // its flags, except a noinstall declared pair.
        let backend = FlatpakBackend::default();
        let (dir, base) = write_manifest("init-shape", LOCAL_YAML, bound_request());
        let pair = |flagged: buildcrab_core::contract::DependencyRef| {
            base.clone()
                .with_dependencies(
                    [
                        flagged,
                        dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                    ]
                    .into_iter()
                    .collect(),
                )
                .unwrap()
        };
        for (flag, flagged) in [
            (
                "preinstall",
                dependency("org.example.Platform-v1", Some("platform.flatpak"))
                    .with_preinstall(true),
            ),
            (
                "runscripts",
                dependency("org.example.Platform-v1", Some("platform.flatpak"))
                    .with_runscripts(true),
            ),
            (
                "noinstall",
                dependency("org.example.Platform-v1", Some("platform.flatpak"))
                    .with_noinstall(true),
            ),
            (
                "vminstall",
                dependency("org.example.Platform-v1", Some("platform.flatpak"))
                    .with_vminstall(true),
            ),
            (
                "installonly",
                dependency("org.example.Platform-v1", Some("platform.flatpak"))
                    .with_installonly(true),
            ),
        ] {
            let error = backend.validate_init(&pair(flagged)).unwrap_err();
            assert!(error.to_string().contains(flag), "{flag}: {error}");
        }
        let unflagged = pair(dependency(
            "org.example.Platform-v1",
            Some("platform.flatpak"),
        ));
        assert!(backend.validate_init(&unflagged).is_ok());
        let mixed = base
            .clone()
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = backend.validate_init(&mixed).unwrap_err();
        assert!(error.to_string().contains("mix"), "{error}");
        let closure = base
            .clone()
            .with_dependencies(
                [
                    dependency("bash", Some("bash.rpm"))
                        .with_preinstall(true)
                        .with_runscripts(true),
                    dependency("docs", Some("docs.rpm")).with_noinstall(true),
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        assert!(backend.validate_init(&closure).is_ok());
        let closure_noinstall_pair = base
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.rpm"))
                        .with_noinstall(true),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let error = backend.validate_init(&closure_noinstall_pair).unwrap_err();
        assert!(error.to_string().contains("noinstall"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plan_installs_rpm_closure_and_unpacks_runtime_tarballs() {
        // The OBS shape: the whole base closure resolves as
        // rpms, installs cumulated (preinstall without
        // scriptlets, then every package with scriptlets),
        // and the declared runtime/SDK tarballs unpack into
        // the root system runtime directory, stock-shaped.
        // Pre-held refs and extra installations clean
        // before unpacking; the builder pins the
        // installation directories inside the root.
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("rpm-closure", LOCAL_YAML, bound_request());
        let preinstall = dependency("bash", Some("bash.rpm")).with_preinstall(true);
        let request = request
            .with_dependencies(
                [
                    preinstall,
                    dependency("flatpak-builder", Some("flatpak-builder.rpm")),
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let built = plan(&backend, &request).unwrap();
        let steps = built.install().steps();
        let ids: Vec<&str> = steps.iter().map(|step| step.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "preinstall",
                "install",
                "clean-runtime",
                "clean-user-installation",
                "clean-extra-installations",
                "user-dir",
                "runtime-dir",
                "unpack-runtime",
                "unpack-sdk"
            ]
        );
        assert_eq!(steps[0].command.program(), "rpm");
        assert!(
            steps[0]
                .command
                .args()
                .iter()
                .any(|arg| arg == "--noscripts")
        );
        assert!(
            steps[1]
                .command
                .args()
                .iter()
                .any(|arg| arg == "--replacepkgs")
        );
        assert!(matches!(
            &steps[7].op,
            Some(StepOp::TarExtract { label, archive, dest, .. })
                if label == "flatpak runtime"
                    && archive.as_str()
                        == "/var/lib/flatpak/tars/org.example.Platform-1.tar.gz"
                    && dest.as_str() == "/var/lib/flatpak/runtime"
        ));
        assert!(matches!(
            &steps[8].op,
            Some(StepOp::TarExtract { archive, .. })
                if archive.as_str() == "/var/lib/flatpak/tars/org.example.Sdk-1.tar.gz"
        ));
        // Chroot shape: builder as root with the no-userns
        // bwrap wrapper installed as the engine helper.
        assert_eq!(built.build_steps()[0].id, "flatpak-bwrap-shim");
        assert!(matches!(
            &built.build_steps()[0].op,
            Some(StepOp::InstallHelper { destination })
                if destination.as_str() == BWRAP_SHIM_PATH
        ));
        let builder = &built.build_steps()[1];
        assert_eq!(builder.run_as, RunAs::Root);
        assert_eq!(
            builder
                .env
                .get("FLATPAK_BWRAP")
                .map(|text| text.resolve("")),
            Some(BWRAP_SHIM_PATH.to_owned())
        );
        // Root-relative, not literal: under a container
        // mount prefix it names the shim inside the root,
        // where the helper installs it.
        assert_eq!(
            builder
                .env
                .get("FLATPAK_BWRAP")
                .map(|text| text.resolve("/buildroot")),
            Some(format!("/buildroot{BWRAP_SHIM_PATH}"))
        );
        assert!(builder.env.contains_key("FLATPAK_SYSTEM_DIR"));
        assert!(builder.env.contains_key("FLATPAK_USER_DIR"));
        assert!(builder.env.contains_key("FLATPAK_CONFIG_DIR"));
        // No nested user namespace in the chroot shape.
        assert!(!builder.nested_userns);
        // Builder state pinned under the layout build tree.
        assert!(
            builder
                .command
                .args()
                .iter()
                .any(|arg| arg.resolve("").starts_with("--state-dir=")
                    && arg.resolve("").ends_with("/.flatpak-builder")),
            "{:?}",
            builder.command.args()
        );
        assert!(built.config_files().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rpm_closure_url_source_stages_rewrite_beside_shim() {
        // The OBS closure shape with a URL source carries
        // the rewritten manifest config file and the
        // bwrap shim install step, plus the staging.
        let backend = FlatpakBackend::default();
        let content = LOCAL_YAML.replace(
            "  - type: file\n    path: hello.txt\n",
            "  - type: archive\n    url: https://example.org/app.tar.gz\n",
        );
        let (dir, request) = write_manifest("closure-url", &content, bound_request());
        let request = request
            .with_dependencies(
                [
                    dependency("bash", Some("bash.rpm")).with_preinstall(true),
                    dependency("flatpak-builder", Some("flatpak-builder.rpm")),
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.staging().len(), 1);
        let config = built.config_files();
        assert_eq!(config.len(), 1);
        assert!(
            config.iter().any(|file| file
                .path
                .to_str()
                .unwrap()
                .ends_with(".buildcrab-rewritten.yaml")),
            "{config:?}"
        );
        assert!(
            built
                .build_steps()
                .iter()
                .any(|step| step.id == "flatpak-bwrap-shim"),
            "{:?}",
            built.build_steps()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rpm_closure_without_the_declared_pair_refuses() {
        let backend = FlatpakBackend::default();
        let (dir, request) = write_manifest("closure-missing-pair", LOCAL_YAML, bound_request());
        let request = request
            .with_dependencies(
                [dependency("flatpak-builder", Some("flatpak-builder.rpm"))]
                    .into_iter()
                    .collect(),
            )
            .unwrap();
        let error = plan(&backend, &request).unwrap_err();
        assert!(
            error.to_string().contains("org.example.Platform-v1"),
            "{error}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn claimed_entry_is_the_freedesktop_platform_runtime() {
        let backend = FlatpakBackend::default();
        let claimed = backend.claimed();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].format, "flatpak");
        assert_eq!(claimed[0].distro, "org.freedesktop.Platform");
        assert_eq!(claimed[0].release, Some("24.08"));
        assert_eq!(claimed[0].arches, ["x86_64"]);
        assert_eq!(claimed[0].refusal(), None);
    }

    #[test]
    fn plan_refuses_undeclared_or_non_bundle_runtime_dependencies() {
        // Only the declared runtime/SDK pair, staged as
        // `.flatpak` bundles, installs. Anything else refuses
        // naming the construct instead of building against
        // whatever the root already holds.
        let backend = FlatpakBackend::default();
        for (label, dependencies, needle) in [
            (
                "missing-runtime",
                vec![dependency("org.example.Sdk-v1", Some("sdk.flatpak"))],
                "runtime/org.example.Platform/x86_64/1",
            ),
            (
                "missing-sdk",
                vec![dependency(
                    "org.example.Platform-v1",
                    Some("platform.flatpak"),
                )],
                "runtime/org.example.Sdk/x86_64/1",
            ),
            (
                "extra",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                    dependency("gcc", Some("gcc.flatpak")),
                ],
                "gcc",
            ),
            (
                "mixed-shapes",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ],
                "mix the rpm closure",
            ),
            (
                "duplicate",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                    dependency("org.example.Platform-v1", Some("other.flatpak")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ],
                "more than once",
            ),
            (
                "no-location",
                vec![
                    dependency("org.example.Platform-v1", None),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ],
                "never fetches",
            ),
        ] {
            let (dir, request) = write_manifest(label, LOCAL_YAML, bound_request());
            let request = request
                .with_dependencies(dependencies.into_iter().collect())
                .unwrap();
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            assert!(err.to_string().contains(needle), "{label}: {err}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn plan_refuses_system_dir_overlapping_layout() {
        // The install steps write the system directory and the
        // builder reads it: a layout placing the collected
        // other directory inside it would collect the installed
        // runtime as artifacts.
        let backend = FlatpakBackend::default();
        let layout = buildcrab_core::contract::RootLayout::new(crate::test_root())
            .unwrap()
            .with_other("var/lib/flatpak/OTHER")
            .unwrap();
        let request =
            BuildRequest::new(None, "flatpak.yaml", ".", "x86_64", bound_distro(), layout).unwrap();
        let (dir, request) = write_manifest("system-overlap", LOCAL_YAML, request);
        let request = request
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let err = plan(&backend, &request).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("overlaps"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rpm_closure_refuses_layout_overlapping_pinned_dirs() {
        // The closure shape cleans the pinned user
        // installation recursively, exactly like the
        // staged pair: a layout placing home under it (or
        // under the pinned configuration directory)
        // refuses before the closure dispatches, not
        // after the clean step deletes the home tree.
        let backend = FlatpakBackend::default();
        for (label, home) in [
            ("closure-user-overlap", "var/lib/flatpak-user/home"),
            ("closure-config-overlap", "var/lib/flatpak-config/home"),
        ] {
            let layout = buildcrab_core::contract::RootLayout::new(crate::test_root())
                .unwrap()
                .with_home(home)
                .unwrap();
            let request =
                BuildRequest::new(None, "flatpak.yaml", ".", "x86_64", bound_distro(), layout)
                    .unwrap();
            let (dir, request) = write_manifest(label, LOCAL_YAML, request);
            let request = request
                .with_dependencies(
                    [
                        dependency("flatpak-builder", Some("flatpak-builder.rpm")),
                        dependency("org.example.Platform-v1", Some("platform.rpm")),
                        dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                    ]
                    .into_iter()
                    .collect(),
                )
                .unwrap();
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            assert!(err.to_string().contains("overlaps"), "{label}: {err}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn plan_binds_runtime_sdk_and_version_to_distro_release() {
        let backend = FlatpakBackend::default();
        // Bound: distro id is the manifest runtime, distro
        // release is the runtime version, SDK is the runtime's
        // Sdk counterpart.
        let (dir, bound) = write_manifest("bound", LOCAL_YAML, bound_request());
        assert!(plan(&backend, &bound).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
        // Declaration stays unbound: it is how the solver learns
        // the runtime/SDK dependencies for a target.
        let (dir, unbound) = write_manifest("unbound-declare", LOCAL_YAML, request());
        let declaration = backend.declare(&unbound).unwrap();
        assert_eq!(declaration.dependencies.len(), 2);
        let err = plan(&backend, &unbound).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
        for (label, distro) in [
            (
                "wrong-runtime",
                buildcrab_core::contract::DistroConfig::new("org.other.Platform")
                    .unwrap()
                    .with_release("1")
                    .unwrap(),
            ),
            (
                "no-release",
                buildcrab_core::contract::DistroConfig::new("org.example.Platform").unwrap(),
            ),
            (
                "wrong-release",
                buildcrab_core::contract::DistroConfig::new("org.example.Platform")
                    .unwrap()
                    .with_release("2")
                    .unwrap(),
            ),
            (
                "case",
                buildcrab_core::contract::DistroConfig::new("org.example.platform")
                    .unwrap()
                    .with_release("1")
                    .unwrap(),
            ),
        ] {
            let (dir, request) = write_manifest(label, LOCAL_YAML, request().with_distro(distro));
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // A non-counterpart SDK cannot be bound to the runtime
        // distro, however the distro itself is named.
        for (label, content) in [
            (
                "sdk-other-namespace",
                LOCAL_YAML.replace("org.example.Sdk", "org.other.Sdk"),
            ),
            (
                "sdk-not-sdk",
                LOCAL_YAML.replace("org.example.Sdk", "org.example.Runtime"),
            ),
            (
                "runtime-not-platform",
                LOCAL_YAML.replace("org.example.Platform", "org.example.Runtime"),
            ),
        ] {
            let (dir, request) = write_manifest(label, &content, bound_request());
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn archive_url_source_plans_offline_via_staged_manifest() {
        let backend = FlatpakBackend::default();
        // An active archive/file URL source is declared for
        // host-side materialization and plans offline: the
        // materialized file stages beside the manifest and
        // the builder runs over a staged manifest naming it
        // as a local path, --disable-download unchanged.
        for (label, extra, url) in [
            (
                "archive-url",
                "  - type: archive\n    url: https://example.org/app.tar.gz\n",
                "https://example.org/app.tar.gz",
            ),
            (
                "file-url",
                "  - type: file\n    url: https://example.org/app.txt\n",
                "https://example.org/app.txt",
            ),
            (
                "archive-url-and-path",
                "  - type: archive\n    url: https://example.org/app.tar.gz\n    path: app.tar.gz\n",
                "https://example.org/app.tar.gz",
            ),
        ] {
            let content = LOCAL_YAML.replace("  - type: file\n    path: hello.txt\n", extra);
            let (dir, request) = write_manifest(label, &content, bound_request());
            let declaration = backend.declare(&request).unwrap();
            assert!(
                declaration
                    .inputs
                    .iter()
                    .any(|input| matches!(input.source, InputSource::Url(_))),
                "{label}: {:?}",
                declaration.inputs
            );
            let built = plan(&backend, &request).unwrap();
            assert_eq!(built.staging().len(), 1, "{label}");
            assert_eq!(
                built.staging()[0].source,
                StagingSource::Materialized(url.into()),
                "{label}"
            );
            assert!(
                built.staging()[0].destination.starts_with("SOURCES"),
                "{label}: {:?}",
                built.staging()[0].destination
            );
            // The builder argv names the staged rewritten
            // manifest, whose contents name the staged file
            // as a local path and no longer name the URL.
            let config = built.config_files();
            assert_eq!(config.len(), 1, "{label}");
            let builder_args: Vec<String> = built.build_steps()[0]
                .command
                .args()
                .iter()
                .map(|arg| arg.resolve(""))
                .collect();
            // Argv carries the POSIX form of the staged
            // manifest path on every platform.
            let config_posix = buildcrab_core::backend::posix_path(&config[0].path).unwrap();
            assert_eq!(
                builder_args.last().map(String::as_str),
                Some(config_posix.as_str()),
                "{label}: {builder_args:?}"
            );
            assert!(builder_args.iter().any(|arg| arg == "--disable-download"));
            let staged_name = built.staging()[0]
                .destination
                .file_name()
                .unwrap()
                .to_str()
                .unwrap();
            assert!(config[0].contents.contains(staged_name), "{label}");
            assert!(!config[0].contents.contains(url), "{label}");
            // The rewritten manifest re-parses to the same
            // modelled surface with the source localised.
            let reparsed = parse_manifest(ManifestFormat::Yaml, &config[0].contents).unwrap();
            assert_eq!(reparsed.app_id, "org.example.App", "{label}");
            assert_eq!(reparsed.modules[0].sources[0].url, None, "{label}");
            assert_eq!(
                reparsed.modules[0].sources[0].path.as_deref(),
                Some(staged_name),
                "{label}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // Nested active module URL sources stage the same
        // way; inactive ones are not built, stage nothing,
        // and do not block the plan.
        let nested = LOCAL_YAML.replace(
            "  - type: file\n    path: hello.txt\n",
            "  - type: file\n    path: hello.txt\n  modules:\n  - name: lib\n    sources:\n    - type: archive\n      url: https://example.org/lib.tar.gz\n",
        );
        let (dir, request) = write_manifest("nested-url", &nested, bound_request());
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.staging().len(), 1);
        assert_eq!(
            built.staging()[0].source,
            StagingSource::Materialized("https://example.org/lib.tar.gz".into())
        );
        std::fs::remove_dir_all(&dir).unwrap();
        let inactive = LOCAL_YAML.replace(
            "  - type: file\n    path: hello.txt\n",
            "  - type: file\n    path: hello.txt\n  - type: archive\n    only-arches: [aarch64]\n    url: https://example.org/arm.tar.gz\n",
        )
            + "- name: off\n  disabled: true\n  sources:\n  - type: archive\n    url: https://example.org/off.tar.gz\n";
        let (dir, request) = write_manifest("inactive-url", &inactive, bound_request());
        let built = plan(&backend, &request).unwrap();
        assert!(built.staging().is_empty());
        assert!(built.config_files().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
        // Two distinct URLs sharing a file name stage under
        // distinct names; the same URL twice stages once.
        let colliding = LOCAL_YAML.replace(
            "  - type: file\n    path: hello.txt\n",
            "  - type: archive\n    url: https://example.org/a/app.tar.gz\n  - type: archive\n    url: https://example.org/b/app.tar.gz\n  - type: archive\n    url: https://example.org/a/app.tar.gz\n",
        );
        let (dir, request) = write_manifest("colliding-url", &colliding, bound_request());
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.staging().len(), 2);
        assert_ne!(
            built.staging()[0].destination,
            built.staging()[1].destination
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn url_source_build_version_stamp_follows_the_recipe() {
        // The staged offline manifest carries the
        // BuildVersion comment only when the recipe stated
        // one: an absent version keeps stating none (the
        // stock `0` default is not stamped as a stated
        // version), and a stated one carries over whole.
        let backend = FlatpakBackend::default();
        let url_source = "  - type: archive\n    url: https://example.org/app.tar.gz\n";
        for (label, content, declared) in [
            (
                "url-no-build-version",
                LOCAL_YAML
                    .replace("#!BuildVersion: 1.2\n", "")
                    .replace("  - type: file\n    path: hello.txt\n", url_source),
                false,
            ),
            (
                "url-build-version",
                LOCAL_YAML.replace("  - type: file\n    path: hello.txt\n", url_source),
                true,
            ),
        ] {
            assert_eq!(content.contains("#!BuildVersion"), declared, "{label}");
            let (dir, request) = write_manifest(label, &content, bound_request());
            let built = plan(&backend, &request).unwrap();
            assert_eq!(built.staging().len(), 1, "{label}");
            let config = built.config_files();
            assert_eq!(config.len(), 1, "{label}");
            assert_eq!(
                config[0].contents.contains("#!BuildVersion"),
                declared,
                "{label}: {}",
                config[0].contents
            );
            if declared {
                assert!(
                    config[0].contents.starts_with("#!BuildVersion: 1.2\n"),
                    "{label}: {}",
                    config[0].contents
                );
            }
            let reparsed = parse_manifest(ManifestFormat::Yaml, &config[0].contents).unwrap();
            assert_eq!(reparsed.build_version_declared, declared, "{label}");
            assert_eq!(
                reparsed.build_version,
                if declared { "1.2" } else { "0" },
                "{label}"
            );
            assert_eq!(reparsed.modules[0].sources[0].url, None, "{label}");
            assert!(reparsed.modules[0].sources[0].path.is_some(), "{label}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn json_manifest_url_source_plans_offline() {
        let backend = FlatpakBackend::default();
        let content = r#"{
  "app-id": "org.example.App",
  "runtime": "org.example.Platform",
  "runtime-version": "1",
  "sdk": "org.example.Sdk",
  "command": "app",
  "appstream-compose": false,
  "modules": [{
    "name": "app",
    "buildsystem": "simple",
    "build-commands": ["install -D hello.txt /app/hello.txt"],
    "sources": [{"type": "archive", "url": "https://example.org/app.tar.gz", "sha256": "abc"}]
  }]
}
"#;
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-flatpak-json-url-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("flatpak.json"), content).unwrap();
        let request = bound_request()
            .with_recipe("flatpak.json")
            .unwrap()
            .with_sources(dir.clone())
            .unwrap();
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.staging().len(), 1);
        let config = built.config_files();
        assert_eq!(config.len(), 1);
        assert!(
            config[0].path.to_str().unwrap().ends_with(".json"),
            "{:?}",
            config[0].path
        );
        let reparsed = parse_manifest(ManifestFormat::Json, &config[0].contents).unwrap();
        assert_eq!(reparsed.modules[0].sources[0].url, None);
        assert!(reparsed.modules[0].sources[0].path.is_some());
        assert!(
            config[0].contents.contains("\"sha256\": \"abc\"")
                || config[0].contents.contains("\"sha256\":\"abc\"")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn argv_layout_paths_and_builder_url_sources_fail_closed() {
        // Direct argv construction carries the same refusals as
        // the plan: URL sources offline, and layout paths that
        // are absolute, escaping, option-shaped, or glob-shaped.
        let err = builder(&manifest(), "x86_64", Path::new("flatpak.yaml")).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("offline"), "{err}");
        for bad in [
            "/absolute/build-dir",
            "../build-dir",
            "-evil/build-dir",
            "BUILD/*",
            "",
        ] {
            assert!(
                builder_command(
                    &local_manifest(),
                    "x86_64",
                    Path::new("flatpak.yaml"),
                    Path::new(bad),
                    Path::new("BUILD/repo"),
                )
                .is_err(),
                "{bad}"
            );
            assert!(
                bundle_command(
                    &local_manifest(),
                    "x86_64",
                    None,
                    Path::new("BUILD/repo"),
                    Path::new(bad),
                )
                .is_err(),
                "{bad}"
            );
        }
        // A backslash is a separator on Windows, where the same
        // spelling is a plain two-component path; on unix it is
        // one component carrying a backslash and refuses.
        #[cfg(unix)]
        assert!(
            builder_command(
                &local_manifest(),
                "x86_64",
                Path::new("flatpak.yaml"),
                Path::new("BUILD\\repo"),
                Path::new("BUILD/repo"),
            )
            .is_err()
        );
        // A glob-shaped layout other directory refuses at
        // declaration, before it can become an artifact pattern
        // matching a different path than the declared bundle.
        let layout = buildcrab_core::contract::RootLayout::new(crate::test_root())
            .unwrap()
            .with_other("OTHER*")
            .unwrap();
        let request =
            BuildRequest::new(None, "flatpak.yaml", ".", "x86_64", bound_distro(), layout).unwrap();
        assert!(matches!(
            declaration(&local_manifest(), &request),
            Err(BackendError::Unsupported(_))
        ));
    }
    #[test]
    fn overlapping_layout_directories_refuse_plan() {
        // --force-clean wipes the build directory and the other
        // directory is collected: any overlap among sources,
        // build, repo, and other would delete inputs/output or
        // pollute the collected artifacts.
        let backend = FlatpakBackend::default();
        for (label, sources, build, other) in [
            (
                "other-in-build-dir",
                "SOURCES",
                "BUILD",
                "BUILD/build-dir/OTHER",
            ),
            ("other-is-repo", "SOURCES", "BUILD", "BUILD/repo"),
            ("build-in-other", "SOURCES", "OTHER/BUILD", "OTHER"),
            (
                "sources-in-build-dir",
                "BUILD/build-dir/SOURCES",
                "BUILD",
                "OTHER",
            ),
            ("other-in-sources", "SOURCES", "BUILD", "SOURCES/OTHER"),
            (
                "sources-in-state-dir",
                "BUILD/.flatpak-builder/SOURCES",
                "BUILD",
                "OTHER",
            ),
        ] {
            let layout = buildcrab_core::contract::RootLayout::new(crate::test_root())
                .unwrap()
                .with_sources(sources)
                .unwrap()
                .with_build(build)
                .unwrap()
                .with_other(other)
                .unwrap();
            let request =
                BuildRequest::new(None, "flatpak.yaml", ".", "x86_64", bound_distro(), layout)
                    .unwrap();
            let (dir, request) = write_manifest(label, LOCAL_YAML, request);
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // The engine-owned home/rpms/srpms directories must also
        // stay clear of every directory the plan writes or
        // collects: the force-cleaned build directory, the
        // OSTree repo the builder exports to, and the collected
        // other directory.
        for (engine_dir, target) in [
            ("home", "BUILD/build-dir/home"),
            ("home", "BUILD/repo"),
            ("home", "OTHER/home"),
            ("rpms", "BUILD/build-dir/RPMS"),
            ("rpms", "BUILD/repo/RPMS"),
            ("rpms", "OTHER/RPMS"),
            ("srpms", "BUILD/build-dir/SRPMS"),
            ("srpms", "BUILD/repo"),
            ("srpms", "OTHER/SRPMS"),
            ("home", "BUILD/.flatpak-builder/home"),
        ] {
            let layout = buildcrab_core::contract::RootLayout::new(crate::test_root())
                .unwrap()
                .with_sources("SOURCES")
                .unwrap()
                .with_build("BUILD")
                .unwrap()
                .with_other("OTHER")
                .unwrap();
            let layout = match engine_dir {
                "home" => layout.with_home(target).unwrap(),
                "rpms" => layout.with_rpms(target).unwrap(),
                _ => layout.with_srpms(target).unwrap(),
            };
            let request =
                BuildRequest::new(None, "flatpak.yaml", ".", "x86_64", bound_distro(), layout)
                    .unwrap();
            let label = format!("{engine_dir}-overlap-{}", target.replace('/', "-"));
            let (dir, request) = write_manifest(&label, LOCAL_YAML, request);
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn shim_directory_reserved_only_for_the_rpm_closure() {
        // The shim config file is written only in the
        // rpm-closure shape: a staged-bundle or
        // no-dependency layout placing sources at the shim
        // directory plans, while the closure shape refuses
        // the same layout instead of overwriting sources
        // with the shim. The builder state directory stays
        // reserved in every shape (covered above).
        let backend = FlatpakBackend::default();
        let layout = || {
            buildcrab_core::contract::RootLayout::new(crate::test_root())
                .unwrap()
                .with_sources("usr/lib/buildcrab")
                .unwrap()
                .with_build("BUILD")
                .unwrap()
                .with_other("OTHER")
                .unwrap()
        };
        let request = BuildRequest::new(
            None,
            "flatpak.yaml",
            ".",
            "x86_64",
            bound_distro(),
            layout(),
        )
        .unwrap();
        let (dir, staged) = write_manifest("shim-dir-staged", LOCAL_YAML, request.clone());
        let staged = staged
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.flatpak")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        assert!(plan(&backend, &staged).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
        let (dir, empty) = write_manifest("shim-dir-empty", LOCAL_YAML, request.clone());
        assert!(plan(&backend, &empty).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
        let (dir, closure) = write_manifest("shim-dir-closure", LOCAL_YAML, request);
        let closure = closure
            .with_dependencies(
                [
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ]
                .into_iter()
                .collect(),
            )
            .unwrap();
        let err = plan(&backend, &closure).unwrap_err();
        assert!(err.to_string().contains("bwrap shim directory"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn validate_init_refuses_missing_or_duplicate_closure_pair() {
        // Presence and uniqueness refuse at init, before
        // root adoption, with the planning refusal: a
        // nonempty all-RPM closure missing either pair
        // member, or resolving one twice, must not reach
        // an adapter's --clean root deletion first.
        let backend = FlatpakBackend::default();
        let (dir, base) = write_manifest("init-closure-pair", LOCAL_YAML, bound_request());
        for (label, dependencies, needle) in [
            (
                "missing-runtime",
                vec![
                    dependency("bash", Some("bash.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ],
                "org.example.Platform-v1",
            ),
            (
                "missing-sdk",
                vec![
                    dependency("bash", Some("bash.rpm")),
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                ],
                "org.example.Sdk-v1",
            ),
            (
                "duplicate-runtime",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Platform-v1", Some("other.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                ],
                "more than once",
            ),
            (
                "duplicate-sdk",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.rpm")),
                    dependency("org.example.Sdk-v1", Some("other.rpm")),
                ],
                "more than once",
            ),
        ] {
            let request = base
                .clone()
                .with_dependencies(dependencies.into_iter().collect())
                .unwrap();
            let error = backend.validate_init(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{label}: {error}");
            let plan_error = plan(&backend, &request).unwrap_err();
            assert_eq!(error.to_string(), plan_error.to_string(), "{label}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dependency_shapes_plan() {
        // Claimed entries record proven parity; the
        // staged-bundle and no-dependency shapes build on
        // the claimed tuple like the rpm-closure shape.
        const CLAIMED_YAML: &str = "app-id: org.example.App
\
            runtime: org.freedesktop.Platform
\
            sdk: org.freedesktop.Sdk
\
            runtime-version: '24.08'
\
            command: app
\
            modules: []
";
        let claimed_distro =
            buildcrab_core::contract::DistroConfig::new("org.freedesktop.Platform")
                .unwrap()
                .with_release("24.08")
                .unwrap();
        let base = request().with_distro(claimed_distro);
        let (dir, base) = write_manifest("claimed-shape", CLAIMED_YAML, base);
        let backend = FlatpakBackend::default();
        for (label, dependencies) in [
            ("empty", Vec::new()),
            (
                "staged",
                vec![
                    dependency("org.freedesktop.Platform-v24.08", Some("platform.flatpak")),
                    dependency("org.freedesktop.Sdk-v24.08", Some("sdk.flatpak")),
                ],
            ),
        ] {
            let request = base
                .clone()
                .with_dependencies(dependencies.into_iter().collect())
                .unwrap();
            assert!(backend.validate_init(&request).is_ok(), "{label}");
            assert!(plan(&backend, &request).is_ok(), "{label}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn advertised_flags_capabilities_and_modes_are_exact() {
        let backend = FlatpakBackend::default();
        assert_eq!(
            backend.supported_dependency_flags(),
            [
                "preinstall",
                "runscripts",
                "noinstall",
                "vminstall",
                "installonly"
            ]
        );
        assert_eq!(
            backend.supported_request_fields(),
            ["release", "metadata", "source_date_epoch", "jobs"]
        );
        assert_eq!(backend.capabilities(), ["flatpak"]);
        assert_eq!(
            backend.execution_modes(),
            [ExecutionMode::EngineRoot, ExecutionMode::ProviderOwnsRoot]
        );
    }

    #[cfg(unix)]
    #[test]
    fn backslash_recipe_spellings_are_directory_spellings() {
        // On unix a backslash is not a path separator, so the
        // contract accepts these spellings and the backend
        // refuses them as naming a directory, not a file.
        for recipe in ["flatpak.yaml\\.", "flatpak.yaml\\"] {
            let request = request().with_recipe(recipe).unwrap();
            let err = declaration(&manifest(), &request).unwrap_err();
            assert_eq!(
                err.to_string(),
                "invalid recipe: flatpak recipe must name a file, not a directory",
                "{recipe}"
            );
        }
    }

    #[test]
    fn builder_argv_refuses_backslash_dot_manifest_path() {
        let err = builder(&local_manifest(), "x86_64", Path::new("flatpak.yaml\\.")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid recipe: flatpak manifest: recipe must be a nonempty \
             source-tree-relative path"
        );
    }

    #[test]
    fn builder_argv_drops_leading_current_dir() {
        for path in ["./flatpak.yaml", "./sub/flatpak.yaml"] {
            let command = builder(&local_manifest(), "x86_64", Path::new(path)).unwrap();
            assert_eq!(
                command.args().last().and_then(|arg| arg.as_literal()),
                Some(path.strip_prefix("./").unwrap()),
                "{path}"
            );
        }
    }
}
