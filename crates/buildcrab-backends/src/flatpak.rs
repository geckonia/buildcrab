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
//! distro and release, and refuses archive/file URL sources:
//! the delegated manifest still names the URL, and no offline
//! rewrite of it to a local file is proven. Resolved runtime/SDK
//! dependencies staged as `.flatpak` bundles install offline
//! into the prepared root's flatpak system directory
//! (`var/lib/flatpak`); the install and builder steps pin
//! every flatpak installation directory inside the root
//! (`FLATPAK_SYSTEM_DIR`, `FLATPAK_USER_DIR`,
//! `FLATPAK_CONFIG_DIR`), so no pre-held copy in a user or
//! extra system installation shadows the staged refs. Any
//! other resolved dependency —
//! an undeclared name, a missing runtime or SDK, an RPM or
//! tarball location — refuses naming the construct. With no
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
//! itself. Flatpak builds stay unclaimed until the dual-run corpus is clean.

pub mod manifest;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, inside_sources, staged_dependencies, validate_dependency_flags,
    validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use buildcrab_core::metrics::Metrics;
use buildcrab_core::runner::{PosixPath, StepText};

pub use manifest::{Manifest, ManifestFormat, Module, Source, parse_manifest};

use super::{validate_declared_source_url, validate_distro_settings};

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
            return Err(BackendError::Unsupported(
                "provider-owns-root is not implemented for flatpak: no wrapper \
                 owns root preparation and runtime/SDK staging; engine-root only"
                    .into(),
            ));
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "flatpak declaration is static; declaration-less mode is not supported".into(),
            ));
        }
        super::validate_metadata(request)?;
        validate_request_fields(request, self.supported_request_fields())?;
        validate_dependency_flags(request, &[])?;
        validate_distro_settings(request, &[])?;
        let manifest = load_manifest(request)?;
        let declaration = declaration(&manifest, request)?;
        validate_runtime_binding(&manifest, request)?;
        validate_offline_sources(&manifest, request.arch())?;
        let recipe = validated_recipe(request)?;
        // The engine stages the source tree under the layout
        // sources directory; build steps run at the root, so the
        // manifest, build, repo, and bundle paths are all
        // layout-derived root-relative paths. An OBS layout
        // (TOPDIR sources/build/other) plans the bundle under
        // TOPDIR/OTHER, not a fixed root-level OTHER.
        let manifest_path = request.root_layout().sources().join(&recipe);
        let paths = LayoutPaths::from_layout(request.root_layout())?;
        let builder = builder_command(
            &manifest,
            request.arch(),
            &manifest_path,
            &paths.build_dir,
            &paths.repo_dir,
        )?;
        let builder = match request.jobs() {
            Some(jobs) => builder.with_leading_arg(format!("--jobs={jobs}"))?,
            None => builder,
        };
        let bundle = bundle_command(
            &manifest,
            request.arch(),
            request.release(),
            &paths.repo_dir,
            &paths.other_dir,
        )?;
        let install = runtime_install_plan(&manifest, request, &paths)?;
        let mut directories = vec![
            paths.other_dir.clone(),
            request.root_layout().build().to_owned(),
        ];
        // Bubblewrap nested user namespace: declared on the
        // step, never a sandbox-disabling builder argument.
        let builder_step = Step::build("flatpak-builder", builder).with_nested_userns(true);
        let builder_step = if install.is_some() {
            directories.extend([SYSTEM_DIR, USER_DIR, CONFIG_DIR].map(PathBuf::from));
            builder_step.with_env(installation_env())
        } else {
            builder_step
        };
        let spec = ArtifactSpec::new(
            "flatpak-bundle",
            format!(
                "{}/{}",
                paths.other_posix,
                bundle_file_name(&manifest, request.release())?
            ),
        )
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install.unwrap_or_else(|| {
                InstallPlan::new(Vec::new()).expect("empty install plan is valid")
            }))
            .with_directories(directories)
            .with_build_steps(vec![builder_step, Step::build("flatpak-bundle", bundle)])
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
        // validate_metadata, never silently native.
        &["release", "metadata"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        // `release` is advertised as supported, so a suffix
        // the bundle name cannot carry refuses at init, before
        // an adapter touches the build root: `--clean
        // --release 1-2` must not delete an unmarked root and
        // only then refuse in declare/plan. The bundle name
        // re-checks through the same helper.
        validate_release_suffix(request.release())?;
        super::validate_metadata(request)
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &[]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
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
        &[ExecutionMode::EngineRoot]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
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
    let recipe = validated_recipe(request)?;
    let format = ManifestFormat::from_path(&recipe)?;
    // Physical containment before reading, shared with every
    // backend metadata read: a symlinked manifest cannot pull
    // content from outside the source tree.
    let path = inside_sources(request, &recipe, "flatpak recipe")?;
    let content = std::fs::read_to_string(&path).map_err(|err| {
        BackendError::InvalidRecipe(format!("cannot read flatpak manifest: {err}"))
    })?;
    parse_manifest(format, &content)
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
}

impl LayoutPaths {
    fn from_layout(layout: &buildcrab_core::contract::RootLayout) -> Result<Self, BackendError> {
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
        Ok(Self {
            other_dir,
            other_posix,
            build_dir,
            repo_dir,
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
/// lookup. The values are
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

/// Install plan for the resolved runtime/SDK dependencies, or
/// `None` when none are resolved and the prepared root must
/// already hold the refs. Exactly the declared pair installs,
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
) -> Result<Option<InstallPlan>, BackendError> {
    if request.dependencies().is_empty() {
        return Ok(None);
    }
    // The pinned installation directories are written by the
    // install steps and read by the builder: they must not
    // overlap the directories the builder force-cleans,
    // exports to, collects from, or reads sources from.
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
    Ok(Some(InstallPlan::new(steps).map_err(|error| {
        BackendError::Unsupported(error.to_string())
    })?))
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

/// Refuse active archive/file URL sources in a build plan. The
/// manifest is delegated verbatim and the builder runs
/// `--disable-download`, so a URL source would need a proven
/// offline rewrite of the manifest URL to a local file; staging
/// a materialized file beside the manifest is not that proof.
/// Declaration still declares the URL input for host-side
/// materialization. Inactive modules and sources are not built
/// and do not block the plan.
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
                     offline; no proven rewrite of the manifest URL to \
                     a local file",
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
/// `--disable-download` keeps the build offline, so active
/// archive/file URL sources are refused: no offline rewrite of
/// the manifest URL to a local file is proven.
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
    fn provider_owns_root_not_advertised_and_refused() {
        let backend = FlatpakBackend::default();
        assert_eq!(backend.execution_modes(), [ExecutionMode::EngineRoot]);
        let error = backend
            .plan(&PlanContext::new(
                &request(),
                ExecutionMode::ProviderOwnsRoot,
            ))
            .unwrap_err();
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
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
    fn declared_output_honours_release_and_archive_url_refuses_plan() {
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
        // The archive URL source has no proven offline rewrite,
        // dest/dest-filename notwithstanding: the plan refuses
        // instead of staging the materialized file beside the
        // manifest and planning a download.
        let err = plan(&backend, &request).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("offline"), "{err}");
        // A lone SDK dependency without its runtime bundle
        // refuses naming the missing runtime ref.
        std::fs::write(dir.join("flatpak.yaml"), LOCAL_YAML).unwrap();
        let dependency = buildcrab_core::contract::DependencyRef::new("org.example.Sdk-v1")
            .unwrap()
            .with_location("sdk.flatpak")
            .unwrap();
        let with_deps = request.with_dependencies([dependency].into_iter().collect());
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
        let request = request.with_dependencies(
            [
                dependency("org.example.Platform-v1", Some("platform.flatpak")),
                dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
            ]
            .into_iter()
            .collect(),
        );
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
        let request = request.with_dependencies(
            [
                dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                dependency("org.example.Platform-v1", Some("platform.flatpak")),
            ]
            .into_iter()
            .collect(),
        );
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
        assert!(built.build_steps()[0].env.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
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
                "rpm-tarball",
                vec![
                    dependency("org.example.Platform-v1", Some("platform.rpm")),
                    dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
                ],
                ".flatpak bundle",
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
            let request = request.with_dependencies(dependencies.into_iter().collect());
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
        let request = request.with_dependencies(
            [
                dependency("org.example.Platform-v1", Some("platform.flatpak")),
                dependency("org.example.Sdk-v1", Some("sdk.flatpak")),
            ]
            .into_iter()
            .collect(),
        );
        let err = plan(&backend, &request).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("overlaps"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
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
    fn archive_url_source_fails_closed_in_plan() {
        let backend = FlatpakBackend::default();
        // The delegated manifest still names the https URL and
        // the builder runs --disable-download; staging a
        // materialized file beside the manifest is not a proven
        // offline rewrite, so the plan refuses instead of
        // planning a download or a missing-source build.
        for (label, extra) in [
            (
                "archive-url",
                "  - type: archive\n    url: https://example.org/app.tar.gz\n",
            ),
            (
                "file-url",
                "  - type: file\n    url: https://example.org/app.txt\n",
            ),
            (
                "archive-url-and-path",
                "  - type: archive\n    url: https://example.org/app.tar.gz\n    path: app.tar.gz\n",
            ),
        ] {
            let content = LOCAL_YAML.replace("  - type: file\n    path: hello.txt\n", extra);
            let (dir, request) = write_manifest(label, &content, bound_request());
            // Declaration still declares the URL input for
            // host-side materialization.
            let declaration = backend.declare(&request).unwrap();
            assert!(
                declaration
                    .inputs
                    .iter()
                    .any(|input| matches!(input.source, InputSource::Url(_))),
                "{label}: {:?}",
                declaration.inputs
            );
            let err = plan(&backend, &request).unwrap_err();
            assert!(
                matches!(err, BackendError::Unsupported(_)),
                "{label}: {err}"
            );
            assert!(err.to_string().contains("offline"), "{label}: {err}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // Nested active module URL sources refuse the same way;
        // inactive ones are not built and do not block the plan.
        let nested = LOCAL_YAML.replace(
            "  - type: file\n    path: hello.txt\n",
            "  - type: file\n    path: hello.txt\n  modules:\n  - name: lib\n    sources:\n    - type: archive\n      url: https://example.org/lib.tar.gz\n",
        );
        let (dir, request) = write_manifest("nested-url", &nested, bound_request());
        assert!(matches!(
            plan(&backend, &request),
            Err(BackendError::Unsupported(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
        let inactive = LOCAL_YAML.replace(
            "  - type: file\n    path: hello.txt\n",
            "  - type: file\n    path: hello.txt\n  - type: archive\n    only-arches: [aarch64]\n    url: https://example.org/arm.tar.gz\n",
        )
            + "- name: off\n  disabled: true\n  sources:\n  - type: archive\n    url: https://example.org/off.tar.gz\n";
        let (dir, request) = write_manifest("inactive-url", &inactive, bound_request());
        assert!(plan(&backend, &request).is_ok());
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
    fn advertised_flags_capabilities_and_modes_are_exact() {
        let backend = FlatpakBackend::default();
        assert_eq!(backend.supported_dependency_flags(), &[] as &[&str]);
        assert_eq!(backend.supported_request_fields(), ["release", "metadata"]);
        assert_eq!(backend.capabilities(), ["flatpak"]);
        assert_eq!(backend.execution_modes(), [ExecutionMode::EngineRoot]);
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
