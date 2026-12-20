//! Flatpak recipe backend: manifest declaration plus delegated
//! `flatpak-builder` / `flatpak build-bundle` argv construction.
//!
//! The backend never builds anything itself. It declares the
//! runtime and SDK as build dependencies, the manifest and its
//! archive/local sources as inputs, and one unsigned `.flatpak`
//! bundle under `OTHER/` as the only output. Signing is not
//! supported: no `--gpg-sign` or `--gpg-keys` argument is ever
//! constructed, and the bundle is unsigned.
//!
//! The build command assumes the prepared root already holds the
//! runtime/SDK refs and the manifest sources as local files, and
//! passes `--disable-download`: a source that is not local fails
//! the build instead of being fetched inside the root. Rewriting
//! archive URLs to local files and unpacking runtime/SDK tarballs
//! are engine preparation steps, not part of this module.
//!
//! The build plan carries both steps in order: the
//! `flatpak-builder` invocation, then `flatpak build-bundle`.
//! No shell chaining is constructed here.
//!
//! Rootless execution is unverified: `flatpak-builder` needs
//! bubblewrap with nested user namespaces in the engine container.
//! No wrapper or sandbox-disabling argument is implemented; the
//! ignored spike test in `tests/rootless_spike.rs` records what
//! must be proven before flatpak builds are claimed.

pub mod manifest;

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, StagingEntry, StagingSource, recipe_inside_sources,
    validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::metrics::Metrics;

pub use manifest::{Manifest, ManifestFormat, Module, Source, parse_manifest};

use super::{validate_declared_source_url, validate_distro_settings};

/// Build directory flatpak-builder writes the application tree to,
/// relative to the prepared root.
pub const BUILD_DIR: &str = "build-dir";
/// OSTree repository flatpak-builder exports to and the bundle is
/// created from, relative to the prepared root.
pub const REPO_DIR: &str = "repo";
/// Directory the bundle artifact is declared under.
pub const OUTPUT_DIR: &str = "OTHER";
/// Runtime repository recorded in the unsigned bundle.
pub const RUNTIME_REPO_URL: &str = "https://dl.flathub.org/repo/flathub.flatpakrepo";
/// Longest file-name component in bytes (`NAME_MAX`); a bundle
/// name over it cannot be created under `OTHER/`.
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
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "flatpak declaration is static; declaration-less mode is not supported".into(),
            ));
        }
        validate_request_fields(request, &["release"])?;
        validate_dependency_flags(request, &[])?;
        validate_distro_settings(request, &[])?;
        // The plan has no step that installs the declared
        // runtime/SDK dependencies into the root; staging them
        // under deps/ with nothing consuming them would build
        // against whatever the root already holds.
        if !request.dependencies().is_empty() {
            return Err(BackendError::Unsupported(
                "flatpak runtime/SDK dependency install is not supported; \
                 resolved dependencies cannot be installed into the root"
                    .into(),
            ));
        }
        if request.root_layout().other() != Path::new(OUTPUT_DIR) {
            return Err(BackendError::Unsupported(format!(
                "flatpak bundle output is fixed under {OUTPUT_DIR}; \
                 the root layout other directory cannot be honoured"
            )));
        }
        let manifest = load_manifest(request)?;
        let declaration = declaration(&manifest, request)?;
        let recipe = validated_recipe(request)?;
        // The engine stages the source tree under the layout
        // sources directory; build steps run at the root so
        // BUILD_DIR, REPO_DIR, and OTHER are root-relative.
        let manifest_path = request.root_layout().sources().join(&recipe);
        let recipe_dir = manifest_path
            .parent()
            .map(Path::to_owned)
            .unwrap_or_default();
        // Materialized archive sources stage beside the manifest
        // at their validated dest/dest-filename (the URL file
        // name when neither is set); --disable-download keeps
        // the build offline.
        let mut staging = Vec::new();
        let mut source_index = 0;
        for module in &manifest.modules {
            collect_staging(
                module,
                request.arch(),
                &recipe_dir,
                &mut source_index,
                &mut staging,
            )?;
        }
        let builder = builder_command(&manifest, request.arch(), &manifest_path)?;
        let builder = match request.jobs() {
            Some(jobs) => builder.with_leading_arg(format!("--jobs={jobs}"))?,
            None => builder,
        };
        let bundle = bundle_command(&manifest, request.arch(), request.release())?;
        let spec = ArtifactSpec::new(
            "flatpak-bundle",
            format!(
                "{OUTPUT_DIR}/{}",
                bundle_file_name(&manifest, request.release())?
            ),
        )
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let plan = BuildPlan::new(declaration, context.mode())
            .with_staging(staging)
            .with_directories(vec![PathBuf::from(OUTPUT_DIR)])
            .with_build_steps(vec![
                Step::build("flatpak-builder", builder),
                Step::build("flatpak-bundle", bundle),
            ])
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
        &["release"]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &[]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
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
    recipe_inside_sources(request)?;
    let path = request.sources().join(validated_recipe(request)?);
    let format = ManifestFormat::from_path(&path)?;
    let io_error = |err: std::io::Error| {
        BackendError::InvalidRecipe(format!("cannot read flatpak manifest: {err}"))
    };
    let canonical_sources = request.sources().canonicalize().map_err(io_error)?;
    let canonical_path = path.canonicalize().map_err(io_error)?;
    if !canonical_path.starts_with(&canonical_sources) {
        return Err(BackendError::InvalidRecipe(
            "flatpak recipe is outside the source tree".into(),
        ));
    }
    let content = std::fs::read_to_string(&canonical_path).map_err(io_error)?;
    parse_manifest(format, &content)
}

/// Declaration for a parsed manifest: runtime/SDK build
/// dependencies, manifest and source inputs, one unsigned bundle
/// output under `OTHER/`. Local inputs are declared under the
/// manifest's parent directory: flatpak-builder resolves them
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
                "{OUTPUT_DIR}/{}",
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

/// Staging entries for materialized URL sources, in the same
/// traversal order `collect_sources` declares them, so labels
/// match the declaration input names. The destination is the
/// validated `dest` directory and `dest-filename` when set,
/// else the URL file name.
fn collect_staging(
    module: &Module,
    arch: &str,
    recipe_dir: &Path,
    source_index: &mut usize,
    staging: &mut Vec<StagingEntry>,
) -> Result<(), BackendError> {
    if !module.is_active(arch) {
        return Ok(());
    }
    for nested in &module.modules {
        collect_staging(nested, arch, recipe_dir, source_index, staging)?;
    }
    for source in &module.sources {
        if !source.is_active(arch) {
            continue;
        }
        match source.kind.as_str() {
            "archive" | "file" => {
                let input_source = archive_input(module, source, Path::new(""))?;
                if let InputSource::Url(url) = input_source {
                    let mut destination = recipe_dir.to_owned();
                    if let Some(dest) = &source.dest {
                        destination = join_validated(&destination, Path::new(dest));
                    }
                    match &source.dest_filename {
                        Some(dest_filename) => {
                            destination = join_validated(&destination, Path::new(dest_filename));
                        }
                        None => {
                            let name = url::Url::parse(&url)
                                .ok()
                                .and_then(|parsed| {
                                    parsed
                                        .path_segments()
                                        .and_then(|mut segments| segments.next_back())
                                        .map(str::to_owned)
                                })
                                .filter(|name| !name.is_empty())
                                .ok_or_else(|| {
                                    BackendError::Unsupported(
                                        "declared flatpak source URL names no file".into(),
                                    )
                                })?;
                            super::validate_bare_filename("flatpak source URL file name", &name)?;
                            destination.push(name);
                        }
                    }
                    staging.push(StagingEntry {
                        label: format!("source:{source_index}"),
                        source: StagingSource::Materialized(url),
                        destination,
                    });
                }
                *source_index += 1;
            }
            "patch" => {
                *source_index += patch_inputs(module, source, Path::new(""))?.len();
            }
            other => {
                return Err(BackendError::Unsupported(format!(
                    "flatpak module {:?}: source type {other:?} is not supported",
                    module.name
                )));
            }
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

/// Bundle file name: `<app-id>-<build-version>[-<release>].flatpak`.
pub fn bundle_file_name(
    manifest: &Manifest,
    release: Option<&str>,
) -> Result<String, BackendError> {
    manifest::validate_id("app-id", &manifest.app_id)?;
    manifest::validate_branch("build-version", &manifest.build_version)?;
    let name = match release {
        None => format!("{}-{}.flatpak", manifest.app_id, manifest.build_version),
        Some(release)
            if !release.is_empty()
                && release
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+')) =>
        {
            format!(
                "{}-{}-{release}.flatpak",
                manifest.app_id, manifest.build_version
            )
        }
        Some(_) => {
            return Err(BackendError::Unsupported(
                "flatpak bundle release is not a valid release suffix".into(),
            ));
        }
    };
    // The bundle is one file-name component under `OTHER/`; the
    // final name, suffix included, must be creatable.
    if name.len() > NAME_MAX {
        return Err(BackendError::InvalidRecipe(format!(
            "flatpak bundle file name is {} bytes, over the {NAME_MAX}-byte file name limit",
            name.len()
        )));
    }
    Ok(name)
}

/// Delegated `flatpak-builder` argv for a source-tree-relative
/// manifest path. `--disable-download` keeps
/// the build offline; `--disable-rofiles-fuse` drops the FUSE
/// cache mount, which container roots commonly cannot provide.
/// No signing argument is constructed.
pub fn builder_command(
    manifest: &Manifest,
    arch: &str,
    manifest_path: &Path,
) -> Result<BuildCommand, BackendError> {
    validate_arch(arch)?;
    manifest::validate_manifest(manifest)?;
    validate_manifest_paths(manifest, arch)?;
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
            format!("--repo={REPO_DIR}"),
            BUILD_DIR.into(),
            manifest_path.to_owned(),
        ],
    )
}

/// Delegated `flatpak build-bundle` argv for the unsigned bundle
/// declared under `OTHER/`. No `--gpg-keys` argument is
/// constructed; the bundle is unsigned.
pub fn bundle_command(
    manifest: &Manifest,
    arch: &str,
    release: Option<&str>,
) -> Result<BuildCommand, BackendError> {
    validate_arch(arch)?;
    manifest::validate_manifest(manifest)?;
    validate_manifest_paths(manifest, arch)?;
    BuildCommand::new(
        "flatpak",
        vec![
            "build-bundle".into(),
            format!("--arch={arch}"),
            format!("--runtime-repo={RUNTIME_REPO_URL}"),
            REPO_DIR.into(),
            format!("{OUTPUT_DIR}/{}", bundle_file_name(manifest, release)?),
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
        let command = builder_command(&manifest(), "x86_64", Path::new("flatpak.yaml")).unwrap();
        assert_eq!(command.program(), "flatpak-builder");
        assert_eq!(
            command.args(),
            [
                "--arch=x86_64",
                "--default-branch=3.38.2",
                "--force-clean",
                "--disable-download",
                "--disable-rofiles-fuse",
                "--repo=repo",
                "build-dir",
                "flatpak.yaml",
            ]
        );
        assert!(!command.args().iter().any(|arg| arg.contains("gpg")));
    }

    #[test]
    fn bundle_argv_is_unsigned_with_release_suffix() {
        let command = bundle_command(&manifest(), "aarch64", Some("1")).unwrap();
        assert_eq!(command.program(), "flatpak");
        assert_eq!(
            command.args(),
            [
                "build-bundle",
                "--arch=aarch64",
                "--runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo",
                "repo",
                "OTHER/org.gnome.Mahjongg-3.38.2-1.flatpak",
                "org.gnome.Mahjongg",
                "3.38.2",
            ]
        );
        assert!(!command.args().iter().any(|arg| arg.contains("gpg")));
        assert!(bundle_command(&manifest(), "x86_64", Some("../1")).is_err());
    }

    #[test]
    fn manifest_branch_selects_bundle_branch() {
        let manifest = parse_manifest(
            ManifestFormat::Yaml,
            "app-id: org.example.App\nruntime: org.example.Platform\n\
             runtime-version: '1'\nsdk: org.example.Sdk\nbranch: stable\n",
        )
        .unwrap();
        let command = bundle_command(&manifest, "x86_64", None).unwrap();
        assert_eq!(command.args().last().map(String::as_str), Some("stable"));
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
        assert!(builder_command(&manifest(), "", Path::new("flatpak.yaml")).is_err());
        assert!(bundle_command(&manifest(), "x86 64", None).is_err());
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
        assert!(bundle_command(&invalid, "x86_64", None).is_err());

        let mut invalid = manifest();
        invalid.branch = Some("stable/test".into());
        assert!(bundle_command(&invalid, "x86_64", None).is_err());

        let mut invalid = manifest();
        invalid.build_version = "../1".into();
        assert!(builder_command(&invalid, "x86_64", Path::new("flatpak.yaml")).is_err());
        assert!(bundle_command(&invalid, "x86_64", None).is_err());

        let mut invalid = manifest();
        invalid.metadata = Some("../evil".into());
        assert!(builder_command(&invalid, "x86_64", Path::new("flatpak.yaml")).is_err());
        assert!(bundle_command(&invalid, "x86_64", None).is_err());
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
                builder_command(&manifest(), arch, Path::new("flatpak.yaml")).is_err(),
                "{arch}"
            );
            assert!(bundle_command(&manifest(), arch, None).is_err(), "{arch}");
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
                builder_command(&manifest(), "x86_64", Path::new(path)).is_err(),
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
                builder_command(&manifest(), "x86_64", Path::new(path)).is_err(),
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
        std::fs::write(src.join("flatpak.yaml"), YAML).unwrap();
        let request = request()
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
                .map(String::as_str),
            Some("SOURCES/flatpak.yaml")
        );
        assert_eq!(plan.build_steps()[1].command.program(), "flatpak");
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
        let request = request()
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
                .map(String::as_str),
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
        assert!(bundle_command(&manifest, "x86_64", None).is_err());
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
    fn declared_output_and_staging_honour_release_and_dest() {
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
        let request = request()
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
        let built = plan(&backend, &request).unwrap();
        assert_eq!(built.staging().len(), 1);
        assert_eq!(
            built.staging()[0].destination,
            PathBuf::from("SOURCES/vendor/renamed.tar.gz")
        );
        assert_eq!(
            built.artifact_specs()[0].pattern(),
            "OTHER/org.example.App-0-2.flatpak"
        );
        // Resolved runtime/SDK dependencies have no install
        // step to honour them; the plan refuses naming them.
        let dependency = buildcrab_core::contract::DependencyRef::new("org.example.Sdk-v1")
            .unwrap()
            .with_location("sdk.flatpak")
            .unwrap();
        let with_deps = request.with_dependencies([dependency].into_iter().collect());
        let error = plan(&backend, &with_deps).unwrap_err();
        assert!(error.to_string().contains("runtime/SDK"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn backend_reads_manifest_from_source_tree_and_records_metrics() {
        let dir =
            std::env::temp_dir().join(format!("buildcrab-flatpak-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("flatpak.yaml"), YAML).unwrap();
        let request = request().with_sources(dir.clone()).unwrap();
        let backend = FlatpakBackend::default();
        assert_eq!(backend.declare(&request).unwrap().outputs.len(), 1);
        assert_eq!(
            plan(&backend, &request).unwrap().build_steps()[0]
                .command
                .program(),
            "flatpak-builder"
        );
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
}
