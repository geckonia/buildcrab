//! Arch backend: `.SRCINFO` declaration via the official
//! `alpm-srcinfo` crate, build delegated to `makepkg` in the
//! prepared root.
//!
//! `PKGBUILD` is bash and is never parsed or evaluated here.
//! `.SRCINFO` is Arch's static metadata form for exactly this;
//! a recipe without one is unsupported (generate it inside a
//! sandbox with `makepkg --printsrcinfo`, never on the host).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use std::str::FromStr;

use alpm_srcinfo::SourceInfoV1;
use alpm_types::{Source, SystemArchitecture};
use std::collections::BTreeMap;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, StagingEntry, StagingSource, inside_sources, recipe_inside_sources,
    staged_dependencies, validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};

use super::{
    check_unique, recipe_path, staged_recipe_dir, validate_bare_filename,
    validate_declared_source_url, validate_distro_settings, validate_recipe_name, validate_request,
    workdir,
};

/// The Arch backend.
#[derive(Debug, Default)]
pub struct ArchBackend;

impl ArchBackend {
    pub fn new() -> Self {
        Self
    }
}

/// The target architecture in alpm terms, judged the same way
/// for declaration and for the build command.
fn parse_arch(request: &BuildRequest) -> Result<SystemArchitecture, BackendError> {
    validate_request(request)?;
    SystemArchitecture::from_str(request.arch())
        .map_err(|_| BackendError::Unsupported("invalid Arch architecture".into()))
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
        &[
            "checks",
            buildcrab_core::sccache::FIELD_STORE,
            buildcrab_core::sccache::FIELD_CREATE_ARCHIVE,
        ]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &["preinstall", "noinstall"]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        let arch = parse_arch(request)?;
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
        if !path.exists() {
            return Err(BackendError::Unsupported(
                "PKGBUILD without .SRCINFO: declaration needs the static metadata form; \
                 generate it in a sandbox with makepkg --printsrcinfo"
                    .into(),
            ));
        }
        let source_info = SourceInfoV1::from_file(&path)
            .map_err(|_| BackendError::InvalidRecipe(".SRCINFO does not parse".into()))?;
        // Split-package names are unique across all pkgname
        // sections, not only the ones building for this arch.
        let mut package_names = HashSet::new();
        for package in &source_info.packages {
            check_unique(
                &mut package_names,
                ".SRCINFO pkgname",
                package.name.as_ref(),
            )?;
        }
        let packages: Vec<_> = source_info.packages_for_architecture(arch).collect();
        if packages.is_empty() {
            return Err(BackendError::Unsupported(
                "no package in .SRCINFO builds for the target architecture".into(),
            ));
        }
        let mut dependencies = Vec::new();
        for package in &packages {
            for relation in package
                .make_dependencies
                .iter()
                .map(|r| r.to_string())
                .chain(package.check_dependencies.iter().map(|r| r.to_string()))
                .chain(package.dependencies.iter().map(|r| r.to_string()))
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
        let mut inputs = vec![
            Input {
                name: "recipe".into(),
                source: InputSource::File(request.recipe().to_owned()),
            },
            Input {
                name: "srcinfo".into(),
                source: InputSource::File(request.recipe().with_file_name(".SRCINFO")),
            },
        ];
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
            for merged in &package.sources {
                let (name, input_source) = match &merged.source {
                    Source::File { filename, location } => {
                        // The origin is validated like the
                        // destination name: a renamed source
                        // (`fix.patch::..`) must not escape the
                        // recipe directory or alias its files.
                        let Some(location_name) = location.to_str() else {
                            return Err(BackendError::InvalidRecipe(
                                ".SRCINFO source location is not UTF-8".into(),
                            ));
                        };
                        validate_bare_filename(".SRCINFO source location", location_name)?;
                        if location_name == ".SRCINFO"
                            || recipe_name.as_deref() == Some(location_name)
                        {
                            return Err(BackendError::InvalidRecipe(
                                ".SRCINFO source location collides with the recipe files".into(),
                            ));
                        }
                        let name = filename.clone().unwrap_or_else(|| location.clone());
                        // Local sources sit beside the PKGBUILD,
                        // in the same form as the recipe inputs.
                        let parent = request.recipe().parent().unwrap_or_else(|| Path::new(""));
                        (name, InputSource::File(parent.join(location)))
                    }
                    Source::SourceUrl {
                        filename,
                        source_url,
                    } => {
                        if source_url.vcs_info.is_some() {
                            return Err(BackendError::Unsupported(
                                "VCS source is not declared".into(),
                            ));
                        }
                        let url = source_url.url.as_str();
                        validate_declared_source_url(".SRCINFO source", url, &["http", "https"])?;
                        let name = filename.clone().unwrap_or_else(|| {
                            PathBuf::from(
                                url::Url::parse(url)
                                    .ok()
                                    .and_then(|parsed| {
                                        parsed
                                            .path_segments()
                                            .and_then(|mut segments| segments.next_back())
                                            .map(str::to_owned)
                                    })
                                    .unwrap_or_default(),
                            )
                        });
                        (name, InputSource::Url(url.to_owned()))
                    }
                };
                let Some(name) = name.to_str() else {
                    return Err(BackendError::InvalidRecipe(
                        ".SRCINFO source name is not UTF-8".into(),
                    ));
                };
                validate_bare_filename(".SRCINFO source name", name)?;
                if name == ".SRCINFO" || recipe_name.as_deref() == Some(name) {
                    return Err(BackendError::InvalidRecipe(
                        ".SRCINFO source collides with the recipe files".into(),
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
                            ".SRCINFO source is declared with different origins".into(),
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
                    name: package.name.to_string(),
                    kind: "pkg.tar.zst".into(),
                    name_is_placeholder: false,
                })
                .collect(),
        };
        buildcrab_core::sccache::declare_dependency(&mut declaration, request)?;
        Ok(declaration)
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["arch", buildcrab_core::sccache::CAPABILITY]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return Err(BackendError::Unsupported(
                "provider-owns-root is not implemented for arch: no \
                 makechrootpkg/archbuild wrapper owns root preparation; \
                 engine-root only"
                    .into(),
            ));
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "arch declaration is static (.SRCINFO); declaration-less mode is not supported"
                    .into(),
            ));
        }
        validate_request_fields(request, self.supported_request_fields())?;
        // pacman runs install scripts for every installed
        // package; there is no scriptlet pass to defer to, so
        // `runscripts` is refused rather than claimed.
        validate_dependency_flags(request, &["preinstall", "noinstall"])?;
        validate_distro_settings(request, &[])?;
        let declaration = self.declare(request)?;

        // pacman installs the resolved local packages; preinstall
        // dependencies go first.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        for (id, preinstall) in [("preinstall", true), ("install", false)] {
            let files: Vec<String> = staged
                .iter()
                .filter(|(_, dependency, _)| {
                    dependency.is_preinstall() == preinstall && !dependency.is_noinstall()
                })
                .map(|(_, _, path)| buildcrab_core::backend::posix_path(path))
                .collect::<Result<_, _>>()?;
            if !files.is_empty() {
                let mut args = vec!["-U".into(), "--noconfirm".into()];
                args.extend(files);
                install_steps.push(Step::install(
                    id,
                    InstallPhase::Bulk,
                    BuildCommand::new("pacman", args)?,
                ));
            }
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

        // Dependencies are installed by the engine from the
        // declaration, so no --syncdeps/sudo; integrity checks
        // stay on; --holdver keeps artifact names predictable
        // from .SRCINFO. Signing is detached, after the build.
        let mut args = vec!["--noconfirm".into(), "--log".into(), "--holdver".into()];
        if request.checks() == Some(false) {
            args.push("--nocheck".into());
        }
        let mut build_step = Step::build("makepkg", BuildCommand::new("makepkg", args)?)
            .with_workdir(workdir(&recipe_dir)?);
        if let Some(jobs) = request.jobs() {
            build_step = build_step.with_env(BTreeMap::from([(
                "MAKEFLAGS".into(),
                format!("-j{jobs}").into(),
            )]));
        }
        let spec = ArtifactSpec::new(
            "pkg.tar.zst",
            format!(
                "{}/*.pkg.tar.zst",
                buildcrab_core::backend::posix_path(&recipe_dir)?
            ),
        )
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_staging(staging)
            .with_build_steps(vec![build_step])
            .with_artifact_specs(vec![spec]);
        let plan = buildcrab_core::sccache::apply(plan, request)?;
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRCINFO: &str = "pkgbase = hello\n\tpkgver = 1.0\n\tpkgrel = 1\n\tarch = x86_64\n\tmakedepends = cmake\n\tdepends = glibc\n\tsource = hello-1.0.tar.gz\n\tsha256sums = SKIP\n\npkgname = hello\n";

    fn fixture(with_srcinfo: bool) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-arch-test-{}-{:?}-{with_srcinfo}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("PKGBUILD"), "pkgname=hello\n").unwrap();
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
        let request = request.with_dependencies([preinstall, bulk].into_iter().collect());
        let plan = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.install().steps();
        assert_eq!(steps.len(), 2);
        for (step, file) in steps
            .iter()
            .zip(["deps/0-glibc.pkg.tar.zst", "deps/1-cmake.pkg.tar.zst"])
        {
            assert_eq!(step.command.program(), "pacman");
            assert_eq!(step.command.args(), ["-U", "--noconfirm", file]);
            // `deps/...` only resolves from the root.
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
        // `--workdir`/`--mount` values.
        let (dir, request) = fixture(true);
        let plan = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for mount in ["/build root", "/build%nil"] {
            let invocations =
                super::super::run_steps_under_expansion_unsafe_mount(plan.build_steps(), mount);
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
    fn provider_owns_root_not_advertised_and_refused() {
        assert_eq!(
            ArchBackend::new().execution_modes(),
            [ExecutionMode::EngineRoot]
        );
        let (dir, request) = fixture(true);
        let error = ArchBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        assert!(error.to_string().contains("makechrootpkg"), "{error}");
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
        let request = request.with_dependencies([dependency].into_iter().collect());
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

    #[test]
    fn declare_without_srcinfo_is_unsupported() {
        let (dir, request) = fixture(false);
        assert!(matches!(
            ArchBackend::new().declare(&request),
            Err(BackendError::Unsupported(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }
}
