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
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildRequest, Declaration, Dependency, Input, InputSource, Output,
    RecipeBackend,
};

use super::{
    check_unique, recipe_path, validate_bare_filename, validate_recipe_name, validate_request,
};

/// The Arch backend.
#[derive(Debug, Default)]
pub struct ArchBackend;

impl ArchBackend {
    pub fn new() -> Self {
        Self
    }
}

fn srcinfo_path(request: &BuildRequest) -> PathBuf {
    recipe_path(request).with_file_name(".SRCINFO")
}

/// The target architecture in alpm terms, judged the same way
/// for declaration and for the build command.
fn parse_arch(request: &BuildRequest) -> Result<SystemArchitecture, BackendError> {
    validate_request(request)?;
    SystemArchitecture::from_str(&request.arch).map_err(|_| {
        BackendError::Unsupported(format!("invalid Arch architecture {:?}", request.arch))
    })
}

impl RecipeBackend for ArchBackend {
    fn id(&self) -> &'static str {
        "arch"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["PKGBUILD"]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        let arch = parse_arch(request)?;
        validate_recipe_name(request, "PKGBUILD")?;
        if !recipe_path(request).exists() {
            return Err(BackendError::InvalidRecipe(
                "PKGBUILD does not exist".into(),
            ));
        }
        let path = srcinfo_path(request);
        if !path.exists() {
            return Err(BackendError::Unsupported(
                "PKGBUILD without .SRCINFO: declaration needs the static metadata form; \
                 generate it in a sandbox with makepkg --printsrcinfo"
                    .into(),
            ));
        }
        let source_info = SourceInfoV1::from_file(&path)
            .map_err(|error| BackendError::InvalidRecipe(format!(".SRCINFO: {error}")))?;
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
            return Err(BackendError::Unsupported(format!(
                "no package in .SRCINFO builds for {}",
                request.arch
            )));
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
                source: InputSource::File(request.recipe.clone()),
            },
            Input {
                name: "srcinfo".into(),
                source: InputSource::File(request.recipe.with_file_name(".SRCINFO")),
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
            .recipe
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
                            return Err(BackendError::InvalidRecipe(format!(
                                ".SRCINFO source location {location_name:?} collides with the recipe files"
                            )));
                        }
                        let name = filename.clone().unwrap_or_else(|| location.clone());
                        // Local sources sit beside the PKGBUILD,
                        // in the same form as the recipe inputs.
                        let parent = request.recipe.parent().unwrap_or_else(|| Path::new(""));
                        (name, InputSource::File(parent.join(location)))
                    }
                    Source::SourceUrl {
                        filename,
                        source_url,
                    } => {
                        if source_url.vcs_info.is_some() {
                            return Err(BackendError::Unsupported(format!(
                                "VCS source {source_url} is not declared"
                            )));
                        }
                        let url = source_url.url.as_str();
                        if !(url.starts_with("https://") || url.starts_with("http://")) {
                            return Err(BackendError::Unsupported(format!(
                                "source URL scheme is not http/https: {url}"
                            )));
                        }
                        let name = filename.clone().unwrap_or_else(|| {
                            PathBuf::from(url.rsplit('/').next().unwrap_or_default())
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
                    return Err(BackendError::InvalidRecipe(format!(
                        ".SRCINFO source {name:?} collides with the recipe files"
                    )));
                }
                let input = Input {
                    name: format!("source:{name}"),
                    source: input_source,
                };
                match input_origins.get(&input.name) {
                    Some(origin) if *origin == input.source => {}
                    Some(_) => {
                        return Err(BackendError::InvalidRecipe(format!(
                            ".SRCINFO source {name:?} is declared with different origins"
                        )));
                    }
                    None => {
                        input_origins.insert(input.name.clone(), input.source.clone());
                        inputs.push(input);
                    }
                }
            }
        }
        Ok(Declaration {
            inputs,
            dependencies,
            outputs: packages
                .iter()
                .map(|package| Output {
                    name: package.name.to_string(),
                    kind: "pkg.tar.zst".into(),
                })
                .collect(),
        })
    }

    fn build_command(&self, request: &BuildRequest) -> Result<BuildCommand, BackendError> {
        parse_arch(request)?;
        validate_recipe_name(request, "PKGBUILD")?;
        // Dependencies are installed by the engine from the
        // declaration, so no --syncdeps/sudo; integrity checks
        // stay on; --holdver keeps artifact names predictable
        // from .SRCINFO. Signing is detached, after the build.
        BuildCommand::new(
            "makepkg",
            vec!["--noconfirm".into(), "--log".into(), "--holdver".into()],
        )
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
        let request = BuildRequest {
            recipe: PathBuf::from("PKGBUILD"),
            sources: dir.clone(),
            arch: "x86_64".into(),
            distro: "arch".into(),
        };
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
    fn build_command_refuses_non_arch_tokens() {
        let (dir, mut request) = fixture(true);
        for arch in ["x86-64", "any", "X86_64"] {
            request.arch = arch.into();
            assert!(
                ArchBackend::new().build_command(&request).is_err(),
                "{arch}"
            );
        }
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
        request.recipe = PathBuf::from("sub/PKGBUILD");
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
        std::fs::write(dir.join("sub/.SRCINFO"), SRCINFO).unwrap();
        for recipe in ["custom", "sub/custom", ".SRCINFO"] {
            request.recipe = PathBuf::from(recipe);
            assert!(ArchBackend::new().declare(&request).is_err(), "{recipe}");
            assert!(
                ArchBackend::new().build_command(&request).is_err(),
                "{recipe}"
            );
        }
        for recipe in ["PKGBUILD", "sub/PKGBUILD"] {
            request.recipe = PathBuf::from(recipe);
            assert!(
                ArchBackend::new().build_command(&request).is_ok(),
                "{recipe}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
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
