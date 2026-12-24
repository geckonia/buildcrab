//! Recipe backends: rpm, deb, Arch, apk, and flatpak in one
//! crate, one module per format. The binary crate carries only
//! the CLI; backend parser dependencies live here.
//!
//! One shape for all five: narrow
//! declaration through a dedicated parser where a static
//! declaration format exists, and the distro's own build tool
//! inside the engine-prepared root. The engine owns isolation
//! (container/root, dependency installation, artifact return);
//! `dpkg-buildpackage`, `makepkg`, and `abuild` own recipe
//! semantics. No shell recipe is parsed or evaluated here.
//!
//! The official clean-room wrappers — Debian `sbuild`
//! (unshare/schroot), Arch devtools `makechrootpkg`/`archbuild`
//! (systemd-nspawn, root), Alpine `abuild rootbld`
//! (bubblewrap) — own root preparation themselves and need
//! privileges or nested namespaces inside a container. No
//! wrapper is implemented, so no backend advertises
//! provider-owns-root: that mode skips engine root preparation
//! and staging, and the prepared-root plan would run in a root
//! nothing prepared. Plans in that mode refuse. See
//! `docs/backends-deb-arch-apk.md`.

pub mod apk;
pub mod arch;
pub mod deb;
pub mod flatpak;
pub mod rpm;

pub use apk::ApkBackend;
pub use arch::ArchBackend;
pub use deb::DebBackend;
pub use flatpak::FlatpakBackend;
pub use rpm::RpmBackend;

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use buildcrab_core::backend::{BackendError, recipe_inside_sources};
use buildcrab_core::contract::BuildRequest;

/// Recipe path resolved against the source tree.
pub(crate) fn recipe_path(request: &BuildRequest) -> PathBuf {
    if request.recipe().is_absolute() {
        request.recipe().to_owned()
    } else {
        request.sources().join(request.recipe())
    }
}

pub(crate) fn read_recipe(request: &BuildRequest) -> Result<String, BackendError> {
    let path = recipe_inside_sources(request)?;
    std::fs::read_to_string(&path)
        .map_err(|error| BackendError::InvalidRecipe(format!("cannot read recipe: {error}")))
}

/// Validate a URL a recipe declares for host-side
/// materialization: the core contract validation (absolute,
/// host present, no credentials, percent triplets) plus the
/// backend's scheme list. The value is never named in the
/// error: a refused URL may carry credentials. Only the
/// construct and, for a scheme refusal, the parsed scheme
/// (a plain token) are named.
pub(crate) fn validate_declared_source_url(
    what: &str,
    value: &str,
    schemes: &[&str],
) -> Result<(), BackendError> {
    // Backslash and an empty authority are forms URL parsing
    // silently rewrites onto a different URL than declared.
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
    if value.contains('\\') || authority.is_none_or(str::is_empty) {
        return Err(BackendError::Unsupported(format!(
            "{what} URL is not a valid declared URL"
        )));
    }
    buildcrab_core::contract::validate_declared_url(value).map_err(|_| {
        BackendError::Unsupported(format!("{what} URL is not a valid declared URL"))
    })?;
    let scheme = url::Url::parse(value)
        .map(|parsed| parsed.scheme().to_owned())
        .unwrap_or_default();
    if schemes.contains(&scheme.as_str()) {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!(
            "{what} URL scheme {scheme:?} is not supported"
        )))
    }
}

/// Refuse distro settings the backend does not apply, naming
/// the key. A setting the plan cannot honour is never dropped
/// unverified, whether or not the engine already checked it.
pub(crate) fn validate_distro_settings(
    request: &BuildRequest,
    applied: &[&str],
) -> Result<(), BackendError> {
    for key in request.distro().settings().keys() {
        if !applied.contains(&key.as_str()) {
            return Err(BackendError::Unsupported(format!(
                "distro setting {key:?} is not supported by this backend"
            )));
        }
    }
    Ok(())
}

/// Whether a concrete release matches a buildconfig Release
/// template: `<CI_CNT>`/`<B_CNT>` placeholders consume digit
/// runs, every other character is literal. Any other
/// placeholder form does not match.
/// Scheduler metadata every backend accepts: package,
/// disturl, incarnation, buildtime and vcs are recorded
/// identity the adapter renders into `_buildenv`; the one
/// field a plan must judge is `host_arch` -- a host arch
/// differing from the target is a cross build no backend
/// claims, refused by name instead of silently building
/// native.
pub(crate) fn validate_metadata(
    request: &BuildRequest,
) -> Result<(), BackendError> {
    if let Some(host_arch) = request.metadata().host_arch()
        && host_arch != request.arch()
    {
        return Err(BackendError::Unsupported(
            "metadata host_arch differs from the target architecture; \
             cross builds are not supported"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn release_template_matches(template: &str, release: &str) -> bool {
    let mut rest = release;
    let mut template = template;
    loop {
        match template.find('<') {
            None => return template == rest,
            Some(index) => {
                let (literal, placeholder) = template.split_at(index);
                let Some(stripped) = rest.strip_prefix(literal) else {
                    return false;
                };
                rest = stripped;
                let Some(end) = placeholder.find('>') else {
                    return false;
                };
                if !matches!(&placeholder[..=end], "<CI_CNT>" | "<B_CNT>") {
                    return false;
                }
                let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
                if digits == 0 {
                    return false;
                }
                rest = &rest[digits..];
                template = &placeholder[end + 1..];
            }
        }
    }
}

pub(crate) fn validate_request(request: &BuildRequest) -> Result<(), BackendError> {
    buildcrab_core::backend::validate_request_shape(request)
}

/// Declaration names are unique: a repeated field, package, or
/// input name is ambiguous (first-wins lookups would silently
/// drop the rest), so it is refused naming the duplicate.
pub(crate) fn check_unique(
    seen: &mut HashSet<String>,
    what: &str,
    name: &str,
) -> Result<(), BackendError> {
    if seen.insert(name.to_owned()) {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe(format!("{what}: duplicate")))
    }
}

/// A declared file name must be one bare component: no path
/// separators, no `.`/`..`, not empty, and not option- or
/// glob-shaped (leading `-`, any of `*?[]{}` — the core
/// artifact-glob syntax): declared names are materialized
/// host-side and reach argv and artifact lists.
pub(crate) fn validate_bare_filename(what: &str, name: &str) -> Result<(), BackendError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.starts_with('-')
        || name.contains(['*', '?', '[', ']', '{', '}'])
        || matches!(name, "." | "..")
    {
        Err(BackendError::InvalidRecipe(format!(
            "{what} is not a bare filename"
        )))
    } else {
        Ok(())
    }
}

pub(crate) fn validate_recipe_name(
    request: &BuildRequest,
    expected: &str,
) -> Result<(), BackendError> {
    buildcrab_core::backend::validate_recipe_name(request, expected)
}

/// Source-tree-relative recipe directory inside the staged root:
/// the engine stages the source tree under the layout sources
/// directory, so build steps work there.
pub(crate) fn staged_recipe_dir(request: &BuildRequest) -> PathBuf {
    let sources = request.root_layout().sources();
    // An absolute recipe inside an absolute source tree stages by
    // its source-tree-relative directory; one that cannot be
    // reduced lexically keeps its absolute parent, which the
    // root-relative path validation then refuses.
    let recipe = request.recipe();
    let relative = if recipe.is_absolute() {
        recipe.strip_prefix(request.sources()).unwrap_or(recipe)
    } else {
        recipe
    };
    match relative.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let mut dir = sources.to_owned();
            for component in parent.components() {
                match component {
                    Component::Normal(part) => dir.push(part),
                    Component::CurDir => {}
                    _ => return sources.join(parent),
                }
            }
            dir
        }
        _ => sources.to_owned(),
    }
}

/// Posix workdir for a root-relative directory.
pub(crate) fn workdir(directory: &Path) -> Result<buildcrab_core::runner::PosixPath, BackendError> {
    buildcrab_core::runner::PosixPath::new(format!(
        "/{}",
        buildcrab_core::backend::posix_path(directory)?
    ))
    .map_err(|error| BackendError::Unsupported(error.to_string()))
}

#[cfg(test)]
pub(crate) fn test_root() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\build\root")
    } else {
        PathBuf::from("/build/root")
    }
}

/// Engine-side bind source for recording executor tests. This
/// is not the host layout root: `build_invocation` requires a
/// leading `/` on every platform, including Windows.
#[cfg(test)]
pub(crate) fn test_engine_root() -> PathBuf {
    PathBuf::from("/srv/root")
}

#[cfg(test)]
pub(crate) fn test_request(
    recipe: &str,
    sources: PathBuf,
    arch: &str,
    distro: &str,
) -> BuildRequest {
    use buildcrab_core::contract::{DistroConfig, RootLayout};
    BuildRequest::new(
        None,
        recipe,
        sources,
        arch,
        DistroConfig::new(distro).unwrap(),
        RootLayout::new(test_root()).unwrap(),
    )
    .unwrap()
}

/// Run plan steps through a container executor whose mount
/// point is not expansion-safe, recording invocations. Backends
/// whose argv/environment carry no root-relative path (deb and
/// Arch always; flatpak with no resolved runtime/SDK
/// dependency: relative argv, typed workdir) run unchanged;
/// apk, rpm, and flatpak with a resolved pair (its pinned
/// installation-directory environment) refuse in their own
/// tests.
#[cfg(test)]
pub(crate) fn run_steps_under_expansion_unsafe_mount(
    steps: &[buildcrab_core::install::Step],
    mount: &str,
) -> Vec<buildcrab_core::runner::Invocation> {
    use std::sync::{Arc, Mutex};

    use buildcrab_core::install::StepExecutor;
    use buildcrab_core::runner::{
        BuildUser, ContainerEngine, ContainerExecutor, Invocation, PosixPath, ProcessError,
        ProcessExecutor, ProcessOutcome, RootSpec,
    };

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
        test_engine_root(),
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
    for step in steps {
        executor.run_step(step, None).unwrap();
    }
    recording.0.lock().unwrap().clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use buildcrab_core::backend::validate_dependency_flags;
    use std::path::PathBuf;

    fn request(arch: &str, distro: &str) -> BuildRequest {
        test_request("recipe", PathBuf::from("."), arch, distro)
    }

    #[test]
    fn tokens_are_plain_lowercase_segments() {
        for token in [
            "x86_64",
            "amd64",
            "aarch64",
            "x86_64_v3",
            "trixie",
            "alpine-3.22",
        ] {
            assert!(
                validate_request(&request(token, "trixie")).is_ok(),
                "{token}"
            );
        }
        for token in [
            "Alpine",
            "X86_64",
            "alpine..3",
            "alpine-",
            "-alpine",
            "alpine.",
            "a--b",
            "a__b",
            "a.-b",
            "a+",
            "..",
            "a/b",
        ] {
            // Refused at request construction or at backend
            // validation; either way it never validates.
            let refused = BuildRequest::new(
                None,
                "recipe",
                PathBuf::from("."),
                token,
                buildcrab_core::contract::DistroConfig::new("trixie").unwrap(),
                buildcrab_core::contract::RootLayout::new(test_root()).unwrap(),
            )
            .map(|request| validate_request(&request).is_ok())
            .unwrap_or(false);
            let refused = !refused;
            assert!(refused, "{token}");
        }
    }

    #[test]
    fn token_validation_never_echoes_the_value() {
        let error = validate_request(&request("S3cr3tvalue", "trixie")).unwrap_err();
        assert!(!error.to_string().contains("S3cr3tvalue"), "{error}");
        assert!(error.to_string().contains("target architecture"), "{error}");
    }

    #[test]
    fn bare_filenames_reject_paths_and_option_like_names() {
        for name in ["fix.patch", ".SRCINFO", "hello_1.0-1_amd64.deb"] {
            assert!(validate_bare_filename("name", name).is_ok(), "{name}");
        }
        for name in [
            "", ".", "..", "a/b", "a\\b", "-foo", "*", "a*b", "a?b", "a[1]b", "a]b", "a{b,c}d",
            "a}b",
        ] {
            assert!(validate_bare_filename("name", name).is_err(), "{name}");
        }
    }

    #[test]
    fn declared_source_url_validation_never_echoes_credentials() {
        assert!(
            validate_declared_source_url("source", "https://example.org/a.tar.gz", &["https"])
                .is_ok()
        );
        for url in [
            "https://user:secret@example.org/a.tar.gz",
            "https://@example.org/a.tar.gz",
            "https:///a.tar.gz",
            "https://example.org\\a.tar.gz",
            "https://example.org/%{name}.tar.gz",
        ] {
            let error = validate_declared_source_url("source", url, &["https"]).unwrap_err();
            let message = error.to_string();
            assert!(!message.contains("secret"), "{message}");
            assert!(!message.contains("user"), "{message}");
            assert!(message.contains("source"), "{message}");
        }
        let error =
            validate_declared_source_url("source", "ftp://example.org/a.tar.gz", &["https"])
                .unwrap_err();
        assert!(error.to_string().contains("ftp"), "{error}");
    }

    #[test]
    fn distro_settings_and_flag_combinations_fail_closed() {
        use buildcrab_core::contract::{DependencyRef, DistroConfig};
        let request = request("amd64", "trixie").with_distro(
            DistroConfig::new("trixie")
                .unwrap()
                .with_setting("prefer", vec!["gcc".into()])
                .unwrap(),
        );
        let error = validate_distro_settings(&request, &[]).unwrap_err();
        assert!(error.to_string().contains("prefer"), "{error}");
        assert!(validate_distro_settings(&request, &["prefer"]).is_ok());

        let dependency = DependencyRef::new("gcc")
            .unwrap()
            .with_noinstall(true)
            .with_runscripts(true);
        let request = request.with_dependencies([dependency].into_iter().collect());
        let error = validate_dependency_flags(&request, &["noinstall", "runscripts"]).unwrap_err();
        assert!(error.to_string().contains("runscripts"), "{error}");
    }

    #[test]
    fn sccache_capability_declared_for_stock_recipe_types_only() {
        use buildcrab_core::backend::RecipeBackend;
        // Stock obs-build enables the compiler cache for arch,
        // spec, and dsc recipes only.
        assert!(RpmBackend::new().capabilities().contains(&"sccache"));
        assert!(DebBackend::new().capabilities().contains(&"sccache"));
        assert!(ArchBackend::new().capabilities().contains(&"sccache"));
        assert!(!ApkBackend::new().capabilities().contains(&"sccache"));
        assert!(
            !FlatpakBackend::default()
                .capabilities()
                .contains(&"sccache")
        );
        for fields in [
            RpmBackend::new().supported_request_fields(),
            DebBackend::new().supported_request_fields(),
            ArchBackend::new().supported_request_fields(),
        ] {
            assert!(fields.contains(&"sccache_store"), "{fields:?}");
            assert!(fields.contains(&"sccache_create_archive"), "{fields:?}");
        }
    }

    #[test]
    fn target_arch_must_be_concrete() {
        assert!(validate_request(&request("amd64", "trixie")).is_ok());
        assert!(validate_request(&request("any", "trixie")).is_err());
        assert!(validate_request(&request("all", "trixie")).is_err());
        assert!(validate_request(&request("noarch", "alpine")).is_err());
    }
}
