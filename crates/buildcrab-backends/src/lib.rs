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
//! privileges or nested namespaces inside a container. They are
//! a provider-owns-root execution mode, not a build command;
//! nesting them in the engine container is unsupported. See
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

use buildcrab_core::backend::BackendError;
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
    let path = recipe_path(request);
    std::fs::read_to_string(&path).map_err(|error| {
        BackendError::InvalidRecipe(format!("cannot read recipe {}: {error}", path.display()))
    })
}

/// Arch/distro tokens reach argv and config; keep them plain:
/// lowercase alphanumeric segments joined by single separators
/// (`x86_64`, `alpine-3.22`). Uppercase or doubled/edge
/// separators would silently mismatch the names recipes and
/// roots use, so they are refused rather than normalized.
pub(crate) fn validate_token(what: &str, value: &str) -> Result<(), BackendError> {
    let valid = !value.is_empty()
        && value.split(['_', '-', '.', '+']).all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        });
    if valid {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!(
            "invalid {what}: {value:?}"
        )))
    }
}

pub(crate) fn validate_request(request: &BuildRequest) -> Result<(), BackendError> {
    validate_token("target architecture", request.arch())?;
    // `any`/`all`/`noarch` are package architecture classes,
    // not a target a root can be prepared for.
    if matches!(request.arch(), "any" | "all" | "noarch") {
        return Err(BackendError::Unsupported(format!(
            "target architecture {:?} is not a concrete architecture",
            request.arch()
        )));
    }
    validate_token("target distro", request.distro().id())?;
    if let Some(release) = request.distro().release() {
        validate_token("target distro release", release)?;
    }
    Ok(())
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
        Err(BackendError::InvalidRecipe(format!(
            "{what}: duplicate {name:?}"
        )))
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
            "{what} is not a bare filename: {name:?}"
        )))
    } else {
        Ok(())
    }
}

/// The distro build tools build a fixed recipe name in the
/// recipe directory (`PKGBUILD`, `debian/control`, `APKBUILD`),
/// so declaration and build must name that recipe: a differently
/// named file beside it would declare one recipe and build
/// another. A directory prefix is fine (`sub/PKGBUILD`,
/// `sub/debian/control`); the trailing components must match.
pub(crate) fn validate_recipe_name(
    request: &BuildRequest,
    expected: &str,
) -> Result<(), BackendError> {
    let expected_parts: Vec<_> = Path::new(expected)
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect();
    let actual: Vec<_> = request.recipe().components().collect();
    let matches = actual.len() >= expected_parts.len()
        && actual[actual.len() - expected_parts.len()..]
            .iter()
            .zip(&expected_parts)
            .all(|(component, part)| matches!(component, Component::Normal(name) if name == part));
    if matches {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe(format!(
            "recipe {:?} is not named {expected:?}",
            request.recipe()
        )))
    }
}

/// Source-tree-relative recipe directory inside the staged root:
/// the engine stages the source tree under the layout sources
/// directory, so build steps work there.
pub(crate) fn staged_recipe_dir(request: &BuildRequest) -> PathBuf {
    let sources = request.root_layout().sources();
    match request.recipe().parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sources.join(parent),
        _ => sources.to_owned(),
    }
}

/// Posix workdir for a root-relative directory.
pub(crate) fn workdir(directory: &Path) -> Result<buildcrab_core::runner::PosixPath, BackendError> {
    if directory.to_str().is_none() {
        return Err(BackendError::Unsupported(format!(
            "staged directory {directory:?} is not UTF-8"
        )));
    }
    buildcrab_core::runner::PosixPath::new(format!(
        "/{}",
        buildcrab_core::backend::posix_path(directory)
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

#[cfg(test)]
mod tests {
    use super::*;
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
            assert!(validate_token("token", token).is_ok(), "{token}");
        }
        for token in [
            "",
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
            "a b",
        ] {
            assert!(validate_token("token", token).is_err(), "{token}");
        }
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
    fn target_arch_must_be_concrete() {
        assert!(validate_request(&request("amd64", "trixie")).is_ok());
        assert!(validate_request(&request("any", "trixie")).is_err());
        assert!(validate_request(&request("all", "trixie")).is_err());
        assert!(validate_request(&request("noarch", "alpine")).is_err());
    }
}
