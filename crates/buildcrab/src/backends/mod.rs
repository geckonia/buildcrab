//! Deb, Arch, and apk backends.
//!
//! One shape for all three, mirroring the rpm backend: narrow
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

pub use apk::ApkBackend;
pub use arch::ArchBackend;
pub use deb::DebBackend;

use std::collections::HashSet;
use std::path::PathBuf;

use buildcrab_core::backend::{BackendError, BuildRequest};

/// Recipe path resolved against the source tree.
pub(crate) fn recipe_path(request: &BuildRequest) -> PathBuf {
    if request.recipe.is_absolute() {
        request.recipe.clone()
    } else {
        request.sources.join(&request.recipe)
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
    validate_token("target architecture", &request.arch)?;
    // `any`/`all`/`noarch` are package architecture classes,
    // not a target a root can be prepared for.
    if matches!(request.arch.as_str(), "any" | "all" | "noarch") {
        return Err(BackendError::Unsupported(format!(
            "target architecture {:?} is not a concrete architecture",
            request.arch
        )));
    }
    validate_token("target distro", &request.distro)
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
/// separators, no `.`/`..`, not empty.
pub(crate) fn validate_bare_filename(what: &str, name: &str) -> Result<(), BackendError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || matches!(name, "." | "..") {
        Err(BackendError::InvalidRecipe(format!(
            "{what} is not a bare filename: {name:?}"
        )))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn request(arch: &str, distro: &str) -> BuildRequest {
        BuildRequest {
            recipe: PathBuf::from("recipe"),
            sources: PathBuf::from("."),
            arch: arch.into(),
            distro: distro.into(),
        }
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
    fn target_arch_must_be_concrete() {
        assert!(validate_request(&request("amd64", "trixie")).is_ok());
        assert!(validate_request(&request("any", "trixie")).is_err());
        assert!(validate_request(&request("all", "trixie")).is_err());
        assert!(validate_request(&request("noarch", "alpine")).is_err());
    }
}
