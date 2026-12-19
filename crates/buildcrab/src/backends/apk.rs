//! Alpine backend: build delegated to `abuild -r` in the
//! prepared root.
//!
//! `APKBUILD` is shell and Alpine has no static declaration
//! form (no `.SRCINFO` equivalent, no maintained parser
//! crate), so declaration is unsupported rather than a
//! hand-rolled shell scan: `abuild` itself sources the recipe
//! inside the root, installs `makedepends` (`-r`), builds,
//! indexes. The engine stages the recipe as
//! `<repo>/<pkg>/APKBUILD`, configures repositories/keys and
//! the signing key, and collects `$REPODEST/<repo>/<arch>/`.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildRequest, Declaration, RecipeBackend,
};

use super::{validate_recipe_name, validate_request};

/// The apk backend.
#[derive(Debug, Default)]
pub struct ApkBackend;

impl ApkBackend {
    pub fn new() -> Self {
        Self
    }
}

impl RecipeBackend for ApkBackend {
    fn id(&self) -> &'static str {
        "apk"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["APKBUILD"]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_recipe_name(request, "APKBUILD")?;
        Err(BackendError::Unsupported(
            "APKBUILD has no static declaration form; abuild sources it inside the \
             prepared root and installs makedepends itself (abuild -r)"
                .into(),
        ))
    }

    fn build_command(&self, request: &BuildRequest) -> Result<BuildCommand, BackendError> {
        validate_request(request)?;
        validate_recipe_name(request, "APKBUILD")?;
        // -r: install missing makedepends/depends from the
        // configured repositories. REPODEST and PACKAGER are
        // engine configuration in the root environment, not
        // argv. Signing uses an ephemeral per-build key
        // generated in the root; real signing is after return.
        BuildCommand::new("abuild", vec!["-r".into()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn declaration_unsupported_build_delegates_to_abuild() {
        let request = BuildRequest {
            recipe: PathBuf::from("APKBUILD"),
            sources: PathBuf::from("."),
            arch: "x86_64".into(),
            distro: "alpine-3.22".into(),
        };
        assert!(matches!(
            ApkBackend::new().declare(&request),
            Err(BackendError::Unsupported(_))
        ));
        assert_eq!(
            ApkBackend::new().build_command(&request).unwrap().program(),
            "abuild"
        );
        let mut bad = request.clone();
        bad.arch = "any".into();
        assert!(ApkBackend::new().build_command(&bad).is_err());
        bad.arch = "noarch".into();
        bad.distro = "alpine".into();
        assert!(ApkBackend::new().build_command(&bad).is_err());
        bad.arch = "x86_64".into();
        bad.distro = "Alpine..3.22".into();
        assert!(ApkBackend::new().build_command(&bad).is_err());
    }

    #[test]
    fn recipe_name_must_be_apkbuild() {
        let mut request = BuildRequest {
            recipe: PathBuf::from("custom"),
            sources: PathBuf::from("."),
            arch: "x86_64".into(),
            distro: "alpine-3.22".into(),
        };
        for recipe in ["custom", "sub/custom"] {
            request.recipe = PathBuf::from(recipe);
            assert!(
                ApkBackend::new().build_command(&request).is_err(),
                "{recipe}"
            );
            assert!(ApkBackend::new().declare(&request).is_err(), "{recipe}");
        }
        for recipe in ["APKBUILD", "sub/APKBUILD"] {
            request.recipe = PathBuf::from(recipe);
            assert!(
                ApkBackend::new().build_command(&request).is_ok(),
                "{recipe}"
            );
        }
    }
}
