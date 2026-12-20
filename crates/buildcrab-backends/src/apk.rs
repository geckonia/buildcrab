//! Alpine backend: build delegated to `abuild -r` in the
//! prepared root.
//!
//! `APKBUILD` is shell and Alpine has no static declaration
//! form (no `.SRCINFO` equivalent, no maintained parser
//! crate), so declaration is unsupported rather than a
//! hand-rolled shell scan: this is the declaration-less
//! execution mode. `abuild` itself sources the recipe inside
//! the root, installs `makedepends` (`-r`), builds, indexes.
//! The engine stages the source tree, sets `REPODEST` to the
//! layout other directory under the root, and collects the
//! packages and index there. Signing uses an ephemeral
//! per-build key: a keygen step generates it in the root
//! before `abuild`, `APK` points `apk index` at its public
//! half, the public key returns with the artifacts, and real
//! signing is after return.

use std::collections::BTreeMap;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Output, PlanContext, RecipeBackend,
    recipe_inside_sources, validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;

use super::{
    staged_recipe_dir, validate_distro_settings, validate_recipe_name, validate_request, workdir,
};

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

    fn capabilities(&self) -> &'static [&'static str] {
        &["apk"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::DeclarationLess]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        &["checks"]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &[]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_recipe_name(request, "APKBUILD")?;
        recipe_inside_sources(request)?;
        Err(BackendError::Unsupported(
            "APKBUILD has no static declaration form; abuild sources it inside the \
             prepared root and installs makedepends itself (abuild -r)"
                .into(),
        ))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return Err(BackendError::Unsupported(
                "provider-owns-root is not implemented for apk: no abuild rootbld \
                 wrapper owns root preparation; declaration-less only"
                    .into(),
            ));
        }
        if context.mode() == ExecutionMode::EngineRoot {
            return Err(BackendError::Unsupported(
                "apk has no static declaration; engine-root mode cannot install its \
                 dependencies — declaration-less only"
                    .into(),
            ));
        }
        validate_request(request)?;
        validate_recipe_name(request, "APKBUILD")?;
        recipe_inside_sources(request)?;
        validate_request_fields(request, &["checks"])?;
        validate_dependency_flags(request, &[])?;
        validate_distro_settings(request, &[])?;
        if !request.dependencies().is_empty() {
            return Err(BackendError::Unsupported(
                "apk declaration-less mode resolves dependencies inside the root; \
                 a resolved dependency set cannot be honoured"
                    .into(),
            ));
        }
        let layout = request.root_layout();
        let other = layout.other().to_owned();
        let other_posix = buildcrab_core::backend::posix_path(&other)?;
        // The ephemeral signing key lives in the abuild user
        // directory under the layout home. Naming it explicitly
        // keeps keygen, `abuild`, and the public-key artifact in
        // agreement whatever HOME or XDG_CONFIG_HOME the
        // executor sets.
        let keys_dir = layout.home().join(".config/abuild");
        let keys_posix = buildcrab_core::backend::posix_path(&keys_dir)?;
        // Environment paths are absolute under the layout root:
        // steps run in the prepared root directory, not at the
        // filesystem root, so a root-relative path with a
        // leading slash would escape it.
        let repodest = absolute_posix(&layout.other_dir())?;
        let keys_absolute = absolute_posix(&layout.root().join(&keys_dir))?;
        let keygen_step = Step::build(
            "abuild-keygen",
            BuildCommand::new("abuild-keygen", vec!["-a".into(), "-n".into()])?,
        )
        .with_env(BTreeMap::from([(
            "ABUILD_USERDIR".into(),
            keys_absolute.clone(),
        )]));
        let mut args = vec!["-r".into()];
        if request.checks() == Some(false) {
            args.push("-C".into());
        }
        let mut env = BTreeMap::from([
            ("REPODEST".into(), repodest),
            ("ABUILD_USERDIR".into(), keys_absolute.clone()),
            // `apk index` must trust the ephemeral public key to
            // index packages signed with it.
            ("APK".into(), format!("apk --keys-dir {keys_absolute}")),
        ]);
        if let Some(jobs) = request.jobs() {
            env.insert("MAKEFLAGS".into(), format!("-j{jobs}"));
        }
        let build_step = Step::build("abuild", BuildCommand::new("abuild", args)?)
            .with_workdir(workdir(&staged_recipe_dir(request))?)
            .with_env(env);
        let spec = |kind: &str, pattern: String| {
            ArtifactSpec::new(kind, pattern)
                .map_err(|error| BackendError::Unsupported(error.to_string()))
        };
        // Every spec is required: `abuild` indexes the repository
        // it writes, and keygen writes the public key beside the
        // private one, so a missing index or public key is a
        // failed build, never a partial return.
        let specs = vec![
            spec("apk", format!("{other_posix}/**/*.apk"))?,
            spec("apk-index", format!("{other_posix}/**/APKINDEX.tar.gz"))?,
            spec("apk-public-key", format!("{keys_posix}/*.rsa.pub"))?,
        ];
        // APKBUILD is not parsed, so the package name is unknown
        // before the build, and the key file name carries the
        // packager identity and generation time: output names
        // are placeholders and matching is by kind alone.
        let declaration = Declaration {
            inputs: Vec::new(),
            dependencies: Vec::new(),
            outputs: ["apk", "apk-index", "apk-public-key"]
                .into_iter()
                .map(|kind| Output {
                    name: kind.into(),
                    kind: kind.into(),
                    name_is_placeholder: true,
                })
                .collect(),
        };
        let plan = BuildPlan::new(declaration, context.mode())
            .with_directories(vec![other, keys_dir])
            .with_build_steps(vec![keygen_step, build_step])
            .with_artifact_specs(specs);
        plan.validate()?;
        Ok(plan)
    }
}

/// Absolute path in POSIX form for step environment. The `APK`
/// value is shell-split and pathname-expanded by `abuild`, the
/// generated `PACKAGER_PRIVKEY` line is sourced from
/// `abuild.conf`, and the same directories name artifact glob
/// patterns, so a path carrying whitespace, control characters,
/// or shell quoting, expansion, or glob characters refuses
/// instead of splitting, expanding, or matching a different
/// directory.
fn absolute_posix(path: &std::path::Path) -> Result<String, BackendError> {
    if !path.is_absolute() {
        return Err(BackendError::Unsupported(format!(
            "apk root path {path:?} is not absolute"
        )));
    }
    // Render component by component in POSIX form: the step
    // environment addresses the prepared root in its own
    // namespace, whatever separator the host path carries.
    let mut parts = Vec::new();
    for component in path.components() {
        let std::path::Component::Normal(part) = component else {
            continue;
        };
        let Some(part) = part.to_str() else {
            return Err(BackendError::Unsupported(
                "apk root path is not valid UTF-8".into(),
            ));
        };
        if part.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '"' | '\'' | '$' | '`' | '\\' | '*' | '?' | '[' | ']' | '{' | '}'
                )
        }) {
            return Err(BackendError::Unsupported(format!(
                "apk root path {path:?} cannot be carried in abuild environment"
            )));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(BackendError::Unsupported(format!(
            "apk root path {path:?} names no directory under the root"
        )));
    }
    Ok(format!("/{}", parts.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn request() -> BuildRequest {
        super::super::test_request("APKBUILD", PathBuf::from("."), "x86_64", "alpine")
    }

    fn plan(request: &BuildRequest) -> Result<BuildPlan, BackendError> {
        ApkBackend::new().plan(&PlanContext::new(request, ExecutionMode::DeclarationLess))
    }

    #[test]
    fn declaration_unsupported_plan_delegates_to_abuild() {
        let request = request();
        assert!(matches!(
            ApkBackend::new().declare(&request),
            Err(BackendError::Unsupported(_))
        ));
        let built = plan(&request).unwrap();
        assert_eq!(built.mode(), ExecutionMode::DeclarationLess);
        assert_eq!(built.build_steps()[1].command.program(), "abuild");
        assert_eq!(built.artifact_specs()[0].kind(), "apk");
        assert!(built.declaration().outputs[0].name_is_placeholder);
        // Provider-owns-root is not advertised: no abuild
        // rootbld wrapper owns root preparation, so the plan
        // refuses instead of running in an unprepared root.
        assert_eq!(
            ApkBackend::new().execution_modes(),
            [ExecutionMode::DeclarationLess]
        );
        let error = ApkBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        assert!(error.to_string().contains("rootbld"), "{error}");
        // Engine-root cannot honour a declaration-less recipe.
        assert!(
            ApkBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err()
        );
        for arch in ["any", "noarch"] {
            let bad = request.clone().with_arch(arch).unwrap();
            assert!(plan(&bad).is_err(), "{arch}");
        }
        // Canonical OBS-vocabulary spelling plans; claiming is
        // the engine's exact-string gate, not the plan's.
        let canonical = request.clone().with_distro(
            buildcrab_core::contract::DistroConfig::new("Alpine")
                .unwrap()
                .with_release("3.22")
                .unwrap(),
        );
        assert!(plan(&canonical).is_ok());
    }

    #[test]
    fn plan_keygen_precedes_abuild_with_signing_env() {
        let built = plan(&request()).unwrap();
        let steps = built.build_steps();
        assert_eq!(steps.len(), 2, "{steps:?}");
        assert_eq!(steps[0].id, "abuild-keygen");
        assert_eq!(steps[0].command.program(), "abuild-keygen");
        assert_eq!(steps[0].command.args(), ["-a", "-n"]);
        assert_eq!(
            steps[0].env.get("ABUILD_USERDIR").map(String::as_str),
            Some("/build/root/home/.config/abuild")
        );
        assert_eq!(steps[1].id, "abuild");
        assert_eq!(steps[1].command.program(), "abuild");
        assert_eq!(steps[1].command.args(), ["-r"]);
        assert_eq!(
            steps[1].workdir.as_ref().map(|dir| dir.as_str()),
            Some("/SOURCES")
        );
        // REPODEST and the keys directory are absolute paths under
        // the layout root, never the filesystem root: the layout
        // root is never `/`, so a leading-slash relative path
        // would escape the prepared root.
        assert_eq!(
            steps[1].env.get("REPODEST").map(String::as_str),
            Some("/build/root/OTHER")
        );
        assert_eq!(
            steps[1].env.get("ABUILD_USERDIR").map(String::as_str),
            Some("/build/root/home/.config/abuild")
        );
        assert_eq!(
            steps[1].env.get("APK").map(String::as_str),
            Some("apk --keys-dir /build/root/home/.config/abuild")
        );
        assert!(
            built
                .directories()
                .contains(&PathBuf::from("home/.config/abuild")),
            "{:?}",
            built.directories()
        );
    }

    #[test]
    fn plan_outputs_and_specs_are_required_and_declared() {
        let built = plan(&request()).unwrap();
        let specs: Vec<(&str, &str, bool)> = built
            .artifact_specs()
            .iter()
            .map(|spec| (spec.kind(), spec.pattern(), spec.required()))
            .collect();
        assert_eq!(
            specs,
            [
                ("apk", "OTHER/**/*.apk", true),
                ("apk-index", "OTHER/**/APKINDEX.tar.gz", true),
                ("apk-public-key", "home/.config/abuild/*.rsa.pub", true),
            ]
        );
        let outputs: Vec<(&str, &str, bool)> = built
            .declaration()
            .outputs
            .iter()
            .map(|output| {
                (
                    output.name.as_str(),
                    output.kind.as_str(),
                    output.name_is_placeholder,
                )
            })
            .collect();
        assert_eq!(
            outputs,
            [
                ("apk", "apk", true),
                ("apk-index", "apk-index", true),
                ("apk-public-key", "apk-public-key", true),
            ]
        );
    }

    #[test]
    fn plan_paths_follow_custom_layout() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};
        let layout = RootLayout::new(super::super::test_root())
            .unwrap()
            .with_other("out/apk")
            .unwrap()
            .with_home("home/abuild")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            layout,
        )
        .unwrap();
        let built = plan(&request).unwrap();
        let steps = built.build_steps();
        assert_eq!(
            steps[1].env.get("REPODEST").map(String::as_str),
            Some("/build/root/out/apk")
        );
        assert_eq!(
            steps[1].env.get("APK").map(String::as_str),
            Some("apk --keys-dir /build/root/home/abuild/.config/abuild")
        );
        let patterns: Vec<&str> = built
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert_eq!(
            patterns,
            [
                "out/apk/**/*.apk",
                "out/apk/**/APKINDEX.tar.gz",
                "home/abuild/.config/abuild/*.rsa.pub",
            ]
        );
    }

    #[test]
    fn plan_refuses_shell_unsafe_root_path() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};
        // The APK keys-dir value is shell-split by abuild and the
        // generated PACKAGER_PRIVKEY line is sourced from
        // abuild.conf, so a root path that cannot survive either
        // refuses instead of building with a split or quoted path.
        for segment in ["my root", "root$HOME", "root*", "root?", "root[0]"] {
            let root = super::super::test_root().join(segment);
            let request = BuildRequest::new(
                None,
                "APKBUILD",
                ".",
                "x86_64",
                DistroConfig::new("alpine").unwrap(),
                RootLayout::new(root).unwrap(),
            )
            .unwrap();
            assert!(plan(&request).is_err(), "{segment}");
        }
        let layout = RootLayout::new(super::super::test_root())
            .unwrap()
            .with_home("home*")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            layout,
        )
        .unwrap();
        assert!(plan(&request).is_err());
    }

    #[test]
    fn distro_setting_refused() {
        let request = request().with_distro(
            buildcrab_core::contract::DistroConfig::new("alpine")
                .unwrap()
                .with_setting("prefer", vec!["gcc".into()])
                .unwrap(),
        );
        let error = plan(&request).unwrap_err();
        assert!(error.to_string().contains("prefer"), "{error}");
    }

    #[test]
    fn recipe_name_must_be_apkbuild() {
        let mut request = request();
        for recipe in ["custom", "sub/custom"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(plan(&request).is_err(), "{recipe}");
            assert!(ApkBackend::new().declare(&request).is_err(), "{recipe}");
        }
        for recipe in ["APKBUILD", "sub/APKBUILD"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(plan(&request).is_ok(), "{recipe}");
        }
    }
}
