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
//! layout other directory, and collects the packages there.
//! Signing uses an ephemeral per-build key generated in the
//! root; real signing is after return.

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
        let other = request.root_layout().other().to_owned();
        let other_posix = buildcrab_core::backend::posix_path(&other)?;
        let mut args = vec!["-r".into()];
        if request.checks() == Some(false) {
            args.push("-C".into());
        }
        let mut env = BTreeMap::from([("REPODEST".into(), format!("/{other_posix}"))]);
        if let Some(jobs) = request.jobs() {
            env.insert("MAKEFLAGS".into(), format!("-j{jobs}"));
        }
        let build_step = Step::build("abuild", BuildCommand::new("abuild", args)?)
            .with_workdir(workdir(&staged_recipe_dir(request))?)
            .with_env(env);
        let spec = ArtifactSpec::new("apk", format!("{other_posix}/**/*.apk"))
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let index = ArtifactSpec::new("apk-index", format!("{other_posix}/**/APKINDEX.tar.gz"))
            .map(|spec| spec.optional())
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        // APKBUILD is not parsed, so the package name is unknown
        // before the build: the output name is a placeholder for
        // it and matching is by kind alone. The index spec stays
        // optional and undeclared.
        let declaration = Declaration {
            inputs: Vec::new(),
            dependencies: Vec::new(),
            outputs: vec![Output {
                name: "apk".into(),
                kind: "apk".into(),
                name_is_placeholder: true,
            }],
        };
        let plan = BuildPlan::new(declaration, context.mode())
            .with_directories(vec![other])
            .with_build_steps(vec![build_step])
            .with_artifact_specs(vec![spec, index]);
        plan.validate()?;
        Ok(plan)
    }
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
        assert_eq!(built.build_steps()[0].command.program(), "abuild");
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
