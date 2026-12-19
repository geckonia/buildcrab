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
    BackendError, BuildCommand, BuildPlan, Declaration, PlanContext, RecipeBackend,
    validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;

use super::{staged_recipe_dir, validate_recipe_name, validate_request, workdir};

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
        &[
            ExecutionMode::DeclarationLess,
            ExecutionMode::ProviderOwnsRoot,
        ]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_recipe_name(request, "APKBUILD")?;
        Err(BackendError::Unsupported(
            "APKBUILD has no static declaration form; abuild sources it inside the \
             prepared root and installs makedepends itself (abuild -r)"
                .into(),
        ))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::EngineRoot {
            return Err(BackendError::Unsupported(
                "apk has no static declaration; engine-root mode cannot install its \
                 dependencies — declaration-less or provider-owns-root only"
                    .into(),
            ));
        }
        validate_request(request)?;
        validate_recipe_name(request, "APKBUILD")?;
        validate_request_fields(request, &["checks"])?;
        if !request.dependencies().is_empty() {
            return Err(BackendError::Unsupported(
                "apk declaration-less mode resolves dependencies inside the root; \
                 a resolved dependency set cannot be honoured"
                    .into(),
            ));
        }
        let other = request.root_layout().other().to_owned();
        let mut args = vec!["-r".into()];
        if request.checks() == Some(false) {
            args.push("-C".into());
        }
        let mut env = BTreeMap::from([(
            "REPODEST".into(),
            format!("/{}", buildcrab_core::backend::posix_path(&other)),
        )]);
        if let Some(jobs) = request.jobs() {
            env.insert("MAKEFLAGS".into(), format!("-j{jobs}"));
        }
        let build_step = Step::build("abuild", BuildCommand::new("abuild", args)?)
            .with_workdir(workdir(&staged_recipe_dir(request))?)
            .with_env(env);
        let spec = ArtifactSpec::new(
            "apk",
            format!("{}/**/*.apk", buildcrab_core::backend::posix_path(&other)),
        )
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let index = ArtifactSpec::new(
            "apk-index",
            format!(
                "{}/**/APKINDEX.tar.gz",
                buildcrab_core::backend::posix_path(&other)
            ),
        )
        .map(|spec| spec.optional())
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let plan = BuildPlan::new(Declaration::default(), context.mode())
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
        let bad = request
            .clone()
            .with_distro(buildcrab_core::contract::DistroConfig::new("Alpine").unwrap());
        assert!(plan(&bad).is_err());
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
