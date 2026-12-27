//! Preinstallimage backend: tar the installed root and
//! write `preinstallimage.info` from the root rpmdb.
//!
//! Narrow core: the spec-like `_preinstallimage` recipe
//! carrying `Name:`, `BuildRequires:`, and
//! `#!BuildIgnore:` lines. Any other tag, a conditional
//! (`%if`), or a macro construct refuses by name instead
//! of being approximated. The caller-resolved rpm closure
//! installs into the prepared root; the build steps then
//! record the installed package set from the root rpmdb
//! and tar the root as `preinstallimage.tar.gz` under the
//! layout other directory, beside `preinstallimage.info`.
//! Compression and info-file parity as the publisher sees
//! them are corpus evidence, not a claim made here: no
//! entry is claimed and every preinstallimage target
//! refuses at the claimed-entry check until a clean
//! dual-run corpus leg claims it.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::RunAs;
use buildcrab_core::runner::StepText;

use super::{
    IMAGE_DEPENDENCY_FLAGS, IMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
    rpm_install_plan, validate_bare_name, validate_image_init, validate_image_plan,
    validate_recipe_name, workdir,
};

/// The preinstallimage backend.
#[derive(Debug, Default)]
pub struct PreinstallImageBackend;

impl PreinstallImageBackend {
    pub fn new() -> Self {
        Self
    }
}

struct PreinstallRecipe {
    name: String,
    requires: Vec<String>,
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

fn parse_preinstallimage(text: &str) -> Result<PreinstallRecipe, BackendError> {
    let mut name = None;
    let mut requires: Vec<String> = Vec::new();
    let mut ignores: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#!BuildIgnore:") {
            for package in rest.split_whitespace() {
                validate_bare_name("preinstallimage BuildIgnore", package)?;
                if !ignores.iter().any(|seen| seen == package) {
                    ignores.push(package.to_owned());
                }
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('%') {
            return Err(unsupported(
                "preinstallimage conditional or macro construct is not modelled; refusing".into(),
            ));
        }
        let Some((tag, value)) = line.split_once(':') else {
            return Err(BackendError::InvalidRecipe(
                "preinstallimage line carries no tag".into(),
            ));
        };
        let value = value.trim();
        match tag.trim() {
            "Name" => {
                validate_bare_name("preinstallimage Name", value)?;
                if name.replace(value.to_owned()).is_some() {
                    return Err(BackendError::InvalidRecipe(
                        "preinstallimage recipe repeats Name:".into(),
                    ));
                }
            }
            "BuildRequires" => {
                for package in value.split_whitespace() {
                    if package.contains(['<', '>', '=', '%']) {
                        return Err(unsupported(
                            "preinstallimage BuildRequires constraint is not modelled; \
                             refusing"
                                .into(),
                        ));
                    }
                    validate_bare_name("preinstallimage BuildRequires", package)?;
                    if !requires.iter().any(|seen| seen == package) {
                        requires.push(package.to_owned());
                    }
                }
            }
            other => {
                return Err(unsupported(format!(
                    "preinstallimage tag {other:?} is not modelled; refusing"
                )));
            }
        }
    }
    let name = name.ok_or_else(|| {
        BackendError::InvalidRecipe("preinstallimage recipe carries no Name:".into())
    })?;
    // BuildIgnore drops the named package from the
    // declared set, as the scheduler ignores it despite
    // existing dependencies.
    requires.retain(|package| !ignores.contains(package));
    if requires.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "preinstallimage recipe declares no BuildRequires:".into(),
        ));
    }
    Ok(PreinstallRecipe { name, requires })
}

fn declaration(request: &BuildRequest, recipe: &PreinstallRecipe) -> Declaration {
    Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe
            .requires
            .iter()
            .map(|name| Dependency {
                name: name.clone(),
                constraint: None,
            })
            .collect(),
        outputs: vec![
            Output {
                name: "preinstallimage.tar.gz".into(),
                kind: "preinstallimage".into(),
                name_is_placeholder: false,
            },
            Output {
                name: "preinstallimage.info".into(),
                kind: "preinstallimage-info".into(),
                name_is_placeholder: false,
            },
        ],
    }
}

impl RecipeBackend for PreinstallImageBackend {
    fn id(&self) -> &'static str {
        "preinstallimage"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["_preinstallimage"]
    }

    fn recipe_name(&self) -> Option<&'static str> {
        Some("_preinstallimage")
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["preinstallimage"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        IMAGE_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        validate_image_init(request, "preinstallimage")?;
        if request.variant().is_some() {
            return Err(unsupported(
                "preinstallimage variant is not modelled; refusing".into(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_recipe_name(request, "_preinstallimage")?;
        recipe_inside_sources(request)?;
        let recipe = parse_preinstallimage(&read_recipe(request)?)?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "preinstallimage does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "preinstallimage")?;
        self.validate_init(request)?;
        validate_recipe_name(request, "_preinstallimage")?;
        recipe_inside_sources(request)?;
        let recipe = parse_preinstallimage(&read_recipe(request)?)?;
        let _ = &recipe.name;
        let other = request.root_layout().other().to_owned();
        let info = other.join("preinstallimage.info");
        let archive = other.join("preinstallimage.tar.gz");
        // The info file records the installed set from the
        // root rpmdb, one package per line; the tar step
        // then archives the installed root. Both run as
        // root: the root tree is root-owned after install.
        // No pipeline: `rpm | sort` exits with sort's status
        // and would mask an rpmdb failure behind an empty
        // info file. The info path rides as $1 so no shell
        // quoting of a layout path is approximated.
        let info_step = Step::build(
            "preinstallimage-info",
            BuildCommand::new_typed(
                "sh",
                vec![
                    StepText::literal("-c"),
                    StepText::literal(
                        "rpm --root / -qa --qf '%{NAME} %{EVR} %{ARCH}\\n' > \"$1\" \
                         && sort -o \"$1\" \"$1\"",
                    ),
                    StepText::literal("sh"),
                    StepText::root_path(workdir(&info)?),
                ],
            )?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true);
        // Exclude the engine layout directories wherever the
        // request places them (the default layout puts
        // OTHER/SOURCES at the root top, the OBS layout under
        // usr/src/packages), plus the OBS topdir and build
        // home themselves: the archive and info file under
        // other must never tar themselves or the sources.
        let layout = request.root_layout();
        let mut excludes: Vec<String> = Vec::new();
        for dir in [
            layout.sources(),
            layout.build(),
            layout.other(),
            layout.rpms(),
            layout.srpms(),
            layout.home(),
        ] {
            let exclude = format!("--exclude=./{}", buildcrab_core::backend::posix_path(dir)?);
            if !excludes.contains(&exclude) {
                excludes.push(exclude);
            }
        }
        for fixed in ["./usr/src/packages", "./home/abuild"] {
            let exclude = format!("--exclude={fixed}");
            if !excludes.contains(&exclude) {
                excludes.push(exclude);
            }
        }
        let mut tar_args = vec![
            StepText::literal("-czf"),
            StepText::root_path(workdir(&archive)?),
            StepText::literal("--one-file-system"),
        ];
        tar_args.extend(excludes.into_iter().map(StepText::literal));
        tar_args.push(StepText::literal("-C"));
        tar_args.push(StepText::literal("/"));
        tar_args.push(StepText::literal("."));
        let tar_step = Step::build(
            "preinstallimage-tar",
            BuildCommand::new_typed("tar", tar_args)?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true);
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_install(rpm_install_plan(request)?)
            .with_directories(vec![other])
            .with_build_steps(vec![info_step, tar_step])
            .with_artifact_specs(vec![
                other_artifact_spec(request, "preinstallimage", "preinstallimage.tar.gz")?,
                other_artifact_spec(request, "preinstallimage-info", "preinstallimage.info")?,
            ]);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = "Name: base\nBuildRequires: bash coreutils\n#!BuildIgnore: coreutils\n";

    fn request_with(text: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-preinstallimage-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("_preinstallimage"), text).unwrap();
        let request = super::super::test_request(
            "_preinstallimage",
            dir.clone(),
            "x86_64",
            "openSUSE:Factory",
        );
        (dir, request)
    }

    #[test]
    fn declare_and_plan_model_name_requires_and_ignore() {
        let (_dir, request) = request_with(RECIPE);
        let backend = PreinstallImageBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        let deps: Vec<&str> = declared
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert_eq!(deps, ["bash"]);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[1].id, "preinstallimage-tar");
        assert_eq!(plan.artifact_specs().len(), 2);
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (format!("{RECIPE}Version: 1\n"), "Version"),
            (format!("%if 1\n{RECIPE}%endif\n"), "conditional"),
            (RECIPE.replace("bash coreutils", "bash >= 5"), "constraint"),
            (RECIPE.replace("Name: base\n", ""), "Name"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = PreinstallImageBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn info_step_propagates_rpm_failure_and_tar_excludes_layout() {
        let (_dir, request) = request_with(RECIPE);
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let info_args = plan.build_steps()[0].command.args();
        assert!(
            info_args.iter().any(|arg| arg.contains("&&")),
            "rpm failure must not be masked by a sort pipeline"
        );
        assert!(
            !info_args.iter().any(|arg| arg.contains("| sort")),
            "pipeline exit status is sort, masking rpm failure"
        );
        let tar_args = plan.build_steps()[1].command.args();
        for needle in ["--exclude=./OTHER", "--exclude=./SOURCES"] {
            assert!(
                tar_args.iter().any(|arg| arg.contains(needle)),
                "tar must exclude layout dir {needle} under the default layout"
            );
        }
    }
}
