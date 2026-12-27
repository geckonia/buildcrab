//! Docker backend: container recipe delegated to
//! `podman build`/`podman save` in the prepared root,
//! offline.
//!
//! Narrow core: `FROM scratch` recipes with `#!BuildTag:`
//! build tags. A registry base (`FROM <image>`), a remote
//! asset (`ADD https://...`), a stage reference
//! (`COPY --from=`), and a package-manager `RUN` reaching
//! OBS repositories refuse by name: the engine never
//! fetches and no base image is loaded in this shape.
//! Base-image loading, containerinfo/repos/SBOM
//! generation, and the deferred shapes stay unmodelled
//! until a dual-run corpus leg claims an entry; no entry
//! is claimed and every docker target refuses at the
//! claimed-entry check until then.
//!
//! The recipe scan is bounded to instruction keywords at
//! line start: parser directives, line continuations,
//! heredocs, and build-arg expansion in `FROM` refuse
//! instead of being approximated. Recipe semantics stay
//! podman's.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Input, InputSource, Output, PlanContext,
    RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::StepText;

use super::{
    IMAGE_DEPENDENCY_FLAGS, IMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
    staged_recipe_dir, validate_image_init, validate_image_plan, workdir,
};

/// The docker backend.
#[derive(Debug, Default)]
pub struct DockerBackend;

impl DockerBackend {
    pub fn new() -> Self {
        Self
    }
}

struct DockerRecipe {
    tags: Vec<String>,
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// A build tag as OBS names it: a bare image reference
/// token, no whitespace, no leading dash, no glob.
fn validate_tag(tag: &str) -> Result<(), BackendError> {
    if tag.is_empty()
        || tag.starts_with('-')
        || tag.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\')
        })
    {
        Err(BackendError::InvalidRecipe(
            "docker build tag is not a bare image reference".into(),
        ))
    } else {
        Ok(())
    }
}

fn parse_docker(text: &str) -> Result<DockerRecipe, BackendError> {
    let mut tags = Vec::new();
    let mut from_scratch = false;
    for line in text.lines() {
        let line = line.trim();
        if line.ends_with('\\') {
            return Err(unsupported(
                "docker line continuation is not modelled; refusing".into(),
            ));
        }
        if let Some(tag) = line.strip_prefix("#!BuildTag:") {
            let tag = tag.trim();
            validate_tag(tag)?;
            if !tags.iter().any(|seen: &String| seen == tag) {
                tags.push(tag.to_owned());
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            if line.starts_with("# syntax=") || line.starts_with("# escape=") {
                return Err(unsupported(
                    "docker parser directive is not modelled; refusing".into(),
                ));
            }
            continue;
        }
        let (instruction, rest) = match line.split_once(char::is_whitespace) {
            Some((head, tail)) => (head, tail.trim()),
            None => (line, ""),
        };
        match instruction.to_ascii_uppercase().as_str() {
            "FROM" => {
                let base = rest.split_whitespace().next().unwrap_or_default();
                if base.contains('$') {
                    return Err(unsupported(
                        "docker FROM build-arg expansion is not modelled; refusing".into(),
                    ));
                }
                if base != "scratch" {
                    return Err(unsupported(
                        "docker base-image loading (FROM <image>) is not modelled; \
                         only FROM scratch builds, refusing"
                            .into(),
                    ));
                }
                if from_scratch {
                    return Err(unsupported(
                        "docker multi-stage recipe is not modelled; refusing".into(),
                    ));
                }
                from_scratch = true;
            }
            "ADD" => {
                if rest.contains("://") {
                    return Err(unsupported(
                        "docker remote ADD asset is not modelled: the engine never \
                         fetches; refusing"
                            .into(),
                    ));
                }
            }
            "COPY" => {
                if rest
                    .split_whitespace()
                    .any(|token| token == "--from" || token.starts_with("--from="))
                {
                    return Err(unsupported(
                        "docker COPY --from stage reference is not modelled; refusing".into(),
                    ));
                }
            }
            "RUN" => {
                let lower = rest.to_ascii_lowercase();
                for manager in ["zypper", "apt-get", "apt ", "dnf", "yum", "apk add"] {
                    if lower.contains(manager) {
                        return Err(unsupported(
                            "docker package-manager RUN reaching OBS repositories is \
                             not modelled; refusing"
                                .into(),
                        ));
                    }
                }
                if rest.contains("<<") {
                    return Err(unsupported(
                        "docker heredoc is not modelled; refusing".into(),
                    ));
                }
            }
            _ => {}
        }
    }
    if !from_scratch {
        return Err(BackendError::InvalidRecipe(
            "docker recipe carries no FROM scratch".into(),
        ));
    }
    if tags.is_empty() {
        return Err(unsupported(
            "docker recipe carries no #!BuildTag: build tag; refusing".into(),
        ));
    }
    Ok(DockerRecipe { tags })
}

fn recipe_name(request: &BuildRequest) -> Result<String, BackendError> {
    let name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if name == "Dockerfile" || name.starts_with("Dockerfile.") && name.len() > "Dockerfile.".len() {
        Ok(name.to_owned())
    } else {
        Err(unsupported(format!(
            "docker recipe {name:?} is not Dockerfile or Dockerfile.<flavor>; refusing"
        )))
    }
}

/// OCI platform for a modelled target arch. The plan pins
/// it always: without `--platform` podman builds the host
/// architecture, so a modelled cross target would silently
/// produce a host-arch image. An arch with no modelled
/// platform refuses instead of building native.
fn platform(arch: &str) -> Result<&'static str, BackendError> {
    match arch {
        "x86_64" => Ok("linux/amd64"),
        "aarch64" => Ok("linux/arm64"),
        "ppc64le" => Ok("linux/ppc64le"),
        "s390x" => Ok("linux/s390x"),
        "riscv64" => Ok("linux/riscv64"),
        "i586" | "i686" => Ok("linux/386"),
        other => Err(unsupported(format!(
            "docker target arch {other} has no modelled platform; refusing"
        ))),
    }
}

fn declaration(request: &BuildRequest, recipe: &DockerRecipe) -> Declaration {
    Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: Vec::new(),
        outputs: vec![Output {
            name: recipe.tags[0].clone(),
            kind: "container-image".into(),
            name_is_placeholder: false,
        }],
    }
}

impl RecipeBackend for DockerBackend {
    fn id(&self) -> &'static str {
        "docker"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["Dockerfile"]
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["docker"]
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
        validate_image_init(request, "docker")?;
        platform(request.arch())?;
        if !request.dependencies().is_empty() {
            return Err(unsupported(
                "docker resolved dependencies are not modelled; refusing \
                 instead of dropping them"
                    .into(),
            ));
        }
        let name = recipe_name(request)?;
        // A flavor variant names Dockerfile.<flavor>; a
        // variant beside a plain Dockerfile, or a flavor
        // file naming another variant, refuses instead of
        // building the wrong flavor.
        match (request.variant(), name.strip_prefix("Dockerfile.")) {
            (None, _) => Ok(()),
            (Some(variant), Some(flavor)) if variant == flavor => Ok(()),
            (Some(_), _) => Err(unsupported(
                "docker variant does not name the Dockerfile.<flavor> recipe; refusing".into(),
            )),
        }
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        recipe_inside_sources(request)?;
        recipe_name(request)?;
        let recipe = parse_docker(&read_recipe(request)?)?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "docker does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "docker")?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let name = recipe_name(request)?;
        let recipe = parse_docker(&read_recipe(request)?)?;
        let other = request.root_layout().other().to_owned();
        let recipe_dir = staged_recipe_dir(request);
        let mut build_args = vec![
            StepText::literal("build"),
            StepText::literal("--network=none"),
            StepText::literal("--pull=never"),
            StepText::literal("--platform"),
            StepText::literal(platform(request.arch())?),
        ];
        for tag in &recipe.tags {
            build_args.push(StepText::literal("-t"));
            build_args.push(StepText::literal(tag.clone()));
        }
        build_args.push(StepText::literal("-f"));
        build_args.push(StepText::root_path(workdir(&recipe_dir.join(&name))?));
        build_args.push(StepText::root_path(workdir(&recipe_dir)?));
        let build_step = Step::build(
            "podman-build",
            BuildCommand::new_typed("podman", build_args)?,
        )
        .with_workdir(workdir(&recipe_dir)?)
        .with_nested_userns(true);
        let archive = other.join("container.tar");
        let save_step = Step::build(
            "podman-save",
            BuildCommand::new_typed(
                "podman",
                vec![
                    StepText::literal("save"),
                    StepText::literal("-o"),
                    StepText::root_path(workdir(&archive)?),
                    StepText::literal(recipe.tags[0].clone()),
                ],
            )?,
        )
        .with_nested_userns(true);
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_directories(vec![other])
            .with_build_steps(vec![build_step, save_step])
            .with_artifact_specs(vec![other_artifact_spec(
                request,
                "container-image",
                "container.tar",
            )?]);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = "#!BuildTag: example/app:latest\nFROM scratch\nCOPY app /app\n";

    fn request_with(name: &str, text: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-docker-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), text).unwrap();
        let request = super::super::test_request(name, dir.clone(), "x86_64", "openSUSE:Factory");
        (dir, request)
    }

    #[test]
    fn declare_and_plan_model_from_scratch_with_build_tags() {
        let (_dir, request) = request_with("Dockerfile", RECIPE);
        let backend = DockerBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        assert_eq!(declared.outputs[0].name, "example/app:latest");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "podman");
        assert_eq!(plan.build_steps()[1].id, "podman-save");
    }

    #[test]
    fn flavor_recipe_and_variant_agree_or_refuse() {
        let (_dir, request) = request_with("Dockerfile.extra", RECIPE);
        let backend = DockerBackend::new();
        assert!(backend.declare(&request).is_ok());
        let matched = request.clone().with_variant("extra").unwrap();
        assert!(backend.validate_init(&matched).is_ok());
        let mismatched = request.with_variant("other").unwrap();
        assert!(backend.validate_init(&mismatched).is_err());
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (
                RECIPE.replace("scratch", "registry.example.invalid/base"),
                "base-image",
            ),
            (
                format!("{RECIPE}ADD https://example.invalid/app.tar /app.tar\n"),
                "remote ADD",
            ),
            (format!("{RECIPE}COPY --from=build /app /app\n"), "--from"),
            (
                format!("{RECIPE}RUN zypper install -y bash\n"),
                "package-manager",
            ),
            (
                RECIPE.replace("#!BuildTag: example/app:latest\n", ""),
                "BuildTag",
            ),
        ] {
            let (_dir, request) = request_with("Dockerfile", &text);
            let error = DockerBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn plan_pins_target_platform_and_refuses_dropped_dependencies() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-docker-cross-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Dockerfile"), RECIPE).unwrap();
        let request =
            super::super::test_request("Dockerfile", dir.clone(), "aarch64", "openSUSE:Factory");
        let plan = DockerBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("linux/arm64")),
            "cross plan must pin the target platform, not build host-arch"
        );
        let dependency = buildcrab_core::contract::DependencyRef::new("bash").unwrap();
        let with_deps = request.with_dependencies([dependency].into_iter().collect());
        let error = DockerBackend::new()
            .plan(&PlanContext::new(&with_deps, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("dependencies"), "{error}");
    }

    #[test]
    fn copy_from_tab_separated_refuses() {
        let text = format!("{RECIPE}COPY --chown=root:root\t--from=build /app /app\n");
        let (_dir, request) = request_with("Dockerfile", &text);
        let error = DockerBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("--from"), "{error}");
    }
}
