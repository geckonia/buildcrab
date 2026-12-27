//! Kiwi backend: image build delegated to `kiwi-ng` in
//! the prepared root over the caller-resolved rpm closure.
//!
//! Narrow core: one appliance type, the `image` and
//! `bootstrap` package sets, and the image name. Product
//! type, repository and instsource elements, profiles,
//! containerconfig, derived containers, multiple types,
//! and package-set shapes outside image/bootstrap refuse
//! by name instead of building a different image than the
//! recipe describes. The engine never fetches: a
//! repository element would make kiwi-ng resolve outside
//! the offline closure, so it refuses. No entry is
//! claimed: a claim requires a clean dual-run corpus leg
//! against stock obs-build, and until then every kiwi
//! target refuses at the claimed-entry check.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::StepText;

use super::{
    IMAGE_DEPENDENCY_FLAGS, IMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
    rpm_install_plan, staged_recipe_dir, validate_bare_name, validate_image_init,
    validate_image_plan, workdir,
};

/// The kiwi backend.
#[derive(Debug, Default)]
pub struct KiwiBackend;

impl KiwiBackend {
    pub fn new() -> Self {
        Self
    }
}

/// The modelled kiwi declaration: image name, the single
/// appliance type, and the image/bootstrap package names.
struct KiwiRecipe {
    name: String,
    image_type: String,
    packages: Vec<String>,
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

fn parse_kiwi(text: &str) -> Result<KiwiRecipe, BackendError> {
    let document = roxmltree::Document::parse(text)
        .map_err(|error| BackendError::InvalidRecipe(format!("kiwi XML: {error}")))?;
    let root = document.root_element();
    if root.tag_name().name() != "image" {
        return Err(BackendError::InvalidRecipe(
            "kiwi recipe root is not <image>".into(),
        ));
    }
    let name = root
        .attribute("name")
        .ok_or_else(|| BackendError::InvalidRecipe("kiwi <image> carries no name".into()))?;
    validate_bare_name("kiwi image name", name)?;
    let mut types = Vec::new();
    let mut packages = Vec::new();
    for child in root.children().filter(|node| node.is_element()) {
        match child.tag_name().name() {
            "preferences" => {
                if child.attribute("profiles").is_some() {
                    return Err(unsupported(
                        "kiwi profiles are not modelled; refusing".into(),
                    ));
                }
                for pref in child.children().filter(|node| node.is_element()) {
                    match pref.tag_name().name() {
                        "type" => {
                            if pref.attribute("containerconfig").is_some()
                                || pref
                                    .children()
                                    .any(|node| node.tag_name().name() == "containerconfig")
                            {
                                return Err(unsupported(
                                    "kiwi containerconfig is not modelled; refusing".into(),
                                ));
                            }
                            if pref.attribute("profiles").is_some() {
                                return Err(unsupported(
                                    "kiwi profiles are not modelled; refusing".into(),
                                ));
                            }
                            if pref.attribute("derived_from").is_some() {
                                return Err(unsupported(
                                    "kiwi derived_from container is not modelled; refusing".into(),
                                ));
                            }
                            let image_type = pref.attribute("image").ok_or_else(|| {
                                BackendError::InvalidRecipe(
                                    "kiwi <type> carries no image attribute".into(),
                                )
                            })?;
                            if image_type == "product" {
                                return Err(unsupported(
                                    "kiwi product type is not modelled; refusing".into(),
                                ));
                            }
                            validate_bare_name("kiwi image type", image_type)?;
                            types.push(image_type.to_owned());
                        }
                        "profile" | "profiles" => {
                            return Err(unsupported(
                                "kiwi profiles are not modelled; refusing".into(),
                            ));
                        }
                        _ => {}
                    }
                }
            }
            "packages" => {
                let set = child.attribute("type").unwrap_or_default();
                if !matches!(set, "image" | "bootstrap") {
                    return Err(unsupported(format!(
                        "kiwi packages type {set:?} is not modelled; refusing"
                    )));
                }
                if child.attribute("profiles").is_some() {
                    return Err(unsupported(
                        "kiwi profiles are not modelled; refusing".into(),
                    ));
                }
                for package in child.children().filter(|node| node.is_element()) {
                    if package.tag_name().name() != "package" {
                        return Err(unsupported(format!(
                            "kiwi packages element {:?} is not modelled; refusing",
                            package.tag_name().name()
                        )));
                    }
                    if package.attribute("profiles").is_some() {
                        return Err(unsupported(
                            "kiwi profiles are not modelled; refusing".into(),
                        ));
                    }
                    let package_name = package.attribute("name").ok_or_else(|| {
                        BackendError::InvalidRecipe("kiwi <package> carries no name".into())
                    })?;
                    validate_bare_name("kiwi package name", package_name)?;
                    if !packages.iter().any(|seen: &String| seen == package_name) {
                        packages.push(package_name.to_owned());
                    }
                }
            }
            "repository" | "instsource" => {
                return Err(unsupported(format!(
                    "kiwi {} is not modelled: the engine builds over the offline \
                     closure and never fetches; refusing",
                    child.tag_name().name()
                )));
            }
            "profiles" | "profile" => {
                return Err(unsupported(
                    "kiwi profiles are not modelled; refusing".into(),
                ));
            }
            _ => {}
        }
    }
    if types.len() != 1 {
        return Err(unsupported(format!(
            "kiwi recipe carries {} appliance types; exactly one is modelled, refusing",
            types.len()
        )));
    }
    if packages.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "kiwi recipe declares no image or bootstrap packages".into(),
        ));
    }
    Ok(KiwiRecipe {
        name: name.to_owned(),
        image_type: types.remove(0),
        packages,
    })
}

fn declaration(request: &BuildRequest, recipe: &KiwiRecipe) -> Declaration {
    Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe
            .packages
            .iter()
            .map(|name| Dependency {
                name: name.clone(),
                constraint: None,
            })
            .collect(),
        outputs: vec![Output {
            name: recipe.name.clone(),
            kind: "kiwi-image".into(),
            name_is_placeholder: false,
        }],
    }
}

impl RecipeBackend for KiwiBackend {
    fn id(&self) -> &'static str {
        "kiwi"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["*.kiwi"]
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["kiwi"]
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
        validate_image_init(request, "kiwi")?;
        if request.variant().is_some() {
            return Err(unsupported(
                "kiwi variant (profile) is not modelled; refusing".into(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        recipe_inside_sources(request)?;
        let recipe = parse_kiwi(&read_recipe(request)?)?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "kiwi does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "kiwi")?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let recipe = parse_kiwi(&read_recipe(request)?)?;
        let other = request.root_layout().other().to_owned();
        let target_dir = other.join("kiwi");
        // kiwi-ng builds the image from the staged
        // description over the installed closure; the
        // target directory stands under the layout other
        // directory so artifacts collect from there.
        let step = Step::build(
            "kiwi-ng",
            BuildCommand::new_typed(
                "kiwi-ng",
                vec![
                    StepText::literal("--type"),
                    StepText::literal(recipe.image_type.clone()),
                    // Without --target-arch kiwi-ng builds the
                    // host architecture; a modelled cross
                    // target must name its arch explicitly.
                    StepText::literal("--target-arch"),
                    StepText::literal(request.arch()),
                    StepText::literal("system"),
                    StepText::literal("build"),
                    StepText::literal("--description"),
                    StepText::root_path(workdir(&staged_recipe_dir(request))?),
                    StepText::literal("--target-dir"),
                    StepText::root_path(workdir(&target_dir)?),
                ],
            )?,
        )
        .with_workdir(workdir(&staged_recipe_dir(request))?);
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_install(rpm_install_plan(request)?)
            .with_directories(vec![other, target_dir])
            .with_build_steps(vec![step])
            .with_artifact_specs(vec![other_artifact_spec(request, "kiwi-image", "kiwi/**")?]);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = r#"<?xml version="1.0"?>
<image name="buildcrab-kiwi" schemaversion="7.4">
  <preferences>
    <type image="oem" filesystem="ext4"/>
  </preferences>
  <packages type="bootstrap">
    <package name="filesystem"/>
  </packages>
  <packages type="image">
    <package name="bash"/>
    <package name="filesystem"/>
  </packages>
</image>
"#;

    fn request_with(text: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-kiwi-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.kiwi"), text).unwrap();
        let request =
            super::super::test_request("image.kiwi", dir.clone(), "x86_64", "openSUSE:Factory");
        (dir, request)
    }

    #[test]
    fn declare_and_plan_model_one_type_and_package_sets() {
        let (_dir, request) = request_with(RECIPE);
        let backend = KiwiBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        let deps: Vec<&str> = declared
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert_eq!(deps, ["filesystem", "bash"]);
        assert_eq!(declared.outputs[0].name, "buildcrab-kiwi");
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "kiwi-ng");
        assert_eq!(plan.artifact_specs()[0].kind(), "kiwi-image");
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (
                RECIPE.replace("oem", "product"),
                "product",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<repository type=\"rpm-md\"><source path=\"https://example.invalid/\"/></repository></image>",
                ),
                "repository",
            ),
            (
                RECIPE.replace(
                    "<type image=\"oem\" filesystem=\"ext4\"/>",
                    "<type image=\"oem\"/><type image=\"iso\"/>",
                ),
                "exactly one",
            ),
            (
                RECIPE.replace("type=\"image\"", "type=\"delete\""),
                "delete",
            ),
            (
                RECIPE.replace(
                    "</preferences>",
                    "<profile name=\"x\"/></preferences>",
                ),
                "profiles",
            ),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn profiles_attribute_and_target_arch() {
        for text in [
            RECIPE.replace(
                "<type image=\"oem\" filesystem=\"ext4\"/>",
                "<type image=\"oem\" profiles=\"x\"/>",
            ),
            RECIPE.replace(
                "<package name=\"bash\"/>",
                "<package name=\"bash\" profiles=\"x\"/>",
            ),
            RECIPE.replace("<preferences>", "<preferences profiles=\"x\">"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains("profiles"), "{error}");
        }
        let (_dir, request) = request_with(RECIPE);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("--target-arch")),
            "plan must pin the target arch, not default to host"
        );
    }
}
