//! Productcompose backend: product composition delegated
//! to `product-composer` in the prepared root over the
//! caller-resolved rpm closure.
//!
//! Narrow core: `name`, `version`, `architectures`,
//! `packagesets`, `content`, and `unpack`, with stock set
//! resolution (`add`/`sub` over named sets). Flavors,
//! milestone, iso/baseiso, source, debug, build_options,
//! and every other top-level key refuse by name; the
//! refused shapes model only with corpus evidence. The
//! `__all__` set refuses: it names the whole repository,
//! which only the scheduler enumerates. No entry is
//! claimed and every productcompose target refuses at
//! the claimed-entry check until a clean dual-run corpus
//! leg claims it.

use std::collections::BTreeMap;

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::StepText;
use serde::Deserialize;

use super::{
    IMAGE_DEPENDENCY_FLAGS, IMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
    rpm_install_plan, staged_recipe_dir, validate_bare_name, validate_image_init,
    validate_image_plan, workdir,
};

/// The productcompose backend.
#[derive(Debug, Default)]
pub struct ProductComposeBackend;

impl ProductComposeBackend {
    pub fn new() -> Self {
        Self
    }
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductCompose {
    #[serde(default)]
    product_compose_schema: Option<yaml_serde::Value>,
    #[serde(default)]
    vendor: Option<String>,
    name: String,
    #[serde(default)]
    version: Option<yaml_serde::Value>,
    #[serde(default, rename = "product-type")]
    product_type: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    architectures: Vec<String>,
    #[serde(default)]
    unpack: Vec<String>,
    #[serde(default)]
    content: Vec<String>,
    #[serde(default)]
    packagesets: Vec<PackageSet>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageSet {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    sub: Vec<String>,
}

struct ProductRecipe {
    name: String,
    packages: Vec<String>,
}

fn parse_productcompose(text: &str, arch: &str) -> Result<ProductRecipe, BackendError> {
    // Name the refused shape before the strict parse, so
    // flavors/milestone/iso and friends refuse by their
    // own name instead of as an unknown field.
    let value: yaml_serde::Value = yaml_serde::from_str(text)
        .map_err(|error| BackendError::InvalidRecipe(format!("productcompose YAML: {error}")))?;
    let Some(mapping) = value.as_mapping() else {
        return Err(BackendError::InvalidRecipe(
            "productcompose recipe is not a mapping".into(),
        ));
    };
    for (key, _) in mapping {
        let Some(key) = key.as_str() else {
            return Err(BackendError::InvalidRecipe(
                "productcompose key is not a string".into(),
            ));
        };
        match key {
            "product_compose_schema"
            | "vendor"
            | "name"
            | "version"
            | "product-type"
            | "summary"
            | "architectures"
            | "unpack"
            | "content"
            | "packagesets" => {}
            refused => {
                return Err(unsupported(format!(
                    "productcompose {refused} is not modelled; refusing"
                )));
            }
        }
    }
    let parsed: ProductCompose = yaml_serde::from_value(value)
        .map_err(|error| BackendError::InvalidRecipe(format!("productcompose YAML: {error}")))?;
    let _ = (
        &parsed.product_compose_schema,
        &parsed.vendor,
        &parsed.version,
        &parsed.product_type,
        &parsed.summary,
    );
    validate_bare_name("productcompose name", &parsed.name)?;
    if !parsed.architectures.is_empty() && !parsed.architectures.iter().any(|seen| seen == arch) {
        return Err(unsupported(format!(
            "productcompose architectures {:?} do not name target arch {arch}; refusing",
            parsed.architectures
        )));
    }
    // Stock set resolution: named sets carry packages;
    // an unnamed set adds and subtracts named sets. The
    // declared set is the union of the content and
    // unpack sets after resolution.
    let mut named: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut resolved: Vec<String> = Vec::new();
    let push = |packages: &mut Vec<String>, package: &str| {
        if !packages.iter().any(|seen| seen == package) {
            packages.push(package.to_owned());
        }
    };
    for set in &parsed.packagesets {
        for package in &set.packages {
            if package == "__all__" {
                return Err(unsupported(
                    "productcompose __all__ set is not modelled: only the scheduler \
                     enumerates the repository; refusing"
                        .into(),
                ));
            }
            validate_bare_name("productcompose package", package)?;
        }
        match &set.name {
            Some(name) => {
                if !set.add.is_empty() || !set.sub.is_empty() {
                    return Err(unsupported(format!(
                        "productcompose named packageset {name:?} carries add/sub, \
                         which is not modelled; refusing instead of dropping it"
                    )));
                }
                validate_bare_name("productcompose packageset name", name)?;
                if named.insert(name.clone(), set.packages.clone()).is_some() {
                    return Err(BackendError::InvalidRecipe(format!(
                        "productcompose packageset {name:?} repeats"
                    )));
                }
            }
            None => {
                for added in &set.add {
                    if added == "__all__" {
                        return Err(unsupported(
                            "productcompose __all__ set is not modelled: only the \
                             scheduler enumerates the repository; refusing"
                                .into(),
                        ));
                    }
                    let Some(packages) = named.get(added) else {
                        return Err(unsupported(format!(
                            "productcompose add names unknown set {added:?}; refusing"
                        )));
                    };
                    for package in packages.clone() {
                        push(&mut resolved, &package);
                    }
                }
                for subtracted in &set.sub {
                    let Some(packages) = named.get(subtracted) else {
                        return Err(unsupported(format!(
                            "productcompose sub names unknown set {subtracted:?}; refusing"
                        )));
                    };
                    let packages = packages.clone();
                    resolved.retain(|package| !packages.contains(package));
                }
                for package in &set.packages {
                    push(&mut resolved, package);
                }
            }
        }
    }
    let mut packages = resolved;
    for set_name in parsed.content.iter().chain(parsed.unpack.iter()) {
        let Some(set_packages) = named.get(set_name) else {
            return Err(unsupported(format!(
                "productcompose content/unpack names unknown set {set_name:?}; refusing"
            )));
        };
        for package in set_packages.clone() {
            push(&mut packages, &package);
        }
    }
    if packages.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "productcompose recipe declares no packages".into(),
        ));
    }
    Ok(ProductRecipe {
        name: parsed.name,
        packages,
    })
}

fn declaration(request: &BuildRequest, recipe: &ProductRecipe) -> Declaration {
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
            kind: "productcompose".into(),
            name_is_placeholder: false,
        }],
    }
}

impl RecipeBackend for ProductComposeBackend {
    fn id(&self) -> &'static str {
        "productcompose"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["*.productcompose"]
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["productcompose"]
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
        validate_image_init(request, "productcompose")?;
        if request.variant().is_some() {
            return Err(unsupported(
                "productcompose flavor variant is not modelled; refusing".into(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        recipe_inside_sources(request)?;
        let recipe = parse_productcompose(&read_recipe(request)?, request.arch())?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "productcompose does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "productcompose")?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let recipe = parse_productcompose(&read_recipe(request)?, request.arch())?;
        let other = request.root_layout().other().to_owned();
        let recipe_name = request
            .recipe()
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let step = Step::build(
            "product-composer",
            BuildCommand::new_typed(
                "product-composer",
                vec![
                    StepText::literal("--arch"),
                    StepText::literal(request.arch()),
                    StepText::literal("--output-dir"),
                    StepText::root_path(workdir(&other)?),
                    StepText::root_path(workdir(&staged_recipe_dir(request).join(recipe_name))?),
                ],
            )?,
        )
        .with_workdir(workdir(&staged_recipe_dir(request))?);
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_install(rpm_install_plan(request)?)
            .with_directories(vec![other])
            .with_build_steps(vec![step])
            .with_artifact_specs(vec![other_artifact_spec(request, "productcompose", "**")?]);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = "\
product_compose_schema: 0.2
name: example
version: 1.0
architectures: [x86_64]
unpack: [unpackset]
packagesets:
- name: unpackset
  packages: [skelcd-example]
- name: blacklist
  packages: [bad-package]
- add: [unpackset]
  sub: [blacklist]
";

    fn request_with(text: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-productcompose-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("example.productcompose"), text).unwrap();
        let request = super::super::test_request(
            "example.productcompose",
            dir.clone(),
            "x86_64",
            "openSUSE:Factory",
        );
        (dir, request)
    }

    #[test]
    fn declare_and_plan_resolve_named_sets() {
        let (_dir, request) = request_with(RECIPE);
        let backend = ProductComposeBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        let deps: Vec<&str> = declared
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert_eq!(deps, ["skelcd-example"]);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "product-composer");
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (
                format!("{RECIPE}flavors:\n  extra:\n    architectures: [x86_64]\n"),
                "flavors",
            ),
            (format!("{RECIPE}milestone: 1\n"), "milestone"),
            (format!("{RECIPE}iso:\n  publisher: example\n"), "iso"),
            (
                format!("{RECIPE}build_options: [add_slsa_provenance]\n"),
                "build_options",
            ),
            (
                RECIPE.replace("add: [unpackset]", "add: [__all__]"),
                "__all__",
            ),
            (RECIPE.replace("[x86_64]", "[aarch64]"), "architectures"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = ProductComposeBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn named_set_add_sub_refuses_instead_of_dropping() {
        let text = RECIPE.replace(
            "- name: blacklist\n  packages: [bad-package]",
            "- name: blacklist\n  packages: [bad-package]\n  add: [unpackset]",
        );
        let (_dir, request) = request_with(&text);
        let error = ProductComposeBackend::new().declare(&request).unwrap_err();
        assert!(error.to_string().contains("add"), "{error}");
    }
}
