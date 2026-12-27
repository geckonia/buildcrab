//! Kiwi backend: image build delegated to `kiwi-ng` in
//! the prepared root over the caller-resolved rpm closure.
//!
//! Modelled core: one appliance type (or several types
//! with exactly one `primary`), `bootstrap`/`image` and
//! matching build-type package sets as dependencies,
//! `delete`/`uninstall` sets as removals that are not
//! dependencies, and `arch` filters on `preferences`
//! blocks and `package` entries judged against the
//! target arch, as stock `Build::Kiwi` judges package
//! filters against the wanted platform and the plan
//! pins that arch for `kiwi-ng --target-arch`.
//! Description, certificates, users, drivers, and strip
//! sections delegate to kiwi-ng over the staged
//! description. Product type, repository and instsource
//! elements, profiles anywhere, containerconfig,
//! derived containers, include (the included description
//! is not a declared input), containers (registry fetch),
//! extension content, patternType/bootstrap_package
//! package-set attributes, collection/product/archive/
//! ignore/file package entries in an active set, other
//! package-set types, and unknown top-level elements
//! refuse by name instead of building a different image
//! than the recipe describes. The engine never fetches:
//! a repository element would make kiwi-ng resolve
//! outside the offline closure, so it refuses. No entry
//! is claimed: a claim requires a clean dual-run corpus
//! leg against stock obs-build, and until then every
//! kiwi target refuses at the claimed-entry check.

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

/// Package-set types kiwi installs only when the named
/// image type is built.
const BUILD_TYPE_SETS: &[&str] = &["docker", "iso", "kis", "oci", "oem", "pxe"];

/// One entry of a packages set, judged only when the set
/// is active for the chosen type: an inactive build-type
/// set is excluded whole, collection entries included.
enum PackageEntry {
    Package { name: String, arch: Option<String> },
    Other(String),
}

fn arch_applies(filter: Option<&str>, target_arch: &str) -> Result<bool, BackendError> {
    match filter {
        None => Ok(true),
        Some(list) => {
            let mut applies = false;
            for arch in list.split(',') {
                validate_bare_name("kiwi arch filter", arch)?;
                applies |= arch == target_arch;
            }
            Ok(applies)
        }
    }
}

fn parse_kiwi(text: &str, target_arch: &str) -> Result<KiwiRecipe, BackendError> {
    let document = roxmltree::Document::parse(text)
        .map_err(|error| BackendError::InvalidRecipe(format!("kiwi XML: {error}")))?;
    let root = document.root_element();
    if root.tag_name().name() != "image" {
        return Err(BackendError::InvalidRecipe(
            "kiwi recipe root is not <image>".into(),
        ));
    }
    // Profiles, containerconfig, and derived containers
    // refuse wherever they appear: a profile-gated section
    // the declaration ignored would build a different
    // image than the recipe describes, and the variant
    // that would select it is not modelled.
    for node in root.descendants().filter(|node| node.is_element()) {
        if node.attribute("profiles").is_some()
            || matches!(node.tag_name().name(), "profile" | "profiles")
        {
            return Err(unsupported(
                "kiwi profiles are not modelled; refusing".into(),
            ));
        }
        if node.attribute("containerconfig").is_some()
            || node.tag_name().name() == "containerconfig"
        {
            return Err(unsupported(
                "kiwi containerconfig is not modelled; refusing".into(),
            ));
        }
        if node.attribute("derived_from").is_some() {
            return Err(unsupported(
                "kiwi derived_from container is not modelled; refusing".into(),
            ));
        }
    }
    let name = root
        .attribute("name")
        .ok_or_else(|| BackendError::InvalidRecipe("kiwi <image> carries no name".into()))?;
    validate_bare_name("kiwi image name", name)?;
    let mut types: Vec<(String, bool)> = Vec::new();
    let mut sets: Vec<(String, Vec<PackageEntry>)> = Vec::new();
    for child in root.children().filter(|node| node.is_element()) {
        match child.tag_name().name() {
            "preferences" => {
                if !arch_applies(child.attribute("arch"), target_arch)? {
                    continue;
                }
                for pref in child.children().filter(|node| node.is_element()) {
                    if pref.tag_name().name() != "type" {
                        continue;
                    }
                    let image_type = pref.attribute("image").ok_or_else(|| {
                        BackendError::InvalidRecipe("kiwi <type> carries no image attribute".into())
                    })?;
                    if image_type == "product" {
                        return Err(unsupported(
                            "kiwi product type is not modelled; refusing".into(),
                        ));
                    }
                    validate_bare_name("kiwi image type", image_type)?;
                    let primary = match pref.attribute("primary") {
                        None | Some("false") => false,
                        Some("true") => true,
                        Some(_) => {
                            return Err(BackendError::InvalidRecipe(
                                "kiwi <type> primary is not true or false".into(),
                            ));
                        }
                    };
                    types.push((image_type.to_owned(), primary));
                }
            }
            "packages" => {
                let set = child.attribute("type").unwrap_or_default();
                if !matches!(set, "bootstrap" | "image" | "delete" | "uninstall")
                    && !BUILD_TYPE_SETS.contains(&set)
                {
                    return Err(unsupported(format!(
                        "kiwi packages type {set:?} is not modelled; refusing"
                    )));
                }
                for attribute in ["patternType", "bootstrap_package"] {
                    if child.attribute(attribute).is_some() {
                        return Err(unsupported(format!(
                            "kiwi packages {attribute} is not modelled; refusing"
                        )));
                    }
                }
                let mut entries = Vec::new();
                for package in child.children().filter(|node| node.is_element()) {
                    if package.tag_name().name() != "package" {
                        entries.push(PackageEntry::Other(package.tag_name().name().to_owned()));
                        continue;
                    }
                    let package_name = package.attribute("name").ok_or_else(|| {
                        BackendError::InvalidRecipe("kiwi <package> carries no name".into())
                    })?;
                    validate_bare_name("kiwi package name", package_name)?;
                    let arch = package.attribute("arch");
                    arch_applies(arch, target_arch)?;
                    entries.push(PackageEntry::Package {
                        name: package_name.to_owned(),
                        arch: arch.map(str::to_owned),
                    });
                }
                sets.push((set.to_owned(), entries));
            }
            // Delegated to kiwi-ng over the staged
            // description; none of these add dependencies
            // or fetch outside the offline closure.
            "description" | "certificates" | "users" | "drivers" | "strip" => {}
            "repository" | "instsource" => {
                return Err(unsupported(format!(
                    "kiwi {} is not modelled: the engine builds over the offline \
                     closure and never fetches; refusing",
                    child.tag_name().name()
                )));
            }
            "include" => {
                return Err(unsupported(
                    "kiwi include is not modelled: the included description \
                     is not a declared input; refusing"
                        .into(),
                ));
            }
            "containers" => {
                return Err(unsupported(
                    "kiwi containers is not modelled: registry fetch is \
                     outside the offline closure; refusing"
                        .into(),
                ));
            }
            "extension" => {
                return Err(unsupported(
                    "kiwi extension is not modelled; refusing".into(),
                ));
            }
            other => {
                return Err(unsupported(format!(
                    "kiwi element {other:?} is not modelled; refusing"
                )));
            }
        }
    }
    let image_type = match types.len() {
        1 => types.remove(0).0,
        _ => {
            let mut primaries = types.iter().filter(|(_, primary)| *primary);
            match (primaries.next(), primaries.next()) {
                (Some((image_type, _)), None) => image_type.clone(),
                _ => {
                    return Err(unsupported(format!(
                        "kiwi recipe carries {} appliance types; exactly one \
                         type or one primary type is modelled, refusing",
                        types.len()
                    )));
                }
            }
        }
    };
    let mut packages = Vec::new();
    for (set, entries) in &sets {
        let installs = matches!(set.as_str(), "bootstrap" | "image") || set == &image_type;
        let removes = matches!(set.as_str(), "delete" | "uninstall");
        if !installs && !removes {
            continue;
        }
        for entry in entries {
            match entry {
                PackageEntry::Other(element) => {
                    return Err(unsupported(format!(
                        "kiwi packages element {element:?} is not modelled; refusing"
                    )));
                }
                PackageEntry::Package { name, arch } => {
                    if installs
                        && arch_applies(arch.as_deref(), target_arch)?
                        && !packages.iter().any(|seen: &String| seen == name)
                    {
                        packages.push(name.clone());
                    }
                }
            }
        }
    }
    if packages.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "kiwi recipe declares no modelled install packages for the \
             chosen type and target arch"
                .into(),
        ));
    }
    Ok(KiwiRecipe {
        name: name.to_owned(),
        image_type,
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
        let recipe = parse_kiwi(&read_recipe(request)?, request.arch())?;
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
        validate_image_plan(request, "kiwi", &[])?;
        self.validate_init(request)?;
        recipe_inside_sources(request)?;
        let recipe = parse_kiwi(&read_recipe(request)?, request.arch())?;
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
        request_with_arch(text, "x86_64", None)
    }

    fn request_with_arch(
        text: &str,
        arch: &str,
        host_arch: Option<&str>,
    ) -> (PathBuf, BuildRequest) {
        use buildcrab_core::contract::BuildMetadata;
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-kiwi-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("image.kiwi"), text).unwrap();
        let mut request =
            super::super::test_request("image.kiwi", dir.clone(), arch, "openSUSE:Factory");
        if let Some(host_arch) = host_arch {
            request =
                request.with_metadata(BuildMetadata::default().with_host_arch(host_arch).unwrap());
        }
        (dir, request)
    }

    fn deps_of_arch(text: &str, arch: &str, host_arch: Option<&str>) -> Vec<String> {
        let (_dir, request) = request_with_arch(text, arch, host_arch);
        KiwiBackend::new()
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect()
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
                RECIPE.replace("type=\"image\"", "type=\"systemfiles\""),
                "systemfiles",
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
    fn deps_of(text: &str) -> Vec<String> {
        let (_dir, request) = request_with(text);
        KiwiBackend::new()
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect()
    }

    #[test]
    fn delete_uninstall_and_build_type_sets_resolve() {
        let text = RECIPE.replace(
            "</image>",
            "<packages type=\"delete\"><package name=\"vim\"/></packages>             <packages type=\"uninstall\"><package name=\"emacs\"/></packages>             <packages type=\"oem\"><package name=\"grub2\"/></packages>             <packages type=\"iso\"><package name=\"isolinux\"/>             <namedCollection name=\"base\"/></packages></image>",
        );
        assert_eq!(deps_of(&text), ["filesystem", "bash", "grub2"]);
    }

    #[test]
    fn arch_filters_and_primary_type_resolve() {
        let text = RECIPE
            .replace(
                "<type image=\"oem\" filesystem=\"ext4\"/>",
                "<type image=\"iso\"/><type image=\"oem\" primary=\"true\"/>",
            )
            .replace(
                "<package name=\"bash\"/>",
                "<package name=\"bash\"/><package name=\"shim\" arch=\"aarch64,x86_64\"/>                 <package name=\"grub2-arm64-efi\" arch=\"aarch64\"/>",
            )
            .replace(
                "</image>",
                "<preferences arch=\"aarch64\"><type image=\"product\"/></preferences></image>",
            );
        assert_eq!(deps_of(&text), ["filesystem", "bash", "shim"]);
        let (_dir, request) = request_with(&text);
        let plan = KiwiBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.build_steps()[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("oem")),
            "primary type is the planned type"
        );
    }

    #[test]
    fn cross_arch_filters_judge_the_target_not_the_host() {
        // Host x86_64, target aarch64 (a modelled cross
        // pair): the aarch64 preferences block and package
        // apply, the x86_64 ones do not, matching the
        // --target-arch the plan pins for kiwi-ng.
        let text = r#"<?xml version="1.0"?>
<image name="buildcrab-kiwi" schemaversion="7.4">
  <preferences arch="x86_64">
    <type image="iso" filesystem="ext4"/>
  </preferences>
  <preferences arch="aarch64">
    <type image="oem" filesystem="ext4"/>
  </preferences>
  <packages type="bootstrap">
    <package name="filesystem"/>
  </packages>
  <packages type="image">
    <package name="bash"/>
    <package name="grub2-x86_64-efi" arch="x86_64"/>
    <package name="grub2-arm64-efi" arch="aarch64"/>
  </packages>
</image>
"#;
        let (dir, request) = request_with_arch(text, "aarch64", Some("x86_64"));
        let backend = KiwiBackend::new();
        backend.validate_init(&request).unwrap();
        let deps: Vec<String> = backend
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect();
        assert_eq!(deps, ["filesystem", "bash", "grub2-arm64-efi"]);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let args: Vec<String> = plan.build_steps()[0]
            .command
            .args()
            .iter()
            .map(|arg| arg.resolve(""))
            .collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert!(
            args.windows(2).any(|pair| pair == ["--type", "oem"]),
            "planned type is the target-arch type: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--target-arch", "aarch64"]),
            "plan pins the target arch: {args:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unmodelled_top_level_and_attributes_refuse_by_name() {
        for (text, needle) in [
            (
                RECIPE.replace("</image>", "<include from=\"file://other.xml\"/></image>"),
                "include",
            ),
            (
                RECIPE.replace(
                    "</image>",
                    "<containers source=\"registry.example.invalid\" backend=\"podman\"/></image>",
                ),
                "containers",
            ),
            (
                RECIPE.replace("</image>", "<extension><x/></extension></image>"),
                "extension",
            ),
            (RECIPE.replace("</image>", "<bogus/></image>"), "bogus"),
            (
                RECIPE.replace(
                    "</image>",
                    "<users profiles=\"x\"><user name=\"root\"/></users></image>",
                ),
                "profiles",
            ),
            (
                RECIPE.replace(
                    "<packages type=\"image\">",
                    "<packages type=\"image\" patternType=\"onlyRequired\">",
                ),
                "patternType",
            ),
            (
                RECIPE.replace(
                    "<packages type=\"bootstrap\">",
                    "<packages type=\"bootstrap\" bootstrap_package=\"base\">",
                ),
                "bootstrap_package",
            ),
            (
                RECIPE.replace(
                    "<package name=\"bash\"/>",
                    "<namedCollection name=\"base\"/>",
                ),
                "namedCollection",
            ),
        ] {
            let (_dir, request) = request_with(&text);
            let error = KiwiBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The dual-run corpus fixtures stay modelled shapes
        // the backend declares; the harness leg and any
        // claim wait for a clean dual-run report.
        let hello = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-hello/buildcrab-hello.kiwi"
        );
        assert_eq!(
            deps_of(hello),
            [
                "filesystem",
                "bash",
                "kernel-default",
                "shim",
                "grub2-x86_64-efi"
            ]
        );
        assert_eq!(
            deps_of_arch(hello, "aarch64", Some("x86_64")),
            [
                "filesystem",
                "bash",
                "kernel-default",
                "shim",
                "grub2-arm64-efi"
            ]
        );
        let extra = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-extra/buildcrab-extra.kiwi"
        );
        assert_eq!(deps_of(extra), ["filesystem", "bash", "coreutils", "grub2"]);
        let failing = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-failing/buildcrab-failing.kiwi"
        );
        assert_eq!(deps_of(failing), ["filesystem", "bash"]);
        let unresolvable = include_str!(
            "../../../tests/obs-harness/corpus/kiwi/buildcrab-unresolvable/\
             buildcrab-unresolvable.kiwi"
        );
        assert_eq!(
            deps_of(unresolvable),
            ["filesystem", "bash", "buildcrab-nonexistent-dependency"]
        );
        assert!(KiwiBackend::new().claimed().is_empty());
    }

    #[test]
    fn delegated_sections_are_accepted() {
        let text = RECIPE.replace(
            "</image>",
            "<description type=\"system\"><author>a</author></description>             <users><user name=\"root\"/></users>             <drivers><file name=\"driver.ko\"/></drivers>             <strip type=\"tools\"><file name=\"/usr/bin/gcc\"/></strip>             <certificates target_distribution=\"suse\">             <certificate name=\"ca.pem\"/></certificates></image>",
        );
        assert_eq!(deps_of(&text), ["filesystem", "bash"]);
    }
}
