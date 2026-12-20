//! Debian backend: `debian/control` declaration via the
//! `deb822-lossless` parser, build delegated to
//! `dpkg-buildpackage` in the prepared root.
//!
//! Build dependencies are declared raw (alternatives, arch
//! restrictions, and build profiles stay in the constraint
//! string); apt/dpkg resolve them. Nothing here evaluates
//! substvars or dependency relations.

use std::collections::HashSet;
use std::str::FromStr;

use std::collections::BTreeMap;
use std::path::PathBuf;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, staged_dependencies, validate_dependency_flags,
    validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use deb822_lossless::{Deb822, Paragraph};

use super::{
    check_unique, read_recipe, staged_recipe_dir, validate_bare_filename,
    validate_dependency_flag_combinations, validate_distro_settings, validate_recipe_name,
    validate_request, workdir,
};

/// The Debian backend.
#[derive(Debug, Default)]
pub struct DebBackend;

impl DebBackend {
    pub fn new() -> Self {
        Self
    }
}

fn parse(text: &str, what: &str) -> Result<Deb822, BackendError> {
    // Parser diagnostics may echo recipe text; name the
    // construct only.
    Deb822::from_str(text)
        .map_err(|_| BackendError::InvalidRecipe(format!("{what} does not parse")))
}

/// Field lookup is first-wins, so a repeated field (field names
/// are case-insensitive) would silently drop the later value.
fn check_duplicate_fields(paragraph: &Paragraph, what: &str) -> Result<(), BackendError> {
    let mut seen = HashSet::new();
    for key in paragraph.keys() {
        check_unique(
            &mut seen,
            &format!("{what} field"),
            &key.to_ascii_lowercase(),
        )?;
    }
    Ok(())
}

/// One dependency entry: name is its first relation's package
/// name, constraint is the entry verbatim for apt/dpkg.
fn dependencies(field: &str) -> Result<Vec<Dependency>, BackendError> {
    let mut deps = Vec::new();
    for entry in field.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(BackendError::InvalidRecipe(
                "build dependency field has an empty entry".into(),
            ));
        }
        if entry.contains("${") {
            return Err(BackendError::Unsupported(format!(
                "build dependency {entry:?} uses a substvar; declaration cannot resolve it"
            )));
        }
        let name = entry
            .split(|c: char| c.is_whitespace() || matches!(c, '|' | '(' | '[' | '<' | ':'))
            .next()
            .unwrap_or_default();
        if !valid_package_name(name) {
            return Err(BackendError::InvalidRecipe(format!(
                "build dependency entry {entry:?} has invalid package name {name:?}"
            )));
        }
        let dep = Dependency {
            name: name.to_owned(),
            constraint: Some(entry.to_owned()),
        };
        if !deps.contains(&dep) {
            deps.push(dep);
        }
    }
    Ok(deps)
}

/// Whether a dependency entry, on its own, requires
/// build-essential: the plain name or a lone version relation.
/// Alternatives, arch/profile restrictions, and multi-arch
/// qualifiers may resolve without installing it.
fn requires_build_essential(entry: &str) -> bool {
    let Some(rest) = entry.strip_prefix("build-essential") else {
        return false;
    };
    let rest = rest.trim();
    if rest.is_empty() {
        return true;
    }
    rest.len() > 2
        && rest.starts_with('(')
        && rest.ends_with(')')
        && !rest[1..rest.len() - 1].contains(['(', ')', '|', '[', '<'])
}

fn valid_package_name(name: &str) -> bool {
    if name.len() < 2 {
        return false;
    }
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
}

/// A concrete Debian architecture: lowercase alphanumeric
/// segments joined by `-` (`amd64`, `hurd-i386`). An `any`
/// segment makes it a wildcard (`linux-any`, `any-amd64`).
fn concrete_arch(value: &str) -> bool {
    value.split('-').all(|segment| {
        !segment.is_empty()
            && segment != "any"
            && segment
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    })
}

fn arch_matches(architecture: Option<&str>, arch: &str) -> Result<bool, BackendError> {
    // Exact, `any`, or `all` match. Another concrete
    // architecture does not. Wildcards and malformed names
    // are dpkg-architecture's to judge: fail closed naming it.
    let Some(list) = architecture else {
        return Err(BackendError::InvalidRecipe(
            "binary paragraph has no Architecture field".into(),
        ));
    };
    let values: Vec<&str> = list.split_whitespace().collect();
    if values.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "binary paragraph has an empty Architecture field".into(),
        ));
    }
    let mut seen = HashSet::new();
    for value in &values {
        check_unique(&mut seen, "debian/control Architecture value", value)?;
    }
    if values.len() > 1 && values.iter().any(|value| matches!(*value, "any" | "all")) {
        return Err(BackendError::InvalidRecipe(
            "debian/control: Architecture combines any/all with other values".into(),
        ));
    }
    let mut matched = false;
    for value in values {
        if value == arch || value == "any" || value == "all" {
            matched = true;
        } else if !concrete_arch(value) {
            return Err(BackendError::Unsupported(
                "Architecture value cannot be judged in declaration".into(),
            ));
        }
    }
    Ok(matched)
}

impl RecipeBackend for DebBackend {
    fn id(&self) -> &'static str {
        "deb"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["debian/control"]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        &["checks"]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &["preinstall", "noinstall"]
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_request(request)?;
        validate_recipe_name(request, "debian/control")?;
        let control = parse(&read_recipe(request)?, "debian/control")?;
        let mut source_name = None;
        let mut deps = Vec::new();
        let mut outputs = Vec::new();
        let mut package_names = HashSet::new();
        for paragraph in control.paragraphs() {
            check_duplicate_fields(&paragraph, "debian/control")?;
            if paragraph.get("Source").is_some() && paragraph.get("Package").is_some() {
                return Err(BackendError::InvalidRecipe(
                    "debian/control: paragraph has both Source and Package".into(),
                ));
            }
            if let Some(name) = paragraph.get("Source") {
                if source_name.is_some() {
                    return Err(BackendError::InvalidRecipe(
                        "debian/control: more than one Source paragraph".into(),
                    ));
                }
                if !valid_package_name(&name) {
                    return Err(BackendError::InvalidRecipe(
                        "debian/control: invalid Source name".into(),
                    ));
                }
                source_name = Some(name);
                for field in ["Build-Depends", "Build-Depends-Arch", "Build-Depends-Indep"] {
                    if let Some(value) = paragraph.get(field) {
                        deps.extend(dependencies(&value)?);
                    }
                }
                // Declaration has no conflicts field, so root
                // prep cannot honour Build-Conflicts*: fail
                // closed naming the field rather than dropping
                // it and failing later in dpkg-checkbuilddeps.
                for field in [
                    "Build-Conflicts",
                    "Build-Conflicts-Arch",
                    "Build-Conflicts-Indep",
                ] {
                    if paragraph.get(field).is_some() {
                        return Err(BackendError::Unsupported(format!(
                            "debian/control: {field} is not modelled; declaration cannot represent build conflicts"
                        )));
                    }
                }
            } else if let Some(name) = paragraph.get("Package") {
                if !valid_package_name(&name) {
                    return Err(BackendError::InvalidRecipe(
                        "debian/control: invalid Package name".into(),
                    ));
                }
                // Uniqueness is over all binary paragraphs, not
                // only the ones building for this architecture.
                check_unique(
                    &mut package_names,
                    "debian/control Package paragraph",
                    &name,
                )?;
                for field in [
                    "Build-Depends",
                    "Build-Depends-Arch",
                    "Build-Depends-Indep",
                    "Build-Conflicts",
                    "Build-Conflicts-Arch",
                    "Build-Conflicts-Indep",
                ] {
                    if paragraph.get(field).is_some() {
                        return Err(BackendError::InvalidRecipe(format!(
                            "debian/control: {field} in a binary paragraph is not read; \
                             build dependency and conflict fields belong in the Source paragraph"
                        )));
                    }
                }
                // Fields that change the output set or kind are
                // not modelled: a profile-restricted package is
                // not built without its profile, and a udeb is
                // not a deb. Fail closed naming the construct
                // rather than declaring a normal deb output.
                if paragraph.get("Build-Profiles").is_some() {
                    return Err(BackendError::Unsupported(
                        "debian/control: Build-Profiles in a binary paragraph is not modelled; the output set depends on the active build profiles".into(),
                    ));
                }
                if let Some(package_type) = paragraph.get("Package-Type")
                    && package_type.trim() != "deb"
                {
                    return Err(BackendError::Unsupported(
                        "debian/control: Package-Type in a binary paragraph is not modelled; only deb outputs are declared".into(),
                    ));
                }
                if arch_matches(paragraph.get("Architecture").as_deref(), request.arch())? {
                    outputs.push(Output {
                        name,
                        kind: "deb".into(),
                        name_is_placeholder: false,
                    });
                }
            } else {
                return Err(BackendError::InvalidRecipe(
                    "debian/control: paragraph with neither Source nor Package".into(),
                ));
            }
        }
        if source_name.is_none() {
            return Err(BackendError::InvalidRecipe(
                "debian/control: no Source paragraph".into(),
            ));
        }
        if outputs.is_empty() {
            return Err(BackendError::Unsupported(
                "no binary package in debian/control builds for the target architecture".into(),
            ));
        }
        // The toolchain metapackage is declared once: an
        // unconditional recipe-declared build-essential (plain
        // or versioned) already covers it. An alternative or
        // arch/profile-restricted entry may resolve without
        // installing it, so it does not.
        let unconditional = deps.iter().any(|dep| {
            dep.name == "build-essential"
                && dep
                    .constraint
                    .as_deref()
                    .is_some_and(requires_build_essential)
        });
        if !unconditional {
            deps.push(Dependency {
                name: "build-essential".into(),
                constraint: None,
            });
        }
        let mut seen = std::collections::HashSet::new();
        deps.retain(|dep| seen.insert((dep.name.clone(), dep.constraint.clone())));
        Ok(Declaration {
            inputs: vec![Input {
                name: "recipe".into(),
                source: InputSource::File(request.recipe().to_owned()),
            }],
            dependencies: deps,
            outputs,
        })
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["deb"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return Err(BackendError::Unsupported(
                "provider-owns-root is not implemented for deb: no sbuild wrapper \
                 owns root preparation; engine-root only"
                    .into(),
            ));
        }
        if context.mode() == ExecutionMode::DeclarationLess {
            return Err(BackendError::Unsupported(
                "deb declaration is static; declaration-less mode is not supported".into(),
            ));
        }
        validate_request_fields(request, &["checks"])?;
        // apt/dpkg run maintainer scripts for every installed
        // package; there is no scriptlet pass to defer to, so
        // `runscripts` is refused rather than claimed.
        validate_dependency_flags(request, &["preinstall", "noinstall"])?;
        validate_dependency_flag_combinations(request)?;
        validate_distro_settings(request, &[])?;
        let declaration = self.declare(request)?;

        // apt installs the resolved local packages; preinstall
        // dependencies go first. Signing stays outside the root.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        for (id, preinstall) in [("preinstall", true), ("install", false)] {
            let files: Vec<String> = staged
                .iter()
                .filter(|(_, dependency, _)| {
                    dependency.is_preinstall() == preinstall && !dependency.is_noinstall()
                })
                .map(|(_, _, path)| {
                    buildcrab_core::backend::posix_path(path).map(|path| format!("./{path}"))
                })
                .collect::<Result<_, _>>()?;
            if !files.is_empty() {
                let mut args = vec![
                    "install".into(),
                    "-y".into(),
                    "--no-install-recommends".into(),
                ];
                args.extend(files);
                install_steps.push(
                    Step::install(id, InstallPhase::Bulk, BuildCommand::new("apt-get", args)?)
                        .with_env(BTreeMap::from([(
                            "DEBIAN_FRONTEND".into(),
                            "noninteractive".into(),
                        )])),
                );
            }
        }
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;

        // dpkg-buildpackage runs in the source root (the parent of
        // debian/) and writes artifacts to its parent directory.
        let debian_dir = staged_recipe_dir(request);
        let source_dir = debian_dir.parent().map(PathBuf::from).ok_or_else(|| {
            BackendError::Unsupported("staged debian directory has no parent".into())
        })?;
        // dpkg-buildpackage writes to the parent of the source
        // root; at the root itself that is the bare glob, with no
        // `./` prefix.
        let artifact_dir = source_dir.parent().map(PathBuf::from);
        let pattern = |glob: &str| -> Result<String, BackendError> {
            match &artifact_dir {
                Some(dir) if !dir.as_os_str().is_empty() && dir.as_os_str() != "." => Ok(format!(
                    "{}/{glob}",
                    buildcrab_core::backend::posix_path(dir)?
                )),
                _ => Ok(glob.to_owned()),
            }
        };
        let spec = |kind: &str, glob: &str| {
            ArtifactSpec::new(kind, pattern(glob)?)
                .map_err(|error| BackendError::Unsupported(error.to_string()))
        };
        let mut args = vec![
            "--build=any,all".into(),
            "--unsigned-source".into(),
            "--unsigned-changes".into(),
        ];
        if let Some(jobs) = request.jobs() {
            args.push(format!("--jobs={jobs}"));
        }
        let mut build_step = Step::build(
            "dpkg-buildpackage",
            BuildCommand::new("dpkg-buildpackage", args)?,
        )
        .with_workdir(workdir(&source_dir)?);
        if request.checks() == Some(false) {
            build_step = build_step.with_env(BTreeMap::from([(
                "DEB_BUILD_OPTIONS".into(),
                "nocheck".into(),
            )]));
        }
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_build_steps(vec![build_step])
            .with_artifact_specs(vec![
                spec("deb", "*.deb")?,
                spec("changes", "*.changes")?.optional(),
                spec("dsc", "*.dsc")?.optional(),
            ]);
        plan.validate()?;
        Ok(plan)
    }
}

/// Artifact file names listed in a `.changes` file. Discovery
/// parses the `.changes` dpkg wrote; it never globs.
pub fn artifacts_from_changes(text: &str) -> Result<Vec<String>, BackendError> {
    let changes = parse(text, ".changes")?;
    let mut paragraphs = changes.paragraphs();
    let paragraph = paragraphs
        .next()
        .ok_or_else(|| BackendError::InvalidRecipe(".changes is empty".into()))?;
    if paragraphs.next().is_some() {
        return Err(BackendError::InvalidRecipe(
            ".changes has more than one paragraph".into(),
        ));
    }
    check_duplicate_fields(&paragraph, ".changes")?;
    let files = paragraph
        .get("Files")
        .ok_or_else(|| BackendError::InvalidRecipe(".changes has no Files field".into()))?;
    // Files lines are `md5 size section priority filename`;
    // anything else, or a non-bare filename, is an error.
    let mut names = Vec::new();
    for line in files.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(BackendError::InvalidRecipe(
                ".changes Files line is not 5 fields".into(),
            ));
        }
        if fields[0].len() != 32
            || !fields[0].chars().all(|c| c.is_ascii_hexdigit())
            || fields[1].parse::<u64>().is_err()
        {
            return Err(BackendError::InvalidRecipe(
                ".changes Files line has invalid md5/size".into(),
            ));
        }
        let name = fields[4];
        validate_bare_filename(".changes artifact name", name)?;
        if names.contains(&name.to_owned()) {
            return Err(BackendError::InvalidRecipe(format!(
                ".changes lists artifact twice: {name:?}"
            )));
        }
        names.push(name.to_owned());
    }
    if names.is_empty() {
        return Err(BackendError::InvalidRecipe(
            ".changes lists no artifact files".into(),
        ));
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(control: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-deb-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("debian")).unwrap();
        std::fs::write(dir.join("debian/control"), control).unwrap();
        let request = super::super::test_request("debian/control", dir.clone(), "amd64", "trixie");
        (dir, request)
    }

    #[test]
    fn declare_reads_control_and_build_delegates() {
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: debhelper-compat (= 13), libfoo-dev | libbar-dev\n\nPackage: hello\nArchitecture: any\nDescription: hi\n\nPackage: hello-data\nArchitecture: all\nDescription: data\n",
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 2);
        assert_eq!(declaration.dependencies[0].name, "debhelper-compat");
        assert_eq!(
            declaration.dependencies[1].constraint.as_deref(),
            Some("libfoo-dev | libbar-dev")
        );
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps()[0].command.program(), "dpkg-buildpackage");
        assert_eq!(plan.artifact_specs()[0].kind(), "deb");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn install_steps_run_at_root_with_root_relative_argv() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let preinstall = DependencyRef::new("libc6")
            .unwrap()
            .with_preinstall(true)
            .with_location("libc6.deb")
            .unwrap();
        let bulk = DependencyRef::new("gcc")
            .unwrap()
            .with_location("gcc.deb")
            .unwrap();
        let request = request.with_dependencies([preinstall, bulk].into_iter().collect());
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let steps = plan.install().steps();
        assert_eq!(steps.len(), 2);
        for (step, file) in steps.iter().zip(["./deps/0-libc6.deb", "./deps/1-gcc.deb"]) {
            assert_eq!(step.command.program(), "apt-get");
            assert_eq!(
                step.command.args(),
                ["install", "-y", "--no-install-recommends", file]
            );
            // `./deps/...` only resolves from the root.
            assert_eq!(step.workdir, None);
            assert_eq!(step.effective_workdir().as_str(), "/");
        }
        // The build step names its directory explicitly.
        assert_eq!(
            plan.build_steps()[0].effective_workdir().as_str(),
            "/SOURCES"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn steps_run_under_expansion_unsafe_mount_point() {
        // No step text carries a root-relative path: install
        // argv is `./deps/...`, the build workdir is typed, so
        // an expansion-unsafe mount point changes only the typed
        // `--workdir`/`--mount` values, never a shell-split
        // environment or argv value.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let plan = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for mount in ["/build root", "/build%nil"] {
            let invocations =
                super::super::run_steps_under_expansion_unsafe_mount(plan.build_steps(), mount);
            assert_eq!(invocations.len(), 1, "{mount}");
            let args = &invocations[0].args;
            assert!(
                args.contains(&format!("--workdir={mount}/SOURCES")),
                "{mount}: {args:?}"
            );
            assert!(
                args.contains(&"dpkg-buildpackage".to_owned()),
                "{mount}: {args:?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn provider_owns_root_not_advertised_and_refused() {
        assert_eq!(
            DebBackend::new().execution_modes(),
            [ExecutionMode::EngineRoot]
        );
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n");
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        assert!(error.to_string().contains("sbuild"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn runscripts_dependency_refused() {
        use buildcrab_core::contract::DependencyRef;
        let (dir, request) = fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\n");
        let dependency = DependencyRef::new("libc6")
            .unwrap()
            .with_runscripts(true)
            .with_location("libc6.deb")
            .unwrap();
        let request = request.with_dependencies([dependency].into_iter().collect());
        let error = DebBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap_err();
        assert!(error.to_string().contains("runscripts"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn declare_refuses_substvars() {
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: ${misc:Depends}\n\nPackage: hello\nArchitecture: amd64\nDescription: hi\n",
        );
        assert!(DebBackend::new().declare(&request).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn declare_err(control: &str) -> bool {
        let (dir, request) = fixture(control);
        let result = DebBackend::new().declare(&request);
        let _ = std::fs::remove_dir_all(dir);
        result.is_err()
    }

    #[test]
    fn duplicate_fields_are_refused() {
        // A second field must not be silently dropped by a
        // first-wins lookup, in any paragraph, any case.
        for control in [
            "Source: hello\nBuild-Depends: debhelper\nBuild-Depends: cmake\n\nPackage: hello\nArchitecture: amd64\n",
            "Source: hello\nBuild-Depends: debhelper\nbuild-depends: cmake\n\nPackage: hello\nArchitecture: amd64\n",
            "Source: hello\nSource: other\n\nPackage: hello\nArchitecture: amd64\n",
            "Source: hello\n\nPackage: hello\nPackage: other\nArchitecture: amd64\n",
            "Source: hello\n\nPackage: hello\nArchitecture: arm64\nArchitecture: amd64\n",
        ] {
            assert!(declare_err(control), "{control}");
        }
    }

    #[test]
    fn duplicate_package_refused_even_if_arch_filtered() {
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: arm64\n\nPackage: hello\nArchitecture: amd64\n"
        ));
    }

    #[test]
    fn build_essential_declared_once() {
        let (dir, request) = fixture(
            "Source: hello\nBuild-Depends: build-essential (>= 12), debhelper\n\nPackage: hello\nArchitecture: amd64\n",
        );
        let declaration = DebBackend::new().declare(&request).unwrap();
        let essential: Vec<_> = declaration
            .dependencies
            .iter()
            .filter(|dep| dep.name == "build-essential")
            .collect();
        assert_eq!(essential.len(), 1);
        assert_eq!(
            essential[0].constraint.as_deref(),
            Some("build-essential (>= 12)")
        );
        let _ = std::fs::remove_dir_all(dir);

        // An alternative may resolve without build-essential,
        // so the unconditional toolchain entry stays, also when
        // both sides carry a version.
        for entry in [
            "build-essential | foo",
            "build-essential (>= 12) | gcc (>= 1)",
        ] {
            let control = format!(
                "Source: hello\nBuild-Depends: {entry}\n\nPackage: hello\nArchitecture: amd64\n"
            );
            let (dir, request) = fixture(&control);
            let declaration = DebBackend::new().declare(&request).unwrap();
            assert!(
                declaration
                    .dependencies
                    .iter()
                    .any(|dep| dep.name == "build-essential" && dep.constraint.is_none()),
                "{entry}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn architecture_field_integrity() {
        for architecture in ["amd64 amd64", "any amd64", "all any", "", "AMD64", "amd64!"] {
            let control =
                format!("Source: hello\n\nPackage: hello\nArchitecture: {architecture}\n");
            assert!(declare_err(&control), "{architecture:?}");
        }
    }

    #[test]
    fn architecture_mixed_concrete_hyphenated() {
        // hurd-i386 is a concrete architecture, not a wildcard:
        // it does not block the exact amd64 match.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64 hurd-i386\n");
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs.len(), 1);
        let _ = std::fs::remove_dir_all(dir);

        // Wildcard expressions stay unsupported.
        for architecture in ["linux-any", "any-amd64", "amd64 linux-any"] {
            let control =
                format!("Source: hello\n\nPackage: hello\nArchitecture: {architecture}\n");
            assert!(declare_err(&control), "{architecture}");
        }
    }

    #[test]
    fn build_depends_in_binary_paragraph_refused() {
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nBuild-Depends: cmake\n"
        ));
    }

    #[test]
    fn recipe_name_must_be_debian_control() {
        let control = "Source: hello\n\nPackage: hello\nArchitecture: amd64\n";
        let (dir, mut request) = fixture(control);
        std::fs::write(dir.join("custom"), control).unwrap();
        std::fs::write(dir.join("debian/custom"), control).unwrap();
        std::fs::write(dir.join("control"), control).unwrap();
        for recipe in ["custom", "debian/custom", "control"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(DebBackend::new().declare(&request).is_err(), "{recipe}");
            assert!(
                DebBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_err(),
                "{recipe}"
            );
        }
        std::fs::create_dir_all(dir.join("sub/debian")).unwrap();
        std::fs::write(dir.join("sub/debian/control"), control).unwrap();
        for recipe in ["debian/control", "sub/debian/control"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(DebBackend::new().declare(&request).is_ok(), "{recipe}");
            assert!(
                DebBackend::new()
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .is_ok(),
                "{recipe}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn binary_build_profiles_and_package_type_refused() {
        // Build-Profiles makes the output set profile-dependent
        // and a non-deb Package-Type changes the output kind;
        // neither is modelled, so both fail closed naming the
        // field, even for a package filtered out by architecture.
        for (field, value) in [
            ("Build-Profiles", "<stage1>"),
            ("Build-Profiles", "<!stage1>"),
            ("Package-Type", "udeb"),
            ("package-type", "udeb"),
        ] {
            let control =
                format!("Source: hello\n\nPackage: hello\nArchitecture: amd64\n{field}: {value}\n");
            let (dir, request) = fixture(&control);
            let result = DebBackend::new().declare(&request);
            assert!(
                matches!(&result, Err(BackendError::Unsupported(message))
                    if message.to_ascii_lowercase().contains(&field.to_ascii_lowercase())),
                "{field}: {value}: {result:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: arm64\nBuild-Profiles: <stage1>\n\nPackage: hello-tools\nArchitecture: amd64\n"
        ));
        // The modelled kind stated explicitly stays a deb output.
        let (dir, request) =
            fixture("Source: hello\n\nPackage: hello\nArchitecture: amd64\nPackage-Type: deb\n");
        let declaration = DebBackend::new().declare(&request).unwrap();
        assert_eq!(declaration.outputs[0].kind, "deb");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn build_conflicts_refused() {
        // Declaration has no conflicts field, so root prep
        // cannot honour Build-Conflicts*: fail closed naming
        // the field instead of silently dropping it, in any
        // case and whatever the value.
        for (field, value) in [
            ("Build-Conflicts", "gcc-12"),
            ("Build-Conflicts-Arch", "gcc-12"),
            ("Build-Conflicts-Indep", "gcc-12"),
            ("build-conflicts", "${misc:Conflicts}"),
        ] {
            let control =
                format!("Source: hello\n{field}: {value}\n\nPackage: hello\nArchitecture: amd64\n");
            let (dir, request) = fixture(&control);
            let result = DebBackend::new().declare(&request);
            assert!(
                matches!(&result, Err(BackendError::Unsupported(message))
                    if message.to_ascii_lowercase().contains(&field.to_ascii_lowercase())),
                "{field}: {value}: {result:?}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        // In a binary paragraph the field is not read either.
        assert!(declare_err(
            "Source: hello\n\nPackage: hello\nArchitecture: amd64\nBuild-Conflicts: gcc-12\n"
        ));
    }

    #[test]
    fn changes_duplicate_fields_refused() {
        let text = "Format: 1.8\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional hello_1.0-1_amd64.deb\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional other_1.0-1_amd64.deb\n";
        assert!(artifacts_from_changes(text).is_err());
    }

    #[test]
    fn changes_lists_artifacts() {
        let text = "Format: 1.8\nSource: hello\nBinary: hello\nArchitecture: amd64\nVersion: 1.0-1\nDistribution: trixie\nUrgency: medium\nMaintainer: A <a@example.org>\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional hello_1.0-1_amd64.deb\n";
        assert_eq!(
            artifacts_from_changes(text).unwrap(),
            ["hello_1.0-1_amd64.deb"]
        );
        for name in [
            "-hello.deb",
            "*.deb",
            "hello?.deb",
            "hello[1].deb",
            "hello{a,b}.deb",
        ] {
            let text = format!(
                "Format: 1.8\nFiles:\n 0123456789abcdef0123456789abcdef 1234 utils optional {name}\n"
            );
            assert!(artifacts_from_changes(&text).is_err(), "{name}");
        }
    }
}
