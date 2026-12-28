//! Preinstallimage backend: tar the installed root and
//! write `preinstallimage.info` from the root rpmdb.
//!
//! Narrow core: the spec-like `_preinstallimage` recipe
//! carrying `Name:`, `BuildRequires:`, and
//! `#!BuildIgnore:` lines, parsed as stock `Build::Rpm`
//! parses them: the keyword is case-insensitive, the
//! dependency list splits on commas and whitespace, and
//! the `BuildPrereq:`/`#!BuildRequires:` aliases add
//! dependencies while `BuildConflicts:` and
//! `#!BuildConflicts:` drop them like `#!BuildIgnore:`.
//! Stock anchors the keyword at the line start, so an
//! indented tag or directive line carries nothing. A
//! version constraint, an arch/project qualifier, or a
//! rich dependency refuses instead of being approximated,
//! as does any other tag or `#!` directive, a conditional
//! (`%if`), or a macro construct. The caller-resolved rpm
//! closure installs into the prepared root; the build
//! steps then record the installed package set from the
//! root rpmdb and tar the root as
//! `preinstallimage.tar.gz` under the layout other
//! directory, beside `preinstallimage.info`.
//! That archive and info shape is not yet stock parity:
//! stock tars the root uncompressed, writes
//! `<hdrmd5>  <package>` info lines from the installed
//! set, and compresses the tar on the host with
//! `zstd -19` (gzip without zstd), so the publisher sees
//! `preinstallimage.tar.zst` or `.tar.gz`. Compression
//! and info-file parity are corpus evidence, not a claim
//! made here: no entry is claimed and every
//! preinstallimage target refuses at the claimed-entry
//! check until a clean dual-run corpus leg claims it.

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

/// One dependency list value as stock `Build::Rpm`
/// tokenises it: commas and whitespace both separate
/// names, empty tokens from doubled or trailing commas
/// carry nothing. A constraint operator, a qualifier
/// bracket, or a rich-dependency parenthesis refuses:
/// the narrow core declares bare names (a capability
/// such as `pkgconfig(foo)` is one bare token) and
/// refuses the rest instead of declaring a token stock
/// would read differently.
fn dep_tokens(what: &str, value: &str, sink: &mut Vec<String>) -> Result<(), BackendError> {
    for package in value.split(|c: char| c.is_whitespace() || c == ',') {
        if package.is_empty() {
            continue;
        }
        let capability = package.split_once('(').is_some_and(|(head, rest)| {
            !head.is_empty()
                && rest
                    .strip_suffix(')')
                    .is_some_and(|inner| !inner.contains(['(', ')']))
        });
        if package.contains(['<', '>', '=', '%', '[', ']'])
            || (package.contains(['(', ')']) && !capability)
        {
            return Err(unsupported(format!(
                "preinstallimage {what} constraint is not modelled; refusing"
            )));
        }
        validate_bare_name(&format!("preinstallimage {what}"), package)?;
        if !sink.iter().any(|seen| seen == package) {
            sink.push(package.to_owned());
        }
    }
    Ok(())
}

/// An unmodelled `#!` directive refuses by name, as an
/// unknown plain tag does: stock acts on directives the
/// narrow core does not model (`#!AlsoNative:` and
/// `#!OnlyNative:` dependency lists, `#!BuildConstraint:`,
/// `#!BuildTarget:`, bare `#!ForceMultiVersion`), so
/// ignoring one would declare a different recipe. Only a
/// plain directive name is echoed.
fn unknown_directive(tag: &str) -> BackendError {
    let name = tag.strip_prefix("#!").unwrap_or(tag);
    if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        unsupported(format!(
            "preinstallimage #!{name} directive is not modelled; refusing"
        ))
    } else {
        unsupported("preinstallimage #! directive is not modelled; refusing".into())
    }
}

fn parse_preinstallimage(text: &str) -> Result<PreinstallRecipe, BackendError> {
    let mut name = None;
    let mut requires: Vec<String> = Vec::new();
    let mut ignores: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        // Stock anchors the keyword at the line start: a
        // leading-whitespace tag is not a keyword and a
        // leading-whitespace `#!` line is a comment. Only
        // a `%` construct is recognised indented.
        if raw_line.starts_with(char::is_whitespace) {
            if raw_line.trim_start().starts_with('%') {
                return Err(unsupported(
                    "preinstallimage conditional or macro construct is not modelled; refusing"
                        .into(),
                ));
            }
            continue;
        }
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        // The `#!` directives are comments to every other
        // reader; the dependency ones are judged below
        // with the tags, case-insensitively as stock
        // lowercases the keyword, and any other directive
        // refuses by name. Any other comment carries
        // nothing.
        let directive = line.starts_with("#!");
        if line.starts_with('#') && !directive {
            continue;
        }
        if line.starts_with('%') {
            return Err(unsupported(
                "preinstallimage conditional or macro construct is not modelled; refusing".into(),
            ));
        }
        let Some((tag, value)) = line.split_once(':') else {
            if directive {
                // A bare directive (stock acts on
                // `#!ForceMultiVersion` and kin) or a
                // modelled directive missing its colon
                // value: neither shape is modelled.
                let token = line.split_whitespace().next().unwrap_or(line);
                return Err(unknown_directive(token));
            }
            return Err(BackendError::InvalidRecipe(
                "preinstallimage line carries no tag".into(),
            ));
        };
        let value = value.trim();
        // Stock keywords are case-insensitive and allow
        // whitespace before the colon.
        let tag = tag.trim();
        match tag.to_ascii_lowercase().as_str() {
            "name" if !directive => {
                // Stock takes the first token of the value.
                let value = value.split_whitespace().next().unwrap_or("");
                validate_bare_name("preinstallimage Name", value)?;
                if name.replace(value.to_owned()).is_some() {
                    return Err(BackendError::InvalidRecipe(
                        "preinstallimage recipe repeats Name:".into(),
                    ));
                }
            }
            "buildrequires" | "buildprereq" | "#!buildrequires" => {
                dep_tokens("BuildRequires", value, &mut requires)?;
            }
            "#!buildignore" | "buildconflicts" | "#!buildconflicts" => {
                dep_tokens("BuildIgnore", value, &mut ignores)?;
            }
            _ if directive => return Err(unknown_directive(tag)),
            _ => {
                return Err(unsupported(format!(
                    "preinstallimage tag {tag:?} is not modelled; refusing"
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
        validate_image_plan(request, "preinstallimage", &[], IMAGE_REQUEST_FIELDS)?;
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

    fn declared_deps(text: &str) -> Vec<String> {
        let (_dir, request) = request_with(text);
        PreinstallImageBackend::new()
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .collect()
    }

    #[test]
    fn stock_dep_shapes_declare_as_stock_parses_them() {
        // Stock Build::Rpm lowercases the keyword and
        // splits the dependency list on commas and
        // whitespace: a comma list declares the bare
        // names, and a lowercase ignore drops its package
        // instead of being read as a comment.
        assert_eq!(
            declared_deps("Name: base\nBuildRequires: bash, coreutils\n#!buildignore: coreutils\n"),
            ["bash"]
        );
        assert_eq!(
            declared_deps("name: base\nbuildrequires: bash,coreutils, grep,\n"),
            ["bash", "coreutils", "grep"]
        );
        // The stock aliases carry the same packdeps
        // semantics: BuildPrereq and #!BuildRequires add
        // dependencies, BuildConflicts and
        // #!BuildConflicts drop them like #!BuildIgnore.
        assert_eq!(
            declared_deps(
                "Name: base\nBuildPrereq: bash\n#!BuildRequires: coreutils, grep\n\
                 #!BuildConflicts: grep\nBuildConflicts: coreutils\n"
            ),
            ["bash"]
        );
        // Whitespace before the colon and a capability
        // name are stock shapes; the name is the first
        // token of its value.
        assert_eq!(
            declared_deps(
                "Name: base extra\nBuildRequires : pkgconfig(foo), bash\n\
                 #!BuildIgnore : bash\n"
            ),
            ["pkgconfig(foo)"]
        );
        // Stock anchors the keyword: an indented tag line
        // is not a keyword and an indented directive is a
        // comment, so neither declares nor drops.
        assert_eq!(
            declared_deps(
                "Name: base\n  BuildRequires: bash\n #!BuildIgnore: coreutils\n\
                 BuildRequires: coreutils\n  Version: 1\n"
            ),
            ["coreutils"]
        );
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (format!("{RECIPE}Version: 1\n"), "Version"),
            (format!("%if 1\n{RECIPE}%endif\n"), "conditional"),
            (RECIPE.replace("bash coreutils", "bash >= 5"), "constraint"),
            (
                RECIPE.replace("bash coreutils", "bash >= 5, coreutils"),
                "constraint",
            ),
            (
                "Name: base\nBuildRequires: bash\n#!BuildIgnore: bash >= 5\n".into(),
                "constraint",
            ),
            (
                RECIPE.replace("bash coreutils", "(bash or coreutils)"),
                "constraint",
            ),
            (
                RECIPE.replace("bash coreutils", "bash [x86_64]"),
                "constraint",
            ),
            (RECIPE.replace("Name: base\n", ""), "Name"),
            // Unknown #! directives refuse by name: stock
            // acts on AlsoNative/OnlyNative dependency
            // lists, BuildConstraint/BuildTarget, and bare
            // ForceMultiVersion, so silently ignoring one
            // would declare a different recipe. A modelled
            // directive without its colon value is likewise
            // not a modelled shape.
            (format!("{RECIPE}#!AlsoNative: gcc\n"), "AlsoNative"),
            (format!("{RECIPE}#!OnlyNative: make\n"), "OnlyNative"),
            (
                format!("{RECIPE}#!BuildConstraint: kernel\n"),
                "BuildConstraint",
            ),
            (format!("{RECIPE}#!BuildTarget: x86_64\n"), "BuildTarget"),
            (
                format!("{RECIPE}#!ForceMultiVersion\n"),
                "ForceMultiVersion",
            ),
            (format!("{RECIPE}#!BuildIgnore\n"), "BuildIgnore"),
            // Leading ! is the stock conflict packdep form,
            // not a bare name, in either list.
            (
                RECIPE.replace("bash coreutils", "!bash coreutils"),
                "bare name",
            ),
            (
                "Name: base\nBuildRequires: bash\n#!BuildIgnore: !bash\n".into(),
                "bare name",
            ),
            // An indented Name is not a keyword to stock,
            // while an indented conditional still is one.
            ("  Name: base\nBuildRequires: bash\n".into(), "Name"),
            (format!("  %if 1\n{RECIPE}%endif\n"), "conditional"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = PreinstallImageBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The dual-run corpus fixtures stay modelled shapes
        // the backend declares; the harness leg is prep
        // evidence and any claim waits for a clean
        // dual-run report.
        let hello = include_str!(
            "../../../tests/obs-harness/corpus/preinstallimage/\
             buildcrab-hello/_preinstallimage"
        );
        assert_eq!(declared_deps(hello), ["bash", "coreutils"]);
        let extra = include_str!(
            "../../../tests/obs-harness/corpus/preinstallimage/\
             buildcrab-extra/_preinstallimage"
        );
        assert_eq!(declared_deps(extra), ["bash", "coreutils"]);
        let unresolvable = include_str!(
            "../../../tests/obs-harness/corpus/preinstallimage/\
             buildcrab-unresolvable/_preinstallimage"
        );
        assert_eq!(
            declared_deps(unresolvable),
            ["buildcrab-nonexistent-dependency"]
        );
        assert!(PreinstallImageBackend::new().claimed().is_empty());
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
