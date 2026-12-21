//! Internal baselibs (`--baselibs-internal`), fail-closed.
//!
//! Stock obs-build runs `mkbaselibs` from inside the build root
//! after the build; when the root carries no `mkbaselibs`, the
//! internal form warns and skips. Generation produces packages
//! only for a built package a `baselibs.conf` beside the recipe
//! names (its `-debuginfo`/`-debugsource` variants included),
//! and only when the package's architecture has a baselibs
//! target: the global config maps a fixed set of source
//! architectures to targets, and the local config can add
//! targets of its own. A naming line can be narrowed by
//! `arch`, `targettype`, and `targetarch` prefixes, in that
//! order, exactly as `mkbaselibs` strips them. That generation
//! is not honoured yet: a naming config that would produce
//! packages refuses at init naming the file and package,
//! instead of silently building without the baselibs packages.
//! Where stock generation creates nothing — no naming config,
//! or no target for the architecture — the request is accepted
//! as the no-op it is.

use std::path::Path;

use buildcrab_core::backend::BackendError;

use super::spec::{SpecSummary, parse_spec};

/// Baselibs targets the stock global config declares, as
/// `(source arch, target arch, target type)`, unioned over the
/// shipped global config versions so an architecture any of
/// them maps is treated as generation-triggering.
const GLOBAL_TARGETS: &[(&str, &str, &str)] = &[
    ("i586", "x86_64", "32bit"),
    ("i686", "x86_64", "32bit"),
    ("s390", "s390x", "32bit"),
    ("ppc", "ppc64", "32bit"),
    ("ppc64", "ppc", "64bit"),
    ("x86_64_v2", "x86_64", "x86-64-v2"),
    ("x86_64_v3", "x86_64", "x86-64-v3"),
    ("x86_64_v4", "x86_64", "x86-64-v4"),
    ("sparc", "sparc64", "32bit"),
    ("sparcv8", "sparc64", "32bit"),
    ("sparcv9", "sparc64", "32bit"),
    ("sparcv9v", "sparc64v", "32bit"),
    ("sparc64", "sparcv9", "64bit"),
    ("sparc64v", "sparcv9v", "64bit"),
    ("aarch64", "aarch64_ilp32", "64bit"),
    ("aarch64_ilp32", "aarch64", "32bit"),
];

/// One package a `baselibs.conf` names, with the prefixes that
/// narrow when the naming applies.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Named {
    name: String,
    arch: Option<String>,
    targettype: Option<String>,
    targetarch: Option<String>,
}

/// The parsed `baselibs.conf` beside the recipe: named
/// packages and locally declared targets, as
/// `(source arch, target arch, target type)` with `None` for a
/// bare `targets` line that applies to every architecture.
#[derive(Debug, Default)]
struct BaselibsConf {
    named: Vec<Named>,
    targets: Vec<(Option<String>, String, String)>,
}

impl BaselibsConf {
    /// Targets generation would use for a package built for
    /// `arch`: the global mapping plus local declarations.
    fn targets_for(&self, arch: &str) -> Vec<(&str, &str)> {
        let mut targets: Vec<(&str, &str)> = GLOBAL_TARGETS
            .iter()
            .filter(|(source, _, _)| *source == arch)
            .map(|(_, targetarch, targettype)| (*targetarch, *targettype))
            .collect();
        for (source, targetarch, targettype) in &self.targets {
            if source.as_deref().is_none_or(|source| source == arch) {
                targets.push((targetarch, targettype));
            }
        }
        targets
    }

    /// Named packages whose naming applies to a package built
    /// for `arch`: a target exists for the architecture and
    /// every prefix on the line matches one of its targets.
    fn naming_for(&self, arch: &str) -> Vec<&Named> {
        let targets = self.targets_for(arch);
        if targets.is_empty() {
            return Vec::new();
        }
        self.named
            .iter()
            .filter(|named| {
                named.arch.as_deref().is_none_or(|prefix| prefix == arch)
                    && targets.iter().any(|(target, kind)| {
                        named
                            .targettype
                            .as_deref()
                            .is_none_or(|prefix| prefix == *kind)
                            && named
                                .targetarch
                                .as_deref()
                                .is_none_or(|prefix| prefix == *target)
                    })
            })
            .collect()
    }
}

/// Refuse an internal-baselibs request whose `baselibs.conf`
/// beside the recipe names a package the summary builds for
/// `arch`, where generation would produce baselibs packages.
/// `sources` is the host source tree and `recipe` the
/// source-tree-relative recipe path.
pub fn validate_baselibs_internal(
    sources: &Path,
    recipe: &Path,
    summary: &SpecSummary,
    arch: &str,
) -> Result<(), BackendError> {
    let Some(conf) = read_conf(sources, recipe)? else {
        return Ok(());
    };
    // A macro-bearing package name cannot be compared with the
    // literal names the config carries; when a naming line
    // applies to this architecture the overlap is unverifiable,
    // so it refuses instead of assuming none.
    let packages = package_arches(summary, arch);
    let naming: Vec<&Named> = packages
        .iter()
        .flat_map(|(_, package_arch)| conf.naming_for(package_arch))
        .collect();
    if naming.is_empty() {
        return Ok(());
    }
    if summary.package_names().any(|name| name.contains('%')) {
        return Err(BackendError::Unsupported(format!(
            "baselibs.conf names {} and the spec package names carry macros; \
             baselibs generation cannot be verified as a no-op and is not \
             supported; refusing",
            naming
                .iter()
                .map(|named| named.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    // Each built package carries its generated debuginfo and
    // debugsource variants; naming one of those triggers
    // generation for that variant exactly as naming the package
    // itself does. Naming is judged per package architecture:
    // a package built `noarch` triggers generation when the
    // config declares a target for noarch, whatever the
    // requested architecture is.
    let mut overlap: Vec<String> = Vec::new();
    for (package, package_arch) in &packages {
        let naming = conf.naming_for(package_arch);
        for named in naming {
            let generated = format!("{package}-debuginfo");
            let debugsource = format!("{package}-debugsource");
            if (named.name == *package || named.name == generated || named.name == debugsource)
                && !overlap.contains(&named.name)
            {
                overlap.push(named.name.clone());
            }
        }
    }
    if overlap.is_empty() {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "baselibs.conf names {}; baselibs generation is not supported; refusing",
        overlap.join(", ")
    )))
}

/// Built packages with the architecture each builds for: the
/// first literal `BuildArch:` entry naming the request arch or
/// `noarch`, else the request arch. A macro `BuildArch:` entry
/// before such a match keeps the request arch, so generation
/// is judged against the architecture that can trigger it.
fn package_arches<'a>(summary: &'a SpecSummary, arch: &str) -> Vec<(&'a str, String)> {
    let resolve = |build_arch: &[String], fallback: &str| -> String {
        for value in build_arch {
            if value == arch || value == "noarch" {
                return value.clone();
            }
            if value.contains('%') {
                return arch.to_owned();
            }
        }
        fallback.to_owned()
    };
    let main_arch = resolve(&summary.build_arch, arch);
    let mut packages = vec![(summary.name.as_str(), main_arch.clone())];
    for package in &summary.packages {
        let package_arch = if package.build_arch.is_empty() {
            main_arch.clone()
        } else {
            resolve(&package.build_arch, &main_arch)
        };
        packages.push((package.name.as_str(), package_arch));
    }
    packages
}

/// [`validate_baselibs_internal`] for callers that have not
/// parsed the spec yet: the spec is read only when a
/// `baselibs.conf` beside the recipe names packages for an
/// architecture a built package can carry. That is the
/// requested `arch` or `noarch` (`BuildArch:` can move a
/// package to noarch under any request, see
/// [`package_arches`]); judging the requested architecture
/// alone would let init accept a request planning then
/// refuses, after the root has been adopted.
pub fn validate_baselibs_internal_recipe(
    sources: &Path,
    recipe: &Path,
    arch: &str,
) -> Result<(), BackendError> {
    let Some(conf) = read_conf(sources, recipe)? else {
        return Ok(());
    };
    let mut naming = conf.naming_for(arch);
    if arch != "noarch" {
        for named in conf.naming_for("noarch") {
            if !naming.contains(&named) {
                naming.push(named);
            }
        }
    }
    if naming.is_empty() {
        return Ok(());
    }
    let path = sources.join(recipe);
    // An unreadable or unparsable spec cannot prove the named
    // packages are not built; the overlap is unverifiable and
    // refuses naming the config, like macro package names.
    let unverifiable = |detail: String| {
        BackendError::Unsupported(format!(
            "baselibs.conf names {} and the spec cannot be verified against it ({detail}); \
             baselibs generation is not supported; refusing",
            naming
                .iter()
                .map(|named| named.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    };
    let source = std::fs::read_to_string(&path).map_err(|error| unverifiable(error.to_string()))?;
    let summary = parse_spec(&source).map_err(|error| unverifiable(error.to_string()))?;
    validate_baselibs_internal(sources, recipe, &summary, arch)
}

/// The `baselibs.conf` beside the recipe, or `None` when no
/// such file sits beside it. The name forms are the ones
/// `mkbaselibs` itself acts on: a bare package name on a line,
/// or `package <name>` behind `arch`, `targettype`, and
/// `targetarch` prefixes in that order. A config that exists
/// but is not a readable regular UTF-8 file refuses naming it.
fn read_conf(sources: &Path, recipe: &Path) -> Result<Option<BaselibsConf>, BackendError> {
    let dir = match recipe.parent() {
        Some(parent) => sources.join(parent),
        None => sources.to_owned(),
    };
    let conf = dir.join("baselibs.conf");
    match std::fs::symlink_metadata(&conf) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(BackendError::Unsupported(
                "baselibs.conf beside the recipe is not a regular file; refusing".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(BackendError::Unsupported(format!(
                "cannot stat baselibs.conf beside the recipe: {error}; refusing"
            )));
        }
    }
    let text = std::fs::read_to_string(&conf).map_err(|error| {
        BackendError::Unsupported(format!(
            "cannot read baselibs.conf beside the recipe as UTF-8 text: {error}; refusing"
        ))
    })?;
    Ok(Some(parse_conf(&text)))
}

fn parse_conf(text: &str) -> BaselibsConf {
    let mut conf = BaselibsConf::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if is_package_name(line) {
            conf.named.push(Named {
                name: line.to_owned(),
                arch: None,
                targettype: None,
                targetarch: None,
            });
            continue;
        }
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        // Local target declarations: `arch <arch> targets
        // <targetarch>[:<targettype>] ...`, or a bare `targets`
        // line applying to every architecture.
        let targets_at = if tokens.first() == Some(&"targets") {
            Some((None, 1))
        } else if tokens.len() > 2 && tokens[0] == "arch" && tokens[2] == "targets" {
            Some((Some(tokens[1].to_owned()), 3))
        } else {
            None
        };
        if let Some((source, start)) = targets_at {
            for target in &tokens[start..] {
                let (targetarch, targettype) = match target.split_once(':') {
                    Some((targetarch, targettype)) => (targetarch, targettype),
                    None => (*target, ""),
                };
                conf.targets
                    .push((source.clone(), targetarch.to_owned(), targettype.to_owned()));
            }
            continue;
        }
        // Naming lines: prefixes in the order mkbaselibs strips
        // them, then `package <name>` as the final two tokens.
        let mut named = Named {
            name: String::new(),
            arch: None,
            targettype: None,
            targetarch: None,
        };
        for (keyword, slot) in [
            ("arch", &mut named.arch),
            ("targettype", &mut named.targettype),
            ("targetarch", &mut named.targetarch),
        ] {
            if tokens.len() > 2 && tokens[0] == keyword {
                *slot = Some(tokens[1].to_owned());
                tokens.drain(..2);
            }
        }
        if tokens.len() == 2 && tokens[0] == "package" && is_package_name(tokens[1]) {
            named.name = tokens[1].to_owned();
            if !conf.named.contains(&named) {
                conf.named.push(named);
            }
        }
    }
    conf
}

/// The package-name charset `mkbaselibs` collects names in.
fn is_package_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(spec: &str, conf: Option<&str>) -> (Fixture, SpecSummary) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-baselibs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("demo.spec"), spec).unwrap();
        if let Some(conf) = conf {
            std::fs::write(dir.join("baselibs.conf"), conf).unwrap();
        }
        (Fixture(dir), parse_spec(spec).unwrap())
    }

    const SPEC: &str = "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\n";

    #[test]
    fn no_conf_and_unnaming_conf_are_noops() {
        for conf in [
            None,
            Some(""),
            Some("# no packages named\n"),
            Some("targettype 32bit extension 32\n+.*/lib64/.*\\.so$\n"),
            Some("package /demo.*/\n"),
            Some("other\npackage other-devel\narch i586 package other-libs\n"),
            // A prefix mkbaselibs does not strip never names.
            Some("foo package demo\n"),
            Some("targettype 32bit arch i586 package demo\n"),
        ] {
            let (dir, summary) = fixture(SPEC, conf);
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586")
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn naming_conf_refuses_naming_the_package() {
        for conf in [
            "demo\n",
            "package demo-devel\n",
            "package demo-debuginfo\n",
            "package demo-devel-debuginfo\n",
            "package demo-debugsource\n",
            "arch i586 package demo\n",
            "targettype 32bit package demo-devel\n",
            "targetarch x86_64 package demo\n",
            "arch i586 targettype 32bit targetarch x86_64 package demo\n",
            "  demo  \n",
            "package  demo\n",
            "arch i586  package\tdemo-devel\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error =
                validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                    .unwrap_err();
            assert!(
                error.to_string().contains("baselibs.conf"),
                "{conf:?}: {error}"
            );
            assert!(
                validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "i586")
                    .is_err(),
                "{conf:?}"
            );
        }
    }

    #[test]
    fn naming_without_a_target_for_the_arch_is_a_noop() {
        // x86_64 and noarch have no global baselibs target, and
        // a prefix naming another arch, target type, or target
        // arch does not apply to an i586 build: stock generation
        // creates nothing for any of these.
        for (arch, conf) in [
            ("x86_64", "demo\n"),
            ("x86_64", "package demo-debuginfo\n"),
            ("noarch", "demo\n"),
            ("aarch64_ilp32", "arch i586 package demo\n"),
            ("i586", "arch ppc package demo\n"),
            ("i586", "targettype 64bit package demo\n"),
            ("i586", "targetarch ppc64 package demo\n"),
            ("x86_64", "arch i586 targets x86_64:32bit\ndemo\n"),
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, arch)
                .unwrap_or_else(|error| panic!("{arch} {conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), arch)
                .unwrap_or_else(|error| panic!("{arch} {conf:?}: {error}"));
        }
        // A local targets declaration for the architecture makes
        // the same naming line generation-triggering again.
        let (dir, summary) = fixture(SPEC, Some("arch x86_64 targets x86_64:x86-64-v3\ndemo\n"));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        // A noarch package with no local target declared for
        // noarch has no target even on a source arch.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586").unwrap();
    }

    #[test]
    fn macro_package_names_refuse_as_unverifiable() {
        let spec = "Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(error.to_string().contains("macros"), "{error}");
        // Without a target for the architecture there is nothing
        // to verify, macro names notwithstanding.
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64").unwrap();
    }

    #[test]
    fn prefixes_must_match_one_target() {
        // i586 targets x86_64:32bit globally; a local target adds
        // ppc:64bit. A line narrowed to targettype 64bit and
        // targetarch x86_64 matches no single target.
        let (dir, summary) = fixture(
            SPEC,
            Some(
                "arch i586 targets ppc:64bit\n                 targettype 64bit targetarch x86_64 package demo\n",
            ),
        );
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586").unwrap();
        let (dir, summary) = fixture(
            SPEC,
            Some(
                "arch i586 targets ppc:64bit\n                 targettype 64bit targetarch ppc package demo\n",
            ),
        );
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .is_err()
        );
    }

    #[test]
    fn recipe_check_follows_buildarch_before_the_noop_shortcut() {
        // The recipe-level check runs at init, before the root
        // is adopted; the summary-level check runs at planning.
        // They must agree: a package built `noarch` under an
        // x86_64 request still triggers generation when the
        // config declares a target for noarch and names it, so
        // the init shortcut must not judge the requested
        // architecture alone.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let conf = "arch noarch targets i586:32bit\ndemo\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64")
                .is_err()
        );
        // The same through a subpackage built noarch.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\n\n%package devel\nBuildArch: noarch\n";
        let conf = "arch noarch targets i586:32bit\npackage demo-devel\n";
        let (dir, summary) = fixture(spec, Some(conf));
        assert!(
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64")
                .is_err()
        );
        assert!(
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64")
                .is_err()
        );
        // Agreement the other way: the target is declared for
        // the requested architecture only and the package
        // builds noarch, so generation creates nothing and
        // both checks accept.
        let spec = "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n";
        let conf = "arch x86_64 targets i586:32bit\ndemo\n";
        let (dir, summary) = fixture(spec, Some(conf));
        validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "x86_64").unwrap();
        validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"), "x86_64").unwrap();
    }

    #[test]
    fn unreadable_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::create_dir(dir.path().join("baselibs.conf")).unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary, "i586")
                .unwrap_err();
        assert!(error.to_string().contains("baselibs.conf"), "{error}");
    }
}
