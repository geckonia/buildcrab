//! Internal baselibs (`--baselibs-internal`), fail-closed.
//!
//! Stock obs-build runs `mkbaselibs` from inside the build root
//! after the build; when the root carries no `mkbaselibs`, the
//! internal form warns and skips. The global baselibs config
//! names no packages, so generation produces packages only when
//! a `baselibs.conf` beside the recipe names a package the spec
//! builds. That generation is not honoured yet: a naming
//! `baselibs.conf` refuses at init naming the file and package,
//! instead of silently building without the baselibs packages.
//! Without a naming config the stock run creates nothing, so
//! the request is accepted as the no-op it is.

use std::path::Path;

use buildcrab_core::backend::BackendError;

use super::spec::{SpecSummary, parse_spec};

/// Refuse an internal-baselibs request whose `baselibs.conf`
/// beside the recipe names a package the summary builds.
/// `sources` is the host source tree and `recipe` the
/// source-tree-relative recipe path.
pub fn validate_baselibs_internal(
    sources: &Path,
    recipe: &Path,
    summary: &SpecSummary,
) -> Result<(), BackendError> {
    let Some(named) = named_packages(sources, recipe)? else {
        return Ok(());
    };
    if named.is_empty() {
        return Ok(());
    }
    // A macro-bearing package name cannot be compared with the
    // literal names the config carries; the overlap is
    // unverifiable, so it refuses instead of assuming none.
    if summary.package_names().any(|name| name.contains('%')) {
        return Err(BackendError::Unsupported(format!(
            "baselibs.conf names {} and the spec package names carry macros; \
             baselibs generation cannot be verified as a no-op and is not \
             supported; refusing",
            named.join(", ")
        )));
    }
    let overlap: Vec<&str> = summary
        .package_names()
        .filter(|name| named.iter().any(|named| named == name))
        .collect();
    if overlap.is_empty() {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "baselibs.conf names {}; baselibs generation is not supported; refusing",
        overlap.join(", ")
    )))
}

/// [`validate_baselibs_internal`] for callers that have not
/// parsed the spec yet: the spec is read only when a
/// `baselibs.conf` beside the recipe names packages.
pub fn validate_baselibs_internal_recipe(
    sources: &Path,
    recipe: &Path,
) -> Result<(), BackendError> {
    let Some(named) = named_packages(sources, recipe)? else {
        return Ok(());
    };
    if named.is_empty() {
        return Ok(());
    }
    let path = sources.join(recipe);
    // An unreadable or unparsable spec cannot prove the named
    // packages are not built; the overlap is unverifiable and
    // refuses naming the config, like macro package names.
    let unverifiable = |detail: String| {
        BackendError::Unsupported(format!(
            "baselibs.conf names {} and the spec cannot be verified against it ({detail});              baselibs generation is not supported; refusing",
            named.join(", ")
        ))
    };
    let source = std::fs::read_to_string(&path).map_err(|error| unverifiable(error.to_string()))?;
    let summary = parse_spec(&source).map_err(|error| unverifiable(error.to_string()))?;
    validate_baselibs_internal(sources, recipe, &summary)
}

/// Package names a `baselibs.conf` beside the recipe names, or
/// `None` when no such file sits beside it. The name forms are
/// the ones `mkbaselibs` itself collects: a bare package name
/// on a line, or a line ending in `package <name>` (arch and
/// targettype prefixes included). A config that exists but is
/// not a readable regular UTF-8 file refuses naming it.
fn named_packages(sources: &Path, recipe: &Path) -> Result<Option<Vec<String>>, BackendError> {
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
    let mut named: Vec<String> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let name = if is_package_name(line) {
            Some(line)
        } else {
            line.rsplit_once(char::is_whitespace)
                .filter(|(head, name)| {
                    is_package_name(name)
                        && head
                            .split_whitespace()
                            .last()
                            .is_some_and(|word| word == "package")
                })
                .map(|(_, name)| name)
        };
        if let Some(name) = name
            && !named.iter().any(|seen| seen == name)
        {
            named.push(name.to_owned());
        }
    }
    Ok(Some(named))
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
            Some("other\npackage other-devel\narch x86_64 package other-libs\n"),
        ] {
            let (dir, summary) = fixture(SPEC, conf);
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary)
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
            validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec"))
                .unwrap_or_else(|error| panic!("{conf:?}: {error}"));
        }
    }

    #[test]
    fn naming_conf_refuses_naming_the_package() {
        for conf in [
            "demo\n",
            "package demo-devel\n",
            "arch i586 package demo\n",
            "targettype 32bit package demo-devel\n",
            "  demo  \n",
            "package  demo\n",
            "arch x86_64  package\tdemo-devel\n",
        ] {
            let (dir, summary) = fixture(SPEC, Some(conf));
            let error = validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary)
                .unwrap_err();
            assert!(
                error.to_string().contains("baselibs.conf"),
                "{conf:?}: {error}"
            );
            assert!(
                validate_baselibs_internal_recipe(dir.path(), Path::new("demo.spec")).is_err(),
                "{conf:?}"
            );
        }
    }

    #[test]
    fn macro_package_names_refuse_as_unverifiable() {
        let spec = "Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n";
        let (dir, summary) = fixture(spec, Some("demo\n"));
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary).unwrap_err();
        assert!(error.to_string().contains("macros"), "{error}");
    }

    #[test]
    fn unreadable_conf_refuses() {
        let (dir, summary) = fixture(SPEC, None);
        std::fs::create_dir(dir.path().join("baselibs.conf")).unwrap();
        let error =
            validate_baselibs_internal(dir.path(), Path::new("demo.spec"), &summary).unwrap_err();
        assert!(error.to_string().contains("baselibs.conf"), "{error}");
    }
}
