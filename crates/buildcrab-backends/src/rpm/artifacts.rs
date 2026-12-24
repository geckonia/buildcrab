//! Expected artifacts and artifact discovery.
//!
//! `rpmbuild` writes binary packages to `RPMS/<arch>/` and the
//! source package to `SRPMS/` under `_topdir`; modelled
//! baselibs generation writes its packages beside them.
//! Expected file names derive from the spec summary only when
//! name, version, and release are literal; macro-bearing
//! values fail closed as [`BackendError::Unsupported`] instead
//! of being pattern-matched against guesses — expansion is
//! `rpmbuild`'s job, and the engine reconciles against what
//! it actually wrote.

use std::path::{Path, PathBuf};

use buildcrab_core::backend::BackendError;
use buildcrab_core::contract::BuildRequest;

use crate::rpm::baselibs::{
    BaselibsPackage, baselibs_generation_for_request, refuse_generated_without_binary_stage,
};
use crate::rpm::config::RpmConfig;
use crate::rpm::plan::TopdirLayout;
use crate::rpm::spec::SpecSummary;

/// Parsed `name-version-release.arch.rpm` file name. The epoch is
/// not part of the file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmFileName {
    pub name: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// `.src.rpm` or `.nosrc.rpm`.
    pub source: bool,
}

pub fn parse_rpm_file_name(file_name: &str) -> Result<RpmFileName, BackendError> {
    let invalid = || BackendError::InvalidRecipe("not an rpm file name".into());
    // A produced file name is literal; macros belong to the spec.
    if file_name.contains('%') {
        return Err(invalid());
    }
    let stem = file_name.strip_suffix(".rpm").ok_or_else(invalid)?;
    let (nvr, arch) = stem.rsplit_once('.').ok_or_else(invalid)?;
    let (nv, release) = nvr.rsplit_once('-').ok_or_else(invalid)?;
    let (name, version) = nv.rsplit_once('-').ok_or_else(invalid)?;
    // The components carry the same scalar grammar declaration
    // applies, so a name rpmbuild cannot produce does not parse:
    // no slash or leading punctuation in the package name, no
    // epoch colon in the version, no space in the architecture.
    crate::rpm::spec::validate_literal_scalar(
        "package name",
        name,
        crate::rpm::spec::package_name_grammar(),
    )
    .map_err(|_| invalid())?;
    crate::rpm::spec::validate_literal_scalar(
        "version",
        version,
        crate::rpm::spec::version_release_grammar(),
    )
    .map_err(|_| invalid())?;
    crate::rpm::spec::validate_literal_scalar(
        "release",
        release,
        crate::rpm::spec::version_release_grammar(),
    )
    .map_err(|_| invalid())?;
    if arch.is_empty()
        || !arch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        || !arch.starts_with(|c: char| c.is_ascii_alphanumeric())
    {
        return Err(invalid());
    }
    Ok(RpmFileName {
        name: name.to_owned(),
        version: version.to_owned(),
        release: release.to_owned(),
        arch: arch.to_owned(),
        source: matches!(arch, "src" | "nosrc"),
    })
}

/// Kind of one package artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    Binary,
    Source,
    DebugInfo,
    DebugSource,
}

impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ArtifactKind::Binary => "binary",
            ArtifactKind::Source => "source",
            ArtifactKind::DebugInfo => "debuginfo",
            ArtifactKind::DebugSource => "debugsource",
        }
    }
}

fn classify(file_name: &RpmFileName) -> ArtifactKind {
    if file_name.source {
        ArtifactKind::Source
    } else if file_name.name.ends_with("-debuginfo") {
        ArtifactKind::DebugInfo
    } else if file_name.name.ends_with("-debugsource") {
        ArtifactKind::DebugSource
    } else {
        ArtifactKind::Binary
    }
}

/// One artifact the build is expected to produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedArtifact {
    pub package: String,
    pub kind: ArtifactKind,
    pub arch: String,
    pub directory: PathBuf,
    pub file_name: String,
}

impl ExpectedArtifact {
    pub fn path(&self) -> PathBuf {
        self.directory.join(&self.file_name)
    }
}

fn literal<'a>(what: &str, value: &'a str) -> Result<&'a str, BackendError> {
    if value.contains('%') {
        Err(BackendError::Unsupported(format!(
            "{what} carries macros; expected artifact names cannot be derived without expansion"
        )))
    } else {
        Ok(value)
    }
}

/// Architecture a package builds for: the first literal
/// `BuildArch:` entry naming the request arch or `noarch`. A
/// macro entry before that match, or a list with no match, fails
/// closed instead of guessing. No list inherits: the main
/// package inherits the request arch, a subpackage the main
/// package's architecture.
///
/// A conditional entry is a possibility beside the inherited
/// architecture, not the architecture: the active branch
/// resolves its list against the request (first entry naming
/// the request arch or `noarch`), the inactive branch keeps
/// the inherited architecture, and the prediction is unique
/// only when both agree. Comparing against the request arch
/// alone misses a subpackage inheriting `noarch` from the main
/// package under a conditional request-arch entry, which
/// rpmspec reports as `noarch`. A conditional macro entry can
/// expand to any architecture, and a conditional package with
/// no `BuildArch:` may not exist at all; both refuse.
fn package_arch(
    build_arch: &[String],
    conditional: bool,
    request_arch: &str,
    inherited_arch: &str,
) -> Result<String, BackendError> {
    if conditional {
        if build_arch.is_empty() || build_arch.iter().any(|arch| arch.contains('%')) {
            return Err(BackendError::Unsupported(
                "package BuildArch is conditional; the architecture cannot be verified without evaluating the conditional"
                    .into(),
            ));
        }
        let active = build_arch
            .iter()
            .find(|arch| arch.as_str() == request_arch || arch.as_str() == "noarch");
        return match active {
            Some(arch) if arch == inherited_arch => Ok(inherited_arch.to_owned()),
            _ => Err(BackendError::Unsupported(
                "package BuildArch is conditional; the architecture cannot be verified without evaluating the conditional"
                    .into(),
            )),
        };
    }
    for arch in build_arch {
        if arch == request_arch || arch == "noarch" {
            return Ok(arch.clone());
        }
        if arch.contains('%') {
            return Err(BackendError::Unsupported(
                "package BuildArch carries macros; the architecture cannot be verified without expansion"
                    .into(),
            ));
        }
    }
    if build_arch.is_empty() {
        Ok(inherited_arch.to_owned())
    } else {
        Err(BackendError::Unsupported(
            "package BuildArch does not include the target architecture".into(),
        ))
    }
}

/// Artifacts the configured stage produces for a parsed spec,
/// generated baselibs packages included: the one output
/// derivation planning, declaration, and discovery share, so
/// a generated RPM is expected wherever it is produced and
/// missing wherever it is absent.
pub fn expected_artifacts(
    config: &RpmConfig,
    request: &BuildRequest,
    summary: &SpecSummary,
) -> Result<Vec<ExpectedArtifact>, BackendError> {
    let generated = baselibs_generation_for_request(request, summary)?.packages;
    expected_artifacts_with_baselibs(config, request, summary, &generated)
}

/// [`expected_artifacts`] with the generated baselibs
/// packages already derived, for callers that derived them
/// once for several consumers.
pub(crate) fn expected_artifacts_with_baselibs(
    config: &RpmConfig,
    request: &BuildRequest,
    summary: &SpecSummary,
    generated: &[BaselibsPackage],
) -> Result<Vec<ExpectedArtifact>, BackendError> {
    crate::rpm::validate_declaration(request, summary)?;
    let layout = TopdirLayout::from_config(config);
    let stage = config.effective_stage();
    refuse_generated_without_binary_stage(generated, stage.produces_binary())?;
    // A stage that produces no packages expects no artifacts,
    // whatever the identity values carry; the literal requirement
    // belongs only to stages producing binary or source packages.
    if !stage.produces_binary() && !stage.produces_source() {
        return Ok(Vec::new());
    }
    let version = literal("version", &summary.version)?;
    let release = literal("release", &summary.release)?;
    let mut expected = Vec::new();
    if stage.produces_binary() {
        if summary.include_present {
            return Err(BackendError::Unsupported(
                "spec carries %include; included package and BuildArch \
                 declarations cannot be verified for expected artifacts"
                    .into(),
            ));
        }
        let main_arch = package_arch(
            &summary.build_arch,
            summary.build_arch_conditional,
            request.arch(),
            request.arch(),
        )?;
        let mut packages = vec![(summary.name.as_str(), main_arch.clone())];
        for package in &summary.packages {
            if package.conditional {
                return Err(BackendError::Unsupported(
                    "package is conditional; the expected artifacts cannot be verified without evaluating the conditional"
                        .into(),
                ));
            }
            let arch = package_arch(
                &package.build_arch,
                package.build_arch_conditional,
                request.arch(),
                &main_arch,
            )?;
            packages.push((package.name.as_str(), arch));
        }
        for (package, arch) in packages {
            let package = literal("package name", package)?;
            expected.push(ExpectedArtifact {
                package: package.to_owned(),
                kind: ArtifactKind::Binary,
                directory: layout.rpms_for_arch(&arch)?,
                file_name: format!("{package}-{version}-{release}.{arch}.rpm"),
                arch,
            });
        }
    }
    if stage.produces_source() {
        let package = literal("package name", &summary.name)?;
        // Excluded sources or patches make the source package a
        // `.nosrc.rpm`.
        let arch = if summary.excluded_sources.is_empty() && summary.excluded_patches.is_empty() {
            "src"
        } else {
            "nosrc"
        };
        expected.push(ExpectedArtifact {
            package: package.to_owned(),
            kind: ArtifactKind::Source,
            directory: layout.srpms.clone(),
            file_name: format!("{package}-{version}-{release}.{arch}.rpm"),
            arch: arch.to_owned(),
        });
    }
    for package in generated {
        expected.push(ExpectedArtifact {
            package: package.generated.clone(),
            kind: ArtifactKind::Binary,
            directory: layout.rpms_for_arch(&package.target_arch)?,
            file_name: format!(
                "{}-{version}-{release}.{}.rpm",
                package.generated, package.target_arch
            ),
            arch: package.target_arch.clone(),
        });
    }
    Ok(expected)
}

/// One package file found under the topdir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundArtifact {
    pub path: PathBuf,
    pub file_name: Option<RpmFileName>,
    pub kind: Option<ArtifactKind>,
}

/// Expected artifacts compared with what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactReport {
    pub found: Vec<FoundArtifact>,
    pub missing: Vec<ExpectedArtifact>,
    /// Found files matching no expectation. Debuginfo and
    /// debugsource packages of an expected package are optional;
    /// stale or foreign ones are unexpected.
    pub unexpected: Vec<FoundArtifact>,
    /// Paths whose file name duplicates an earlier found file.
    pub duplicates: Vec<PathBuf>,
}

impl ArtifactReport {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.unexpected.is_empty() && self.duplicates.is_empty()
    }
}

/// Compare expected artifacts with the files present. Matching is
/// by exact expected path, so a package in the wrong
/// architecture directory is unexpected, not found.
pub fn discover_artifacts(
    config: &RpmConfig,
    request: &BuildRequest,
    summary: &SpecSummary,
    present: &[PathBuf],
) -> Result<ArtifactReport, BackendError> {
    let expected = expected_artifacts(config, request, summary)?;
    let mut found = Vec::new();
    let mut duplicates = Vec::new();
    for path in present {
        if found.iter().any(|f: &FoundArtifact| &f.path == path) {
            duplicates.push(path.clone());
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| parse_rpm_file_name(name).ok());
        let kind = file_name.as_ref().map(classify);
        found.push(FoundArtifact {
            path: path.clone(),
            file_name,
            kind,
        });
    }
    let missing: Vec<ExpectedArtifact> = expected
        .iter()
        .filter(|artifact| !found.iter().any(|f| f.path == artifact.path()))
        .cloned()
        .collect();
    let unexpected: Vec<FoundArtifact> = found
        .iter()
        .filter(|f| {
            if expected.iter().any(|artifact| artifact.path() == f.path) {
                return false;
            }
            // Optional debug packages of an expected binary.
            !matches!(
                f.kind,
                Some(ArtifactKind::DebugInfo | ArtifactKind::DebugSource)
            ) || !f.file_name.as_ref().is_some_and(|parsed| {
                expected.iter().any(|artifact| {
                    artifact.kind == ArtifactKind::Binary
                        && artifact.arch == parsed.arch
                        && artifact.directory == f.path.parent().unwrap_or(Path::new(""))
                        && (parsed.name == format!("{}-debuginfo", artifact.package)
                            || parsed.name == format!("{}-debugsource", artifact.package))
                        && f.file_name.as_ref().is_some_and(|p| {
                            p.version == summary.version && p.release == summary.release
                        })
                })
            })
        })
        .cloned()
        .collect();
    Ok(ArtifactReport {
        found,
        missing,
        unexpected,
        duplicates,
    })
}

/// List `.rpm` files under the layout's `RPMS/` and `SRPMS/`
/// directories. Missing directories list as empty.
pub fn scan_artifacts(layout: &TopdirLayout) -> Result<Vec<PathBuf>, BackendError> {
    let mut paths = Vec::new();
    fn scan(directory: &Path, paths: &mut Vec<PathBuf>) -> Result<(), BackendError> {
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(BackendError::InvalidRecipe(format!(
                    "cannot list artifact directory: {error}"
                )));
            }
        };
        for entry in entries {
            let entry = entry.map_err(|error| {
                BackendError::InvalidRecipe(format!("cannot list artifact directory: {error}"))
            })?;
            let path = entry.path();
            if path.is_dir() {
                scan(&path, paths)?;
            } else if path.extension().is_some_and(|ext| ext == "rpm") {
                paths.push(path);
            }
        }
        Ok(())
    }
    scan(&layout.rpms, &mut paths)?;
    scan(&layout.srpms, &mut paths)?;
    paths.sort();
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpm::spec::parse_spec;

    fn request() -> BuildRequest {
        BuildRequest::new(
            None,
            "demo.spec",
            "sources",
            "x86_64",
            buildcrab_core::contract::DistroConfig::new("example").unwrap(),
            buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn expected_and_discovery() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1.2\nRelease: 3\nSource0: demo.tar.gz\nNoSource: 0\n\n%package devel\n",
        )
        .unwrap();
        let config = RpmConfig::default();
        let expected = expected_artifacts(&config, &request(), &summary).unwrap();
        let names: Vec<&str> = expected.iter().map(|a| a.file_name.as_str()).collect();
        assert_eq!(
            names,
            [
                "demo-1.2-3.x86_64.rpm",
                "demo-devel-1.2-3.x86_64.rpm",
                "demo-1.2-3.nosrc.rpm"
            ]
        );
        let present: Vec<PathBuf> = expected.iter().map(|a| a.path()).collect();
        let report = discover_artifacts(&config, &request(), &summary, &present).unwrap();
        assert!(report.is_complete(), "{report:?}");

        let mut present = present;
        present.pop();
        present.push(PathBuf::from("topdir/RPMS/x86_64/foreign-1-1.x86_64.rpm"));
        let report = discover_artifacts(&config, &request(), &summary, &present).unwrap();
        assert_eq!(report.missing.len(), 1);
        assert_eq!(report.unexpected.len(), 1);
        assert!(!report.is_complete());
    }

    #[test]
    fn baselibs_generated_rpm_is_expected_and_discovered() {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-artifacts-baselibs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("baselibs.conf"), "targettype 32bit demo\n").unwrap();
        let summary = parse_spec("Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        let request = request()
            .with_sources(dir.clone())
            .unwrap()
            .with_arch("i586")
            .unwrap()
            .with_baselibs_internal(true);
        let config = RpmConfig::default();
        let expected = expected_artifacts(&config, &request, &summary).unwrap();
        let names: Vec<&str> = expected.iter().map(|a| a.file_name.as_str()).collect();
        assert_eq!(
            names,
            [
                "demo-1-1.i586.rpm",
                "demo-1-1.src.rpm",
                "demo-32bit-1-1.x86_64.rpm"
            ]
        );
        let present: Vec<PathBuf> = expected.iter().map(|a| a.path()).collect();
        let report = discover_artifacts(&config, &request, &summary, &present).unwrap();
        assert!(report.is_complete(), "{report:?}");
        // Without the generated RPM the build is incomplete,
        // naming it missing rather than complete.
        let report =
            discover_artifacts(&config, &request, &summary, &present[..present.len() - 1]).unwrap();
        assert!(!report.is_complete(), "{report:?}");
        assert_eq!(report.missing.len(), 1);
        assert_eq!(report.missing[0].file_name, "demo-32bit-1-1.x86_64.rpm");
        assert!(report.unexpected.is_empty(), "{report:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conditional_subpackage_arch_compares_against_inherited() {
        // The inactive branch inherits the main architecture,
        // which can differ from the request: main noarch with a
        // conditional x86_64 subpackage is noarch to rpmspec,
        // and predicting the x86_64 RPM looks for the wrong
        // file. Ambiguous predictions refuse.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n\n\
             %package sub\n%if 0\nBuildArch: x86_64\n%endif\n",
        )
        .unwrap();
        let error = expected_artifacts(&RpmConfig::default(), &request(), &summary).unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
        // Conditional choices agreeing with the inherited
        // architecture predict it on both branches.
        for (spec, expected) in [
            (
                "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n\n\
                 %package sub\n%if 0\nBuildArch: noarch\n%endif\n",
                "demo-sub-1-1.noarch.rpm",
            ),
            (
                "Name: demo\nVersion: 1\nRelease: 1\n\n\
                 %package sub\n%if 0\nBuildArch: x86_64 aarch64\n%endif\n",
                "demo-sub-1-1.x86_64.rpm",
            ),
        ] {
            let summary = parse_spec(spec).unwrap();
            let artifacts =
                expected_artifacts(&RpmConfig::default(), &request(), &summary).unwrap();
            assert!(
                artifacts.iter().any(|a| a.file_name == expected),
                "{spec:?}: {artifacts:?}"
            );
        }
        // A conditional %package may not exist at all, and a
        // conditional macro entry can expand to any arch: both
        // refuse rather than predict.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n\n\
             %description\ndemo\n\n%if 0\n%package sub\nSummary: sub\n\
             %description sub\nsub\n%endif\n\n%files\n",
            "Name: demo\nVersion: 1\nRelease: 1\nBuildArch: noarch\n\n\
             %description\ndemo\n\n%if 0\n%package sub\nSummary: sub\n\
             BuildArch: noarch\n%description sub\nsub\n%endif\n\n%files\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n\
             %package sub\n%if 0\nBuildArch: x86_64 %{nil}\n%endif\n",
        ] {
            let summary = parse_spec(spec).unwrap();
            let error =
                expected_artifacts(&RpmConfig::default(), &request(), &summary).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
        }
    }

    #[test]
    fn include_blindness_refuses_prediction() {
        // An include can declare packages or BuildArch the
        // summary cannot see; predicting main-only artifacts
        // looks for the wrong files.
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n%include other.specpart\n\n\
             %description\ndemo\n%files\n",
        )
        .unwrap();
        let error = expected_artifacts(&RpmConfig::default(), &request(), &summary).unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
    }

    #[test]
    fn macro_bearing_names_fail_closed() {
        let summary = parse_spec("Name: demo%{?flavor}\nVersion: 1\nRelease: 1\n").unwrap();
        let error = expected_artifacts(&RpmConfig::default(), &request(), &summary).unwrap_err();
        assert!(matches!(error, BackendError::Unsupported(_)), "{error}");
    }

    #[test]
    fn non_producing_stages_expect_no_artifacts() {
        let summary = parse_spec("Name: demo\nVersion: %{ver}\nRelease: 1\n").unwrap();
        for stage in [
            crate::rpm::config::Stage::Prep,
            crate::rpm::config::Stage::Compile,
            crate::rpm::config::Stage::Install,
            crate::rpm::config::Stage::CheckDependencies,
        ] {
            let mut config = RpmConfig::default();
            config.set_stage(Some(stage));
            let expected = expected_artifacts(&config, &request(), &summary).unwrap();
            assert!(expected.is_empty(), "{stage:?}");
        }
        // A producing stage still demands literal identity values.
        let mut config = RpmConfig::default();
        config.set_stage(Some(crate::rpm::config::Stage::Source));
        assert!(expected_artifacts(&config, &request(), &summary).is_err());
    }

    #[test]
    fn rpm_file_names() {
        let parsed = parse_rpm_file_name("demo-devel-1.2-3.noarch.rpm").unwrap();
        assert_eq!(parsed.name, "demo-devel");
        assert_eq!(parsed.version, "1.2");
        assert!(!parsed.source);
        assert!(parse_rpm_file_name("demo-1-1.src.rpm").unwrap().source);
        assert!(parse_rpm_file_name("demo.rpm").is_err());
        for name in [
            "a/b-1-1.x86_64.rpm",
            "demo-1:2-3.x86_64.rpm",
            "demo-1-1.x86 64.rpm",
            "-demo-1-1.x86_64.rpm",
        ] {
            assert!(parse_rpm_file_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn include_anywhere_refuses_prediction() {
        // The include flag comes from the whole-file scan, so
        // an include after %description or %files, generated
        // by a macro, or defined in a comment refuses like a
        // preamble include.
        for spec in [
            "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n\
             %include other.specpart\n",
            "Name: demo\nVersion: 1\nRelease: 1\n\n%description\ndemo\n%files\n\
             %include other.specpart\n",
            "Name: demo\nVersion: 1\nRelease: 1\n%define inc %include other.specpart\n\
             \n%description\ndemo\n%inc\n",
            "Name: demo\nVersion: 1\nRelease: 1\n# %{define:inc %include other.specpart}\n\
             \n%description\ndemo\n%inc\n",
        ] {
            let summary = parse_spec(spec).unwrap();
            let error =
                expected_artifacts(&RpmConfig::default(), &request(), &summary).unwrap_err();
            assert!(
                matches!(error, BackendError::Unsupported(_)),
                "{spec:?}: {error}"
            );
        }
    }
}
