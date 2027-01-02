//! Topdir layout and source staging plan.
//!
//! The engine owns the prepared root; this module states, as
//! data, where `rpmbuild` expects the recipe and its inputs under
//! `_topdir` and where artifacts land, so staging and collection
//! never guess paths.

use std::path::PathBuf;

use buildcrab_core::backend::{BackendError, InputSource};
use buildcrab_core::contract::BuildRequest;
use buildcrab_core::engine::declared_url_file_name;

use crate::rpm::config::RpmConfig;
use crate::rpm::spec::SpecSummary;

/// `_topdir` directory layout `rpmbuild` uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopdirLayout {
    pub topdir: PathBuf,
    pub sources: PathBuf,
    pub specs: PathBuf,
    pub build: PathBuf,
    pub buildroot: PathBuf,
    pub rpms: PathBuf,
    pub srpms: PathBuf,
    pub other: PathBuf,
}

impl TopdirLayout {
    pub fn new(topdir: impl Into<PathBuf>) -> Self {
        let topdir = topdir.into();
        // A `.` topdir is the root itself; its directories are
        // bare root-relative names, not `./SOURCES` spellings.
        let join = |name: &str| {
            if topdir.as_os_str() == "." {
                PathBuf::from(name)
            } else {
                topdir.join(name)
            }
        };
        Self {
            sources: join("SOURCES"),
            specs: join("SPECS"),
            build: join("BUILD"),
            buildroot: join("BUILDROOT"),
            rpms: join("RPMS"),
            srpms: join("SRPMS"),
            other: join("OTHER"),
            topdir,
        }
    }

    pub fn from_config(config: &RpmConfig) -> Self {
        Self::new(config.topdir().to_owned())
    }

    pub fn directories(&self) -> Vec<PathBuf> {
        vec![
            self.sources.clone(),
            self.specs.clone(),
            self.build.clone(),
            self.buildroot.clone(),
            self.rpms.clone(),
            self.srpms.clone(),
            self.other.clone(),
        ]
    }

    pub fn rpms_for_arch(&self, arch: &str) -> Result<PathBuf, BackendError> {
        crate::rpm::build::validate_token("target architecture", arch)?;
        Ok(self.rpms.join(arch))
    }
}

/// Kind of a staged input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagedKind {
    Recipe,
    Source,
    Patch,
    Include,
}

impl StagedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StagedKind::Recipe => "recipe",
            StagedKind::Source => "source",
            StagedKind::Patch => "patch",
            StagedKind::Include => "include",
        }
    }
}

fn kind_for_label(label: &str) -> StagedKind {
    if label.starts_with("Patch") || label.starts_with("patchlist") {
        StagedKind::Patch
    } else if label.starts_with("include") {
        StagedKind::Include
    } else {
        StagedKind::Source
    }
}

/// One file to stage into the topdir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedInput {
    pub label: String,
    pub kind: StagedKind,
    pub origin: InputSource,
    /// Destination under the topdir. `None` when the declared
    /// name carries macros, so the literal file name is only
    /// known after expansion inside the root.
    pub destination: Option<PathBuf>,
    /// `NoSource:`/`NoPatch:` inputs are staged for the build but
    /// excluded from the source package.
    pub include_in_srpm: bool,
}

impl StagedInput {
    pub fn unresolved(&self) -> bool {
        self.destination.is_none()
    }
}

/// Staging plan for one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingPlan {
    pub layout: TopdirLayout,
    pub entries: Vec<StagedInput>,
}

impl StagingPlan {
    pub fn unresolved(&self) -> Vec<&StagedInput> {
        self.entries
            .iter()
            .filter(|entry| entry.unresolved())
            .collect()
    }

    /// Compare the plan against the files present under the
    /// topdir after staging.
    pub fn verify(&self, present: &[PathBuf]) -> StagedReport {
        let destinations: Vec<&PathBuf> = self
            .entries
            .iter()
            .filter_map(|entry| entry.destination.as_ref())
            .collect();
        // A duplicate present path is extra: the plan stages each
        // destination once, so a second copy is not completeness.
        let mut seen: Vec<&PathBuf> = Vec::new();
        let mut extra = Vec::new();
        for path in present {
            if seen.contains(&path) || !destinations.contains(&path) {
                extra.push(path.clone());
            }
            seen.push(path);
        }
        StagedReport {
            missing: destinations
                .iter()
                .filter(|destination| !present.contains(destination))
                .map(|destination| (*destination).clone())
                .collect(),
            extra,
            unresolved: self
                .unresolved()
                .iter()
                .map(|entry| entry.label.clone())
                .collect(),
        }
    }
}

/// Result of comparing a staging plan with staged files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedReport {
    pub missing: Vec<PathBuf>,
    pub extra: Vec<PathBuf>,
    pub unresolved: Vec<String>,
}

impl StagedReport {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && self.unresolved.is_empty() && self.extra.is_empty()
    }
}

/// Literal staging file name, when the declared name has one.
/// `None` (a macro-bearing file name, a URL with no file
/// segment) is the plan's reported unresolved state, checked
/// by `StagingPlan::unresolved` and `verify`; the input is
/// never dropped from the plan.
fn destination_name(origin: &InputSource) -> Option<String> {
    let name = match origin {
        InputSource::File(path) => path.file_name()?.to_str()?.to_owned(),
        // The shared declared-URL extraction: the fragment's
        // last segment when the URL carries a rename
        // fragment (`.../v1.tar.gz#/name-1.tar.gz` is the rpm
        // rename form: rpmbuild reads the source under the
        // fragment name), else the URL path's last segment.
        // Pairing a present source-tree file uses the same
        // extraction; the literal check below is the staging
        // rule on top of it.
        InputSource::Url(url) => declared_url_file_name(url)?,
        InputSource::Generated => return None,
    };
    literal_name(name)
}

/// A declared name is a literal staging file name only when it
/// carries no macro, separator, or control character and is not
/// a dot component. Extraction above cannot produce every one
/// of these spellings; the check is the contract for any
/// origin that can.
fn literal_name(name: String) -> Option<String> {
    if name.contains('%')
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(|c| c.is_control())
        || name == "."
        || name == ".."
    {
        None
    } else {
        Some(name)
    }
}

fn excluded(label: &str, kind: StagedKind, summary: &SpecSummary) -> Result<bool, BackendError> {
    // A malformed `Source`/`Patch` label fails closed through
    // the shared label grammar, never silently unexcluded.
    Ok(match kind {
        StagedKind::Source => crate::rpm::spec::input_number(label, "Source")?
            .is_some_and(|number| summary.excluded_sources.contains(&number)),
        StagedKind::Patch => crate::rpm::spec::input_number(label, "Patch")?
            .is_some_and(|number| summary.excluded_patches.contains(&number)),
        _ => false,
    })
}

/// Build the staging plan. The declaration validation set runs
/// first, so unsafe inputs fail here exactly as they fail
/// declaration. Two inputs staging to the same destination are
/// an error, never a silent overwrite.
pub fn staging_plan(
    config: &RpmConfig,
    request: &BuildRequest,
    summary: &SpecSummary,
) -> Result<StagingPlan, BackendError> {
    crate::rpm::validate_declaration(request, summary, config)?;
    let layout = TopdirLayout::from_config(config);
    let recipe_name = request
        .recipe()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| BackendError::InvalidRecipe("recipe path has no UTF-8 file name".into()))?;
    let mut entries = vec![StagedInput {
        label: "recipe".into(),
        kind: StagedKind::Recipe,
        origin: InputSource::File(request.recipe().to_owned()),
        destination: Some(layout.specs.join(recipe_name)),
        include_in_srpm: true,
    }];
    for input in &summary.inputs {
        let kind = kind_for_label(&input.label);
        let origin = crate::rpm::input_source(request.sources(), summary, &input.value)?;
        let destination = destination_name(&origin).map(|name| layout.sources.join(name));
        if let Some(destination) = &destination
            && entries
                .iter()
                .any(|entry| entry.destination.as_ref() == Some(destination))
        {
            return Err(BackendError::InvalidRecipe(format!(
                "staging destination collision for {} input",
                kind.as_str()
            )));
        }
        entries.push(StagedInput {
            label: input.label.clone(),
            kind,
            origin,
            destination,
            include_in_srpm: !excluded(&input.label, kind, summary)?,
        });
    }
    Ok(StagingPlan { layout, entries })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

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
    fn staging_collision_never_echoes_the_file_name() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n\
             Source0: a/s3cr3tvalue.tar.gz\nSource1: b/s3cr3tvalue.tar.gz\n",
        )
        .unwrap();
        let error = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap_err();
        assert!(!error.to_string().contains("s3cr3tvalue"), "{error}");
    }

    #[test]
    fn malformed_input_label_fails_staging() {
        let mut summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar\n").unwrap();
        summary.inputs[0].label = "Sourcefoo".into();
        assert!(staging_plan(&RpmConfig::default(), &request(), &summary).is_err());
    }

    #[test]
    fn macro_named_input_is_reported_unresolved_not_dropped() {
        // A macro outside the modelled name/version segments
        // stays unresolved, never dropped.
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource0: %{other}-1.tar.gz\n").unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        assert_eq!(plan.unresolved().len(), 1);
        let report = plan.verify(&[]);
        assert_eq!(report.unresolved, ["Source0"]);
        assert!(!report.is_complete());
    }

    #[test]
    fn modelled_name_version_inputs_stage_literally() {
        // Real specs name sources through %{name}/%{version}
        // and rename URL downloads through the fragment.
        let summary = parse_spec(
            "Name: demo\nVersion: 1.2\nRelease: 1\n\
             Source0: https://example.invalid/v%{version}.tar.gz#/%{name}-%{version}.tar.gz\n\
             Source1: %{name}.service\n",
        )
        .unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        let destinations: Vec<Option<&Path>> = plan
            .entries
            .iter()
            .map(|entry| entry.destination.as_deref())
            .collect();
        assert_eq!(
            destinations,
            [
                Some(Path::new("topdir/SPECS/demo.spec")),
                Some(Path::new("topdir/SOURCES/demo-1.2.tar.gz")),
                Some(Path::new("topdir/SOURCES/demo.service")),
            ]
        );
    }

    #[test]
    fn staging_plan_destinations() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/demo-1.tar.gz\nPatch0: fix.patch\nNoPatch: 0\n",
        )
        .unwrap();
        let request = BuildRequest::new(
            None,
            "demo.spec",
            "sources",
            "x86_64",
            buildcrab_core::contract::DistroConfig::new("example").unwrap(),
            buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
        )
        .unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request, &summary).unwrap();
        let destinations: Vec<Option<&Path>> = plan
            .entries
            .iter()
            .map(|entry| entry.destination.as_deref())
            .collect();
        assert_eq!(
            destinations,
            [
                Some(Path::new("topdir/SPECS/demo.spec")),
                Some(Path::new("topdir/SOURCES/demo-1.tar.gz")),
                Some(Path::new("topdir/SOURCES/fix.patch")),
            ]
        );
        assert!(!plan.entries[2].include_in_srpm);

        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\nSource0: https://example.invalid/demo-1.tar.gz?token=abc#part\n",
        )
        .unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request, &summary).unwrap();
        assert_eq!(
            plan.entries[1].destination.as_deref(),
            Some(Path::new("topdir/SOURCES/demo-1.tar.gz"))
        );
        let present: Vec<PathBuf> = plan
            .entries
            .iter()
            .filter_map(|entry| entry.destination.clone())
            .collect();
        assert!(plan.verify(&present).is_complete());
        let mut duplicated = present.clone();
        duplicated.push(present[0].clone());
        let report = plan.verify(&duplicated);
        assert!(!report.is_complete());
        assert_eq!(report.extra, [present[0].clone()]);
    }

    #[test]
    fn layout_directories_and_arch_paths() {
        let layout = TopdirLayout::new("topdir");
        assert_eq!(
            layout.directories(),
            [
                PathBuf::from("topdir/SOURCES"),
                PathBuf::from("topdir/SPECS"),
                PathBuf::from("topdir/BUILD"),
                PathBuf::from("topdir/BUILDROOT"),
                PathBuf::from("topdir/RPMS"),
                PathBuf::from("topdir/SRPMS"),
                PathBuf::from("topdir/OTHER"),
            ]
        );
        // A `.` topdir is the root itself: bare directory names.
        let root = TopdirLayout::new(".");
        assert_eq!(root.directories()[0], PathBuf::from("SOURCES"));
        assert_eq!(
            layout.rpms_for_arch("x86_64").unwrap(),
            PathBuf::from("topdir/RPMS/x86_64")
        );
        for arch in ["", "../x86_64", "x86_64/sub", "-x86_64"] {
            assert!(layout.rpms_for_arch(arch).is_err(), "{arch:?}");
        }
    }

    #[test]
    fn staged_kinds_and_labels() {
        for (kind, name) in [
            (StagedKind::Recipe, "recipe"),
            (StagedKind::Source, "source"),
            (StagedKind::Patch, "patch"),
            (StagedKind::Include, "include"),
        ] {
            assert_eq!(kind.as_str(), name);
        }
        for (label, kind) in [
            ("Patch0", StagedKind::Patch),
            ("patchlist0", StagedKind::Patch),
            ("include0", StagedKind::Include),
            ("Source0", StagedKind::Source),
            ("sourcelist0", StagedKind::Source),
        ] {
            assert_eq!(kind_for_label(label), kind, "{label}");
        }
    }

    #[test]
    fn destination_names_must_be_literal() {
        for name in [
            "%{name}-1.tar.gz",
            "a/b.tar.gz",
            "a\\b.tar.gz",
            "a\u{1}b.tar.gz",
            ".",
            "..",
        ] {
            assert_eq!(literal_name(name.to_owned()), None, "{name:?}");
        }
        assert_eq!(
            literal_name("demo-1.tar.gz".to_owned()).as_deref(),
            Some("demo-1.tar.gz")
        );
        // The same contract through each origin kind.
        assert_eq!(
            destination_name(&InputSource::File(PathBuf::from("a/demo.tar.gz"))).as_deref(),
            Some("demo.tar.gz")
        );
        // Backslash is a separator only on Windows, where
        // file_name extraction already strips it; elsewhere
        // the literal check refuses the spelling.
        #[cfg(not(windows))]
        assert_eq!(
            destination_name(&InputSource::File(PathBuf::from("a\\b.tar.gz"))),
            None
        );
        #[cfg(windows)]
        assert_eq!(
            destination_name(&InputSource::File(PathBuf::from("a\\b.tar.gz"))).as_deref(),
            Some("b.tar.gz")
        );
        assert_eq!(destination_name(&InputSource::Generated), None);
        assert_eq!(
            destination_name(&InputSource::Url("https://example.invalid/dir/".to_owned())),
            None
        );
        assert_eq!(
            destination_name(&InputSource::Url("not a url".to_owned())),
            None
        );
        // A bare-slash fragment carries no rename, so the
        // path's file segment stages; a one-character rename
        // is a rename, and a rename ending in a slash has no
        // file segment at all.
        for (url, name) in [
            (
                "https://example.invalid/demo-1.tar.gz#/",
                Some("demo-1.tar.gz"),
            ),
            ("https://example.invalid/demo-1.tar.gz#/a", Some("a")),
            (
                "https://example.invalid/demo-1.tar.gz#/renamed.tar.gz/",
                None,
            ),
        ] {
            assert_eq!(
                destination_name(&InputSource::Url(url.to_owned())).as_deref(),
                name,
                "{url}"
            );
        }
        // The pairing/staging distinction, on the shared
        // extraction: a percent-bearing file name pairs
        // with the present source-tree file of that name,
        // but it is not a literal RPM staging destination.
        assert_eq!(
            declared_url_file_name("https://example.invalid/a%20b.tar.gz").as_deref(),
            Some("a%20b.tar.gz")
        );
        assert_eq!(
            destination_name(&InputSource::Url(
                "https://example.invalid/a%20b.tar.gz".to_owned()
            )),
            None
        );
    }

    #[test]
    fn excluded_inputs_stay_out_of_the_srpm() {
        let summary = parse_spec(
            "Name: demo\nVersion: 1\nRelease: 1\n\
             Source0: demo.tar.gz\nSource1: extra.tar.gz\n\
             Patch0: fix.patch\nPatch1: other.patch\n\
             NoSource: 1\nNoPatch: 1\n",
        )
        .unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        let included: Vec<(&str, bool)> = plan
            .entries
            .iter()
            .map(|entry| (entry.label.as_str(), entry.include_in_srpm))
            .collect();
        assert_eq!(
            included,
            [
                ("recipe", true),
                ("Source0", true),
                ("Source1", false),
                ("Patch0", true),
                ("Patch1", false),
            ]
        );
    }

    #[test]
    fn verify_reports_missing_extra_and_unresolved() {
        let summary =
            parse_spec("Name: demo\nVersion: 1\nRelease: 1\nSource0: demo.tar.gz\n").unwrap();
        let plan = staging_plan(&RpmConfig::default(), &request(), &summary).unwrap();
        let present: Vec<PathBuf> = plan
            .entries
            .iter()
            .filter_map(|entry| entry.destination.clone())
            .collect();
        assert!(plan.verify(&present).is_complete());
        let missing = plan.verify(&present[..1]);
        assert_eq!(missing.missing, [present[1].clone()]);
        assert!(missing.extra.is_empty() && missing.unresolved.is_empty());
        assert!(!missing.is_complete());
        let mut with_extra = present.clone();
        with_extra.push(PathBuf::from("topdir/SOURCES/stray"));
        let extra = plan.verify(&with_extra);
        assert_eq!(extra.extra, [PathBuf::from("topdir/SOURCES/stray")]);
        assert!(extra.missing.is_empty() && extra.unresolved.is_empty());
        assert!(!extra.is_complete());
        assert!(plan.unresolved().is_empty());
        assert!(plan.entries.iter().all(|entry| !entry.unresolved()));
    }

    #[test]
    fn sle_and_slfo_identities_stage_as_data() {
        // Distro identity is request data: the staging plan
        // and arch paths are the same shape for every
        // identity, with no distro-name branch.
        let summary = parse_spec("Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        for (distro, release) in [("SUSE:SLE-15", Some("SP7")), ("SUSE:SLFO", None)] {
            let mut config = buildcrab_core::contract::DistroConfig::new(distro).unwrap();
            if let Some(release) = release {
                config = config.with_release(release).unwrap();
            }
            let request = BuildRequest::new(
                None,
                "demo.spec",
                "sources",
                "x86_64",
                config,
                buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
            )
            .unwrap();
            let plan = staging_plan(&RpmConfig::default(), &request, &summary).unwrap();
            assert_eq!(
                plan.entries[0].destination.as_deref(),
                Some(Path::new("topdir/SPECS/demo.spec")),
                "{distro}"
            );
            assert_eq!(
                plan.layout.rpms_for_arch(request.arch()).unwrap(),
                PathBuf::from("topdir/RPMS/x86_64"),
                "{distro}"
            );
        }
    }

    #[test]
    fn sle_slfo_cross_corpus_fixtures_are_consumed() {
        // The sle/slfo/cross corpus spec+changes are fixture
        // truth, not drifting copies: each spec parses as
        // buildcrab-hello, the identity payload it records
        // matches its leg, and its changes carries the
        // corpus entry. SLE/SLFO pin noarch (identity is
        // build-config data); cross declares no BuildArch,
        // so it builds for the scheduler target.
        let corpus =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/obs-harness/corpus");
        for (dir, build_arch, payload) in [
            ("sle", vec!["noarch"], "%{?sle_version}"),
            ("slfo", vec!["noarch"], "%{?suse_version}"),
            ("cross", vec![], "%{_target_cpu}"),
        ] {
            let spec =
                std::fs::read_to_string(corpus.join(dir).join("buildcrab-hello.spec")).unwrap();
            let summary = parse_spec(&spec).unwrap();
            assert_eq!(summary.name, "buildcrab-hello", "{dir}");
            assert_eq!(summary.build_arch, build_arch, "{dir}");
            assert!(spec.contains(payload), "{dir}: payload {payload}");
            assert!(
                spec.contains("%dir %{_docdir}/%{name}"),
                "{dir}: payload directory owned"
            );
            let changes =
                std::fs::read_to_string(corpus.join(dir).join("buildcrab-hello.changes")).unwrap();
            assert!(changes.contains("- corpus package"), "{dir}: changes entry");
        }
    }

    #[test]
    fn cross_targets_stage_by_arch_data() {
        // The cross corpus target list is data: every
        // modelled pair target stages through the same plan
        // shape and lands under its own RPMS arch directory.
        // A traversal spelling refuses instead of escaping
        // the topdir.
        let targets = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/obs-harness/corpus/cross/targets.txt"),
        )
        .unwrap();
        let summary = parse_spec("Name: demo\nVersion: 1\nRelease: 1\n").unwrap();
        let arches: Vec<&str> = targets.lines().filter(|line| !line.is_empty()).collect();
        assert_eq!(
            arches,
            ["aarch64", "ppc64le", "s390x", "riscv64", "i586", "i686"]
        );
        for arch in arches {
            let request = BuildRequest::new(
                None,
                "demo.spec",
                "sources",
                arch,
                buildcrab_core::contract::DistroConfig::new("openSUSE:Factory").unwrap(),
                buildcrab_core::contract::RootLayout::new(crate::test_root()).unwrap(),
            )
            .unwrap();
            let plan = staging_plan(&RpmConfig::default(), &request, &summary).unwrap();
            assert_eq!(
                plan.layout.rpms_for_arch(arch).unwrap(),
                PathBuf::from(format!("topdir/RPMS/{arch}")),
                "{arch}"
            );
            assert!(plan.layout.rpms_for_arch(&format!("../{arch}")).is_err());
        }
    }
}
