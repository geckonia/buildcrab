//! Alpine backend: build delegated to `abuild -m` in the
//! prepared root, the obs-build shape.
//!
//! `APKBUILD` is shell and Alpine has no static declaration
//! form (no `.SRCINFO` equivalent, no maintained parser
//! crate), so declaration is unsupported rather than a
//! hand-rolled shell scan: this is the declaration-less
//! execution mode. The caller resolves the dependency closure
//! (the OBS scheduler parses `APKBUILD` server-side), the
//! engine unpacks the bootstrap set (preinstall and
//! vminstall) into the root with
//! host tar (the host has no apk), initialises the apk
//! database, installs the caller-resolved closure in one
//! chroot `apk add --allow-untrusted` transaction, and
//! `abuild -m`
//! sources the recipe inside the root, builds, and indexes. `abuild -r`
//! is never used: it installs through the setuid
//! `abuild-sudo` helper, which the runner's
//! `no-new-privileges` and empty supplementary groups block,
//! and obs-build does not use it either. The engine stages
//! the source tree, sets `REPODEST` to the layout other
//! directory under the root, and collects the packages and
//! index there. Signing uses an ephemeral per-build key: a
//! keygen step generates it in the root before `abuild`,
//! `APK` points `apk index` at its public half, the public
//! key returns with the artifacts, and real signing is after
//! return.

use std::collections::BTreeMap;

use buildcrab_core::artifacts::ArtifactSpec;
use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, ClaimEvidence, ClaimVerdict, Claimed, Declaration,
    Output, PlanContext, RecipeBackend, recipe_inside_sources, staged_dependencies,
    validate_dependency_flags, validate_request_fields,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::{InstallPhase, InstallPlan, Step};
use buildcrab_core::runner::{PosixPath, StepText};

use super::{
    staged_recipe_dir, validate_distro_settings, validate_recipe_name, validate_request, workdir,
};

/// The modelled scheduler release: the concrete counter
/// shape OBS substitutes for `<CI_CNT>.<B_CNT>` — digit
/// segments joined by single dots. Stock apk builds do not
/// stamp it into the package (pkgver/pkgrel come from the
/// recipe; the incarnation lives in scheduler metadata), so
/// a modelled counter is accepted unstamped, like an
/// untagged .dsc. Anything else refuses naming the release.
fn validate_release_stamp(release: Option<&str>) -> Result<(), BackendError> {
    match release {
        None => Ok(()),
        Some(release)
            if !release.is_empty()
                && release.split('.').all(|segment| {
                    !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit())
                }) =>
        {
            Ok(())
        }
        Some(_) => Err(BackendError::Unsupported(
            "apk release is not a modelled scheduler counter \
             (digit segments joined by dots)"
                .into(),
        )),
    }
}

/// The apk backend.
#[derive(Debug, Default)]
pub struct ApkBackend;

impl ApkBackend {
    pub fn new() -> Self {
        Self
    }
}

impl RecipeBackend for ApkBackend {
    fn id(&self) -> &'static str {
        "apk"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["APKBUILD"]
    }

    fn recipe_name(&self) -> Option<&'static str> {
        Some("APKBUILD")
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["apk"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::DeclarationLess]
    }

    fn claimed(&self) -> &'static [Claimed] {
        // Apk on Alpine 3.20 x86_64, declaration-less, proven by
        // the full dual-run corpus against stock obs-build
        // (Alpine v3.20 closure). The evidence tuple is the
        // entry tuple; a corpus difference or contract
        // change unclaims it until re-proven.
        static EVIDENCE: ClaimEvidence = ClaimEvidence {
            corpus_run: "obs-harness-full-apk-2026-12-24",
            verdict: ClaimVerdict::Clean,
            packages: &[
                "buildcrab-hello",
                "buildcrab-extra",
                "buildcrab-failing",
                "buildcrab-unresolvable",
            ],
            date: "2026-12-24",
            contract_version: 1,
            format: "apk",
            distro: "alpine",
            release: Some("3.20"),
            arches: &["x86_64"],
            mode: ExecutionMode::DeclarationLess,
            // Comparator normalizations on this run that
            // are not engine behaviour, named in full.
            // Everything else -- result, job, exit, binary
            // list, .PKGINFO fields, payload digests, log
            // markers -- compared exact.
            waived_differences: &[
                "engine-only APKINDEX.tar.gz and ephemeral signing public key (*.rsa.pub) in the binary list, stock discards both",
                "in-package .SIGN.* member name and content (ephemeral per-build key), presence and mode compared",
                ".PKGINFO builddate, packager, and datahash",
                ".PKGINFO Generated by abuild and using fakeroot version comments",
                "_statistics values and download subtree, shape compared and domain-checked per arm",
                "_buildenv content beyond presence and per-arm identity checks",
                "build log text beyond canonical stage markers",
                "payload mtimes",
            ],
        };
        static CLAIMED: &[Claimed] = &[Claimed {
            format: "apk",
            distro: "alpine",
            release: Some("3.20"),
            arches: &["x86_64"],
            mode: ExecutionMode::DeclarationLess,
            evidence: &EVIDENCE,
        }];
        CLAIMED
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        // metadata travels for the OBS adapter (.buildenv
        // incarnation/disturl/buildtime), as bs_worker
        // passes --disturl for every backend; a host_arch
        // differing from the target refuses in
        // validate_metadata, never silently native. The
        // release counter is accepted unstamped (stock does
        // not stamp it into pkgrel).
        &["checks", "metadata", "release"]
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        &["preinstall", "noinstall", "runscripts", "vminstall"]
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        // `checks` is advertised as supported, so the one
        // value that cannot be honoured refuses at init, before
        // an adapter touches the build root: `--clean
        // --no-checks` must not delete an unmarked root and
        // only then refuse in `plan`. abuild has no
        // disable-check flag (`-C` changes directory); a recipe
        // disables its check phase with `options="!check"`.
        // Refuse rather than emit argv that changes directory
        // or silently checks. `plan` re-checks through this
        // same hook, so the two cannot drift.
        super::validate_metadata(request)?;
        validate_release_stamp(request.release())?;
        if request.checks() == Some(false) {
            return Err(BackendError::Unsupported(
                "checks=false cannot be honoured for apk: abuild has no \
                 disable-check flag; the recipe disables checks with \
                 options=\"!check\""
                    .to_owned(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_recipe_name(request, "APKBUILD")?;
        recipe_inside_sources(request)?;
        Err(BackendError::Unsupported(
            "APKBUILD has no static declaration form; the caller resolves the \
             dependency closure, the engine installs it in the prepared root, \
             and abuild sources the recipe there (abuild -m)"
                .into(),
        ))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() == ExecutionMode::ProviderOwnsRoot {
            return Err(BackendError::Unsupported(
                "provider-owns-root is not implemented for apk: no abuild rootbld \
                 wrapper owns root preparation; declaration-less only"
                    .to_owned(),
            ));
        }
        if context.mode() == ExecutionMode::EngineRoot {
            return Err(BackendError::Unsupported(
                "apk has no static declaration; engine-root mode requires one — \
                 declaration-less only"
                    .to_owned(),
            ));
        }
        validate_request(request)?;
        validate_recipe_name(request, "APKBUILD")?;
        recipe_inside_sources(request)?;
        validate_request_fields(request, self.supported_request_fields())?;
        // apk runs package scripts during `apk add`, which
        // is exactly what the scheduler `runscripts` flag
        // asks for (stock alpine.conf: Runscripts: busybox):
        // accepting it and installing normally honours it.
        validate_dependency_flags(
            request,
            &["preinstall", "noinstall", "runscripts", "vminstall"],
        )?;
        validate_distro_settings(request, &[])?;
        // The checks=false refusal is shared with init: see
        // `validate_init`.
        self.validate_init(request)?;
        // Bootstrap like stock obs-build: the host has no
        // apk, so the bootstrap set (preinstall and
        // vminstall: apk-tools, busybox, coreutils, musl,
        // ...) is unpacked into the empty root with
        // host tar, the apk database initialised in the
        // chroot, then every resolved package installed in
        // one chroot `apk add` transaction (scripts run,
        // honouring runscripts). Staged files are trusted
        // as placed by the caller, hence --allow-untrusted;
        // the engine never fetches.
        let staged = staged_dependencies(request)?;
        let mut install_steps = Vec::new();
        let staged_path = |path: &std::path::Path| buildcrab_core::backend::posix_path(path);
        for (index, dependency, path) in &staged {
            // Bootstrap selection is preinstall or vminstall,
            // as on rpm/arch/deb: busybox/coreutils are
            // VMinstall in apk.conf and must unpack before
            // initdb, not first appear in the later apk add.
            if !(dependency.is_preinstall() || dependency.is_vminstall())
                || dependency.is_noinstall()
            {
                continue;
            }
            let file = staged_path(path)?;
            install_steps.push(Step::install(
                format!("preinstall-{index}"),
                InstallPhase::Prepare,
                BuildCommand::new(
                    "tar",
                    vec!["-xzf".into(), format!("./{file}"), "-C".into(), ".".into()],
                )?,
            ));
        }
        if !install_steps.is_empty() {
            // Stock pkg_preinstall_apk removes .PKGINFO
            // after unpacking; the signature and install
            // scripts go too -- apk add runs the scripts
            // from the packages themselves.
            install_steps.push(Step::install(
                "preinstall-cleanup",
                InstallPhase::Prepare,
                BuildCommand::new(
                    "sh",
                    vec![
                        "-c".into(),
                        "rm -f .PKGINFO .SIGN.* .pre-install \
                         .post-install .pre-upgrade .post-upgrade \
                         .pre-deinstall .post-deinstall .trigger"
                            .into(),
                    ],
                )?,
            ));
        }
        let files: Vec<String> = staged
            .iter()
            .filter(|(_, dependency, _)| !dependency.is_noinstall())
            .map(|(_, _, path)| staged_path(path).map(|path| format!("/{path}")))
            .collect::<Result<_, _>>()?;
        if !files.is_empty() {
            install_steps.push(
                Step::install(
                    "initdb",
                    InstallPhase::Prepare,
                    BuildCommand::new_typed(
                        "chroot",
                        vec![
                            StepText::root_path(PosixPath::root()),
                            StepText::literal("apk"),
                            StepText::literal("add"),
                            StepText::literal("--initdb"),
                            StepText::literal("--no-progress"),
                        ],
                    )?,
                )
                .with_sys_chroot(true),
            );
            let mut args = vec![
                StepText::root_path(PosixPath::root()),
                StepText::literal("apk"),
                StepText::literal("add"),
                StepText::literal("--allow-untrusted"),
                StepText::literal("--no-network"),
                StepText::literal("--no-progress"),
            ];
            args.extend(files.into_iter().map(StepText::literal));
            install_steps.push(
                Step::install(
                    "install",
                    InstallPhase::Bulk,
                    BuildCommand::new_typed("chroot", args)?,
                )
                .with_sys_chroot(true),
            );
        }
        let install = InstallPlan::new(install_steps)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        let layout = request.root_layout();
        let other = layout.other().to_owned();
        let other_posix = buildcrab_core::backend::posix_path(&other)?;
        // The ephemeral signing key lives in the abuild user
        // directory under the layout home. Naming it explicitly
        // keeps keygen, `abuild`, and the public-key artifact in
        // agreement whatever HOME or XDG_CONFIG_HOME the
        // executor sets.
        let keys_dir = layout.home().join(".config/abuild");
        let keys_posix = buildcrab_core::backend::posix_path(&keys_dir)?;
        // Environment paths are root-relative: the executor
        // resolves them against the root as the step sees it
        // (container mount point or prepared root directory),
        // never the host layout root, so keygen, `abuild`, and
        // collection name the same tree when the two differ.
        // The rendered values are shell-split and sourced by
        // `abuild`, so the layout directories they carry must
        // be expansion-safe. The substituted prefix — container
        // mount point or prepared root directory — is not the
        // host layout root and is checked by the executor at
        // resolution, before keygen runs.
        let repodest_path = workdir(&other)?;
        let keys_path = workdir(&keys_dir)?;
        validate_expansion_safe(&other, repodest_path.as_str())?;
        validate_expansion_safe(&keys_dir, keys_path.as_str())?;
        let repodest = StepText::root_path(repodest_path);
        let keygen_step = Step::build(
            "abuild-keygen",
            BuildCommand::new("abuild-keygen", vec!["-a".into(), "-n".into()])?,
        )
        .with_env(BTreeMap::from([(
            "ABUILD_USERDIR".into(),
            StepText::root_path(keys_path.clone()),
        )]));
        // `-m` is monochrome, the obs-build argv. Dependency
        // checking stays on: a makedepend the caller-resolved
        // closure missed fails the build instead of building
        // against a different root.
        let args = vec!["-m".into()];
        let mut env = BTreeMap::from([
            ("REPODEST".into(), repodest),
            (
                "ABUILD_USERDIR".into(),
                StepText::root_path(keys_path.clone()),
            ),
            // `apk index` must trust the ephemeral public key to
            // index packages signed with it.
            (
                "APK".into(),
                StepText::literal_then_root_path("apk --keys-dir ", keys_path),
            ),
        ]);
        if let Some(jobs) = request.jobs() {
            env.insert("MAKEFLAGS".into(), format!("-j{jobs}").into());
        }
        let build_step = Step::build("abuild", BuildCommand::new("abuild", args)?)
            .with_workdir(workdir(&staged_recipe_dir(request))?)
            .with_env(env);
        let spec = |kind: &str, pattern: String| {
            ArtifactSpec::new(kind, pattern)
                .map_err(|error| BackendError::Unsupported(error.to_string()))
        };
        // Every spec is required: `abuild` indexes the repository
        // it writes, and keygen writes the public key beside the
        // private one, so a missing index or public key is a
        // failed build, never a partial return.
        let specs = vec![
            spec("apk", format!("{other_posix}/**/*.apk"))?,
            spec("apk-index", format!("{other_posix}/**/APKINDEX.tar.gz"))?,
            spec("apk-public-key", format!("{keys_posix}/*.rsa.pub"))?,
        ];
        // APKBUILD is not parsed, so the package name is unknown
        // before the build, and the key file name carries the
        // packager identity and generation time: output names
        // are placeholders and matching is by kind alone.
        let declaration = Declaration {
            inputs: Vec::new(),
            dependencies: Vec::new(),
            outputs: ["apk", "apk-index", "apk-public-key"]
                .into_iter()
                .map(|kind| Output {
                    name: kind.into(),
                    kind: kind.into(),
                    name_is_placeholder: true,
                })
                .collect(),
        };
        let plan = BuildPlan::new(declaration, context.mode())
            .with_install(install)
            .with_directories(vec![other, keys_dir])
            .with_build_steps(vec![keygen_step, build_step])
            .with_artifact_specs(specs);
        plan.validate()?;
        Ok(plan)
    }
}

/// Refuse a layout directory that cannot be carried in the
/// `abuild` environment. The `APK` value is shell-split and
/// pathname-expanded by `abuild`, the generated
/// `PACKAGER_PRIVKEY` line is sourced from `abuild.conf`, and
/// the same directories name artifact glob patterns, so a
/// directory that is not expansion-safe refuses instead of
/// splitting, expanding, or matching a different directory.
/// The resolved prefix is checked by the executor; see
/// `StepText::resolve_checked`.
fn validate_expansion_safe(
    path: &std::path::Path,
    root_relative: &str,
) -> Result<(), BackendError> {
    // Check the complete root-relative rendering, leading
    // slash included, never component by component: a `~`
    // inside the path is a plain name character, and only a
    // leading `~` or a `:~` sequence expands. Checking each
    // component as a standalone path would refuse a safe
    // nested directory such as `out/~cache` that the checked
    // resolver accepts once the executor prefix is in front.
    if buildcrab_core::runner::expansion_safe_path(root_relative) {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!(
            "apk layout directory {path:?} cannot be carried in abuild environment"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn request() -> BuildRequest {
        super::super::test_request("APKBUILD", PathBuf::from("."), "x86_64", "alpine")
    }

    fn plan(request: &BuildRequest) -> Result<BuildPlan, BackendError> {
        ApkBackend::new().plan(&PlanContext::new(request, ExecutionMode::DeclarationLess))
    }

    #[test]
    fn declaration_unsupported_plan_delegates_to_abuild() {
        let request = request();
        assert!(matches!(
            ApkBackend::new().declare(&request),
            Err(BackendError::Unsupported(_))
        ));
        let built = plan(&request).unwrap();
        assert_eq!(built.mode(), ExecutionMode::DeclarationLess);
        assert_eq!(built.build_steps()[1].command.program(), "abuild");
        assert_eq!(built.artifact_specs()[0].kind(), "apk");
        assert!(built.declaration().outputs[0].name_is_placeholder);
        // Provider-owns-root is not advertised: no abuild
        // rootbld wrapper owns root preparation, so the plan
        // refuses instead of running in an unprepared root.
        assert_eq!(
            ApkBackend::new().execution_modes(),
            [ExecutionMode::DeclarationLess]
        );
        let error = ApkBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::ProviderOwnsRoot))
            .unwrap_err();
        assert!(error.to_string().contains("provider-owns-root"), "{error}");
        assert!(error.to_string().contains("rootbld"), "{error}");
        // Engine-root cannot honour a declaration-less recipe.
        assert!(
            ApkBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .is_err()
        );
        for arch in ["any", "noarch"] {
            let bad = request.clone().with_arch(arch).unwrap();
            assert!(plan(&bad).is_err(), "{arch}");
        }
        // Canonical OBS-vocabulary spelling plans; claiming is
        // the engine's exact-string gate, not the plan's.
        let canonical = request.clone().with_distro(
            buildcrab_core::contract::DistroConfig::new("Alpine")
                .unwrap()
                .with_release("3.22")
                .unwrap(),
        );
        assert!(plan(&canonical).is_ok());
    }

    #[test]
    fn plan_keygen_precedes_abuild_with_signing_env() {
        let built = plan(&request()).unwrap();
        let steps = built.build_steps();
        assert_eq!(steps.len(), 2, "{steps:?}");
        assert_eq!(steps[0].id, "abuild-keygen");
        assert_eq!(steps[0].command.program(), "abuild-keygen");
        assert_eq!(steps[0].command.args(), ["-a", "-n"]);
        assert_eq!(
            steps[0]
                .env
                .get("ABUILD_USERDIR")
                .map(|value| value.resolve("")),
            Some("/home/.config/abuild".to_owned())
        );
        assert_eq!(steps[1].id, "abuild");
        assert_eq!(steps[1].command.program(), "abuild");
        assert_eq!(steps[1].command.args(), ["-m"]);
        assert_eq!(
            steps[1].workdir.as_ref().map(|dir| dir.as_str()),
            Some("/SOURCES")
        );
        // REPODEST and the keys directory are root-relative
        // paths: the executor resolves them against the mount
        // point or prepared root directory, never the host
        // layout root the plan was made with.
        assert_eq!(
            steps[1].env.get("REPODEST").map(|value| value.resolve("")),
            Some("/OTHER".to_owned())
        );
        assert_eq!(
            steps[1]
                .env
                .get("ABUILD_USERDIR")
                .map(|value| value.resolve("")),
            Some("/home/.config/abuild".to_owned())
        );
        assert_eq!(
            steps[1].env.get("APK").map(|value| value.resolve("")),
            Some("apk --keys-dir /home/.config/abuild".to_owned())
        );
        assert!(
            built
                .directories()
                .contains(&PathBuf::from("home/.config/abuild")),
            "{:?}",
            built.directories()
        );
    }

    #[test]
    fn plan_installs_resolved_dependencies_as_root() {
        use buildcrab_core::contract::DependencyRef;
        // The caller resolves the closure (the OBS scheduler
        // parses APKBUILD server-side); the engine installs the
        // staged packages as root before abuild, bootstrap
        // (preinstall and vminstall, as apk.conf names busybox
        // and coreutils VMinstall only) unpacked first,
        // noinstall excluded. abuild itself never
        // installs: no `-r`, no setuid helper.
        let preinstall = DependencyRef::new("musl")
            .unwrap()
            .with_preinstall(true)
            .with_location("musl-1.2.5-r0.apk")
            .unwrap();
        let vminstall = DependencyRef::new("busybox")
            .unwrap()
            .with_vminstall(true)
            .with_location("busybox-1.36.1-r31.apk")
            .unwrap();
        let bulk = DependencyRef::new("build-base")
            .unwrap()
            .with_location("build-base-0.5-r3.apk")
            .unwrap();
        let skipped = DependencyRef::new("linux-headers")
            .unwrap()
            .with_noinstall(true)
            .with_location("linux-headers-6.14-r0.apk")
            .unwrap();
        let resolved = request()
            .with_dependencies([preinstall, vminstall, bulk, skipped].into_iter().collect());
        let built = plan(&resolved).unwrap();
        let steps = built.install().steps();
        assert_eq!(steps.len(), 5, "{steps:?}");
        // Bootstrap unpack with host tar (no host apk): the
        // vminstall-only busybox unpacks before initdb, like
        // the preinstall musl; noinstall stays excluded
        // (and noinstall+vminstall refuses in flag
        // validation). Then initdb in the chroot and one
        // chroot apk add transaction over every resolved
        // package.
        assert_eq!(steps[0].command.program(), "tar");
        assert_eq!(
            steps[0].command.args(),
            ["-xzf", "./deps/0-musl-1.2.5-r0.apk", "-C", "."]
        );
        assert_eq!(steps[1].command.program(), "tar");
        assert_eq!(
            steps[1].command.args(),
            ["-xzf", "./deps/1-busybox-1.36.1-r31.apk", "-C", "."]
        );
        assert_eq!(steps[2].command.program(), "sh");
        assert!(!steps[0].sys_chroot && !steps[1].sys_chroot && !steps[2].sys_chroot);
        assert!(steps[3].sys_chroot && steps[4].sys_chroot);
        assert_eq!(steps[3].command.program(), "chroot");
        assert_eq!(
            steps[3].command.resolved_args("/prepared-root").unwrap(),
            ["/prepared-root", "apk", "add", "--initdb", "--no-progress"]
        );
        assert_eq!(steps[4].command.program(), "chroot");
        assert_eq!(
            steps[4].command.resolved_args("/prepared-root").unwrap(),
            [
                "/prepared-root",
                "apk",
                "add",
                "--allow-untrusted",
                "--no-network",
                "--no-progress",
                "/deps/0-musl-1.2.5-r0.apk",
                "/deps/1-busybox-1.36.1-r31.apk",
                "/deps/2-build-base-0.5-r3.apk",
            ]
        );
        for step in steps {
            assert_eq!(step.workdir, None);
        }
        assert_eq!(built.build_steps()[1].command.args(), ["-m"]);
        // A resolved dependency without a staged location
        // refuses: the engine never fetches.
        let unlocated = request()
            .with_dependencies([DependencyRef::new("musl").unwrap()].into_iter().collect());
        assert!(plan(&unlocated).is_err());
        // runscripts is honoured by `apk add` itself,
        // which runs package scripts during install.
        let runscripts = request().with_dependencies(
            [DependencyRef::new("musl")
                .unwrap()
                .with_runscripts(true)
                .with_location("musl-1.2.5-r0.apk")
                .unwrap()]
            .into_iter()
            .collect(),
        );
        assert!(plan(&runscripts).is_ok());
        // A vminstall-only dependency (busybox/coreutils in
        // apk.conf) unpacks in the bootstrap before initdb,
        // as on rpm/arch/deb, not first in the apk add.
        let vminstall = request().with_dependencies(
            [DependencyRef::new("busybox")
                .unwrap()
                .with_vminstall(true)
                .with_location("busybox-1.37.0-r0.apk")
                .unwrap()]
            .into_iter()
            .collect(),
        );
        let built = plan(&vminstall).unwrap();
        let steps = built.install().steps();
        assert_eq!(steps[0].command.program(), "tar", "{steps:?}");
        assert!(
            steps[0]
                .command
                .args()
                .iter()
                .any(|arg| arg.contains("busybox")),
            "{steps:?}"
        );
        assert_eq!(steps[2].command.program(), "chroot", "{steps:?}");
    }

    #[test]
    fn plan_refuses_checks_off() {
        // abuild has no disable-check flag (`-C` changes
        // directory); a recipe disables its check phase with
        // `options="!check"`. Refuse rather than emit argv
        // that changes directory or silently runs checks.
        let off = request().with_checks(false);
        let error = plan(&off).unwrap_err();
        assert!(error.to_string().contains("checks"), "{error}");
        let on = request().with_checks(true);
        assert!(plan(&on).is_ok());
    }

    #[test]
    fn validate_init_refuses_checks_off() {
        // `checks` is advertised as supported, so the value
        // refusal must run at init, before an adapter touches
        // the build root: `--clean --no-checks` must not delete
        // an unmarked root and only then refuse in `plan`.
        let off = request().with_checks(false);
        let error = ApkBackend::new().validate_init(&off).unwrap_err();
        assert!(error.to_string().contains("checks=false"), "{error}");
        assert!(
            ApkBackend::new()
                .validate_init(&request().with_checks(true))
                .is_ok()
        );
        assert!(ApkBackend::new().validate_init(&request()).is_ok());
    }

    #[test]
    fn validate_init_refuses_cross_host_arch() {
        let cross = request().with_metadata(
            buildcrab_core::contract::BuildMetadata::default()
                .with_host_arch("aarch64")
                .unwrap(),
        );
        let error = ApkBackend::new().validate_init(&cross).unwrap_err();
        assert!(error.to_string().contains("host_arch"), "{error}");
        assert!(plan(&cross).is_err());
    }

    #[test]
    fn plan_outputs_and_specs_are_required_and_declared() {
        let built = plan(&request()).unwrap();
        let specs: Vec<(&str, &str, bool)> = built
            .artifact_specs()
            .iter()
            .map(|spec| (spec.kind(), spec.pattern(), spec.required()))
            .collect();
        assert_eq!(
            specs,
            [
                ("apk", "OTHER/**/*.apk", true),
                ("apk-index", "OTHER/**/APKINDEX.tar.gz", true),
                ("apk-public-key", "home/.config/abuild/*.rsa.pub", true),
            ]
        );
        let outputs: Vec<(&str, &str, bool)> = built
            .declaration()
            .outputs
            .iter()
            .map(|output| {
                (
                    output.name.as_str(),
                    output.kind.as_str(),
                    output.name_is_placeholder,
                )
            })
            .collect();
        assert_eq!(
            outputs,
            [
                ("apk", "apk", true),
                ("apk-index", "apk-index", true),
                ("apk-public-key", "apk-public-key", true),
            ]
        );
    }

    #[test]
    fn plan_paths_follow_custom_layout() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};
        let layout = RootLayout::new(super::super::test_root())
            .unwrap()
            .with_other("out/~cache")
            .unwrap()
            .with_home("home/~abuild")
            .unwrap();
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            layout,
        )
        .unwrap();
        let built = plan(&request).unwrap();
        let steps = built.build_steps();
        assert_eq!(
            steps[1].env.get("REPODEST").map(|value| value.resolve("")),
            Some("/out/~cache".to_owned())
        );
        assert_eq!(
            steps[1].env.get("APK").map(|value| value.resolve("")),
            Some("apk --keys-dir /home/~abuild/.config/abuild".to_owned())
        );
        let patterns: Vec<&str> = built
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert_eq!(
            patterns,
            [
                "out/~cache/**/*.apk",
                "out/~cache/**/APKINDEX.tar.gz",
                "home/~abuild/.config/abuild/*.rsa.pub",
            ]
        );
    }

    #[test]
    fn plan_refuses_expansion_unsafe_layout_dirs_not_host_root() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};
        // The APK keys-dir value is shell-split by abuild and the
        // generated PACKAGER_PRIVKEY line is sourced from
        // abuild.conf, so a layout directory that cannot survive
        // either refuses at plan time. The host layout root is
        // not the substituted prefix — the executor resolves
        // against its mount point or prepared root directory and
        // refuses an unsafe prefix there — so an unsafe host
        // root alone still plans.
        for segment in [
            "my root",
            "root$HOME",
            "root*",
            "root?",
            "root[0]",
            "root%nil",
        ] {
            let root = super::super::test_root().join(segment);
            let request = BuildRequest::new(
                None,
                "APKBUILD",
                ".",
                "x86_64",
                DistroConfig::new("alpine").unwrap(),
                RootLayout::new(root).unwrap(),
            )
            .unwrap();
            assert!(plan(&request).is_ok(), "{segment}");
        }
        for layout in [
            RootLayout::new(super::super::test_root())
                .unwrap()
                .with_home("home*")
                .unwrap(),
            RootLayout::new(super::super::test_root())
                .unwrap()
                .with_other("out dir")
                .unwrap(),
            RootLayout::new(super::super::test_root())
                .unwrap()
                .with_other("out%nil")
                .unwrap(),
        ] {
            let request = BuildRequest::new(
                None,
                "APKBUILD",
                ".",
                "x86_64",
                DistroConfig::new("alpine").unwrap(),
                layout,
            )
            .unwrap();
            assert!(plan(&request).is_err());
        }
    }

    #[test]
    fn plan_accepts_tilde_as_plain_name_character() {
        use buildcrab_core::contract::{DistroConfig, RootLayout};
        // A `~` that is not at the start of the resolved
        // assignment value and does not follow a colon is a
        // plain name character: the root-relative rendering
        // carries a leading slash, so even a first layout
        // component starting with `~` resolves under the
        // executor prefix, never as tilde expansion.
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            RootLayout::new(super::super::test_root())
                .unwrap()
                .with_other("~cache")
                .unwrap()
                .with_home("~abuild")
                .unwrap(),
        )
        .unwrap();
        let built = plan(&request).unwrap();
        assert_eq!(
            built.build_steps()[1]
                .env
                .get("APK")
                .map(|value| value.resolve("")),
            Some("apk --keys-dir /~abuild/.config/abuild".to_owned())
        );
        // A colon cannot be carried in the root-relative
        // rendering at all, so a `:~` layout directory
        // refuses instead of tilde-expanding.
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            RootLayout::new(super::super::test_root())
                .unwrap()
                .with_other("out/:~cache")
                .unwrap(),
        )
        .unwrap();
        assert!(plan(&request).is_err());
    }

    #[test]
    fn distro_setting_refused() {
        let request = request().with_distro(
            buildcrab_core::contract::DistroConfig::new("alpine")
                .unwrap()
                .with_setting("prefer", vec!["gcc".into()])
                .unwrap(),
        );
        let error = plan(&request).unwrap_err();
        assert!(error.to_string().contains("prefer"), "{error}");
    }

    #[test]
    fn recipe_name_must_be_apkbuild() {
        let mut request = request();
        for recipe in ["custom", "sub/custom"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(plan(&request).is_err(), "{recipe}");
            assert!(ApkBackend::new().declare(&request).is_err(), "{recipe}");
        }
        for recipe in ["APKBUILD", "sub/APKBUILD"] {
            request = request.with_recipe(PathBuf::from(recipe)).unwrap();
            assert!(plan(&request).is_ok(), "{recipe}");
        }
    }

    #[test]
    fn container_executor_resolves_signing_env_under_mount_point() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::contract::{DistroConfig, RootLayout};
        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // Host layout root, engine bind source, and mount point
        // differ: the plan environment
        // must address the root as the container sees it, or
        // keygen, signing, and collection name different trees.
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            RootLayout::new(super::super::test_root()).unwrap(),
        )
        .unwrap();
        let built = plan(&request).unwrap();

        #[derive(Clone, Default)]
        struct Recording(Arc<Mutex<Vec<Invocation>>>);
        impl ProcessExecutor for Recording {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.lock().unwrap().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        let recording = Recording::default();
        let root = RootSpec::new(
            super::super::test_engine_root(),
            "buildhost",
            BuildUser::abuild(1000, 1000).unwrap(),
        )
        .unwrap();
        let mut executor = ContainerExecutor::new(
            ContainerEngine::Podman,
            "example.invalid/alpine:latest",
            root,
            Box::new(recording.clone()),
        )
        .unwrap();
        for step in built.build_steps() {
            executor.run_step(step, None).unwrap();
        }
        let invocations = recording.0.lock().unwrap();
        assert_eq!(invocations.len(), 2);
        let env_args: Vec<&str> = invocations
            .iter()
            .flat_map(|invocation| invocation.args.iter().map(String::as_str))
            .filter(|arg| arg.starts_with("--env="))
            .collect();
        assert!(
            env_args.contains(&"--env=ABUILD_USERDIR=/buildroot/home/.config/abuild"),
            "{env_args:?}"
        );
        assert!(
            env_args.contains(&"--env=REPODEST=/buildroot/OTHER"),
            "{env_args:?}"
        );
        assert!(
            env_args.contains(&"--env=APK=apk --keys-dir /buildroot/home/.config/abuild"),
            "{env_args:?}"
        );
        assert!(
            invocations
                .iter()
                .all(|invocation| invocation.args.contains(
                    &"--mount=type=bind,source=/srv/root,target=/buildroot,relabel=shared"
                        .to_owned()
                )),
            "{invocations:?}"
        );
        let host_root = super::super::test_root().display().to_string();
        let engine_root = super::super::test_engine_root().display().to_string();
        assert!(
            !env_args
                .iter()
                .any(|arg| arg.contains(&host_root) || arg.contains(&engine_root)),
            "{env_args:?}"
        );
        // The collected tree is the same tree: artifact specs are
        // root-relative under the directories the environment
        // names inside the mount.
        let patterns: Vec<&str> = built
            .artifact_specs()
            .iter()
            .map(|spec| spec.pattern())
            .collect();
        assert_eq!(
            patterns,
            [
                "OTHER/**/*.apk",
                "OTHER/**/APKINDEX.tar.gz",
                "home/.config/abuild/*.rsa.pub",
            ]
        );
    }

    #[test]
    fn container_executor_refuses_expansion_unsafe_mount_point_before_keygen() {
        use std::sync::{Arc, Mutex};

        use buildcrab_core::contract::{DistroConfig, RootLayout};
        use buildcrab_core::install::StepExecutor;
        use buildcrab_core::runner::{
            BuildUser, ContainerEngine, ContainerExecutor, Invocation, PosixPath, ProcessError,
            ProcessExecutor, ProcessOutcome, RootSpec,
        };

        // Safe host layout and engine roots, unsafe mount point:
        // the prefix the
        // executor substitutes into the shell-split `APK` value
        // is the mount point, so both steps refuse before keygen
        // runs instead of pointing apk at a split keys directory.
        let request = BuildRequest::new(
            None,
            "APKBUILD",
            ".",
            "x86_64",
            DistroConfig::new("alpine").unwrap(),
            RootLayout::new(super::super::test_root()).unwrap(),
        )
        .unwrap();
        let built = plan(&request).unwrap();

        #[derive(Clone, Default)]
        struct Recording(Arc<Mutex<Vec<Invocation>>>);
        impl ProcessExecutor for Recording {
            fn execute(
                &mut self,
                invocation: &Invocation,
                _timeout: Option<std::time::Duration>,
            ) -> Result<ProcessOutcome, ProcessError> {
                self.0.lock().unwrap().push(invocation.clone());
                Ok(ProcessOutcome::exited(0))
            }
        }
        for mount in ["/build root", "/build%nil"] {
            let recording = Recording::default();
            let root = RootSpec::new(
                super::super::test_engine_root(),
                "buildhost",
                BuildUser::abuild(1000, 1000).unwrap(),
            )
            .unwrap()
            .with_mount_point(PosixPath::new(mount).unwrap())
            .unwrap();
            let mut executor = ContainerExecutor::new(
                ContainerEngine::Podman,
                "example.invalid/alpine:latest",
                root,
                Box::new(recording.clone()),
            )
            .unwrap();
            for step in built.build_steps() {
                let error = executor.run_step(step, None).unwrap_err();
                assert!(
                    error.message.contains("expansion-safe"),
                    "{mount} {}: {}",
                    step.id,
                    error.message
                );
            }
            assert!(recording.0.lock().unwrap().is_empty(), "{mount}");
        }
    }
}
