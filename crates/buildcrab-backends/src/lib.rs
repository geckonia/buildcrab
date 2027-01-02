//! Recipe backends: rpm, deb, Arch, apk, flatpak, kiwi,
//! docker, preinstallimage, and productcompose in one
//! crate, one module per format. The binary crate carries only
//! the CLI; backend parser dependencies live here.
//!
//! One shape for all of them: narrow
//! declaration through a dedicated parser where a static
//! declaration format exists, and the distro's own build tool
//! inside the engine-prepared root. The engine owns isolation
//! (container/root, dependency installation, artifact return);
//! `dpkg-buildpackage`, `makepkg`, and `abuild` own recipe
//! semantics. No shell recipe is parsed or evaluated here.
//!
//! Deb, Arch, apk, and flatpak also advertise
//! provider-owns-root: the official clean-room wrapper owns
//! root preparation (`sbuild --chroot-mode=unshare`,
//! `mkarchroot` + `makechrootpkg`, `abuild rootbld`,
//! `flatpak-builder`), the engine skips root preparation,
//! staging, and dependency installation, and the plan carries
//! no install steps, staging, or config files. The source
//! tree stands at the layout sources directory and artifacts
//! land under the layout directories; a request shape the
//! wrapper cannot honour refuses naming it. Claimed entries
//! stay engine-root (apk: declaration-less).
//! Rpm is engine-root only. See
//! `docs/backends-deb-arch-apk.md`.
//!
//! One feature per backend, all on by default; a
//! consumer that only stamps OBS buildconfig settings
//! and a converted `.changes` changelog onto a contract
//! request links `default-features = false` with the
//! `obs-conversion` feature instead, and carries no
//! backend parser dependencies and no dispatch surface.

#[cfg(feature = "apk")]
pub mod apk;
#[cfg(feature = "arch")]
pub mod arch;
#[cfg(feature = "dispatch")]
pub(crate) mod bwrap_shim;
#[cfg(feature = "deb")]
pub mod deb;
#[cfg(feature = "dispatch")]
pub mod dispatch;
#[cfg(feature = "docker")]
pub mod docker;
#[cfg(any(feature = "docker", feature = "kiwi"))]
pub mod docker_containerinfo;
#[cfg(feature = "flatpak")]
pub mod flatpak;
#[cfg(feature = "dispatch")]
pub(crate) mod json;
#[cfg(feature = "kiwi")]
pub mod kiwi;
#[cfg(feature = "preinstallimage")]
pub mod preinstallimage;
#[cfg(feature = "productcompose")]
pub mod productcompose;
#[cfg(any(feature = "rpm", feature = "obs-conversion"))]
pub mod rpm;

#[cfg(feature = "apk")]
pub use apk::ApkBackend;
#[cfg(feature = "arch")]
pub use arch::ArchBackend;
#[cfg(feature = "deb")]
pub use deb::DebBackend;
#[cfg(feature = "docker")]
pub use docker::DockerBackend;
#[cfg(feature = "flatpak")]
pub use flatpak::FlatpakBackend;
#[cfg(feature = "kiwi")]
pub use kiwi::KiwiBackend;
#[cfg(feature = "preinstallimage")]
pub use preinstallimage::PreinstallImageBackend;
#[cfg(feature = "productcompose")]
pub use productcompose::ProductComposeBackend;
#[cfg(feature = "rpm")]
pub use rpm::RpmBackend;

/// The engine version this crate's dispatch reports: the
/// linked `buildcrab-core` version, so an embedder probing its
/// own self-exec copy checks the version it linked, never a
/// separately pinned binary version.
pub use buildcrab_core::engine::ENGINE_VERSION;

/// Test-side registry of the engine-info entries, one
/// row per backend: `(backend, [(distro, release,
/// arches)])`. Surface tests read this table instead of
/// branching per backend. A backend absent from the
/// table reports no entries.
#[cfg(all(
    test,
    any(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    )
))]
pub(crate) type ClaimedRow = (&'static str, Option<&'static str>, &'static [&'static str]);
#[cfg(all(
    test,
    any(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    )
))]
pub(crate) const CLAIMED_ENTRIES: &[(&str, &[ClaimedRow])] = &[
    ("apk", &[("alpine", Some("3.20"), &["x86_64"])]),
    ("arch", &[("archlinux", None, &["x86_64"])]),
    ("deb", &[("debian", Some("13"), &["x86_64"])]),
    (
        "flatpak",
        &[("org.freedesktop.Platform", Some("24.08"), &["x86_64"])],
    ),
    (
        "kiwi",
        &[("openSUSE:Factory", None, &["x86_64", "aarch64"])],
    ),
    (
        "rpm",
        &[
            ("openSUSE:Factory", None, &["x86_64"]),
            ("openSUSE:Leap", Some("16.0"), &["x86_64"]),
            ("openSUSE:Factory", None, &["aarch64"]),
            ("openSUSE:Factory", None, &["ppc64le"]),
            ("openSUSE:Factory", None, &["s390x"]),
            ("openSUSE:Factory", None, &["riscv64"]),
            ("openSUSE:Factory", None, &["i586"]),
        ],
    ),
];

use std::collections::BTreeMap;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use std::collections::HashSet;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use std::path::Component;
#[cfg(any(
    feature = "obs-conversion",
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use std::path::Path;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use std::path::PathBuf;

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::artifacts::ArtifactSpec;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::backend::{BackendError, BuildCommand, staged_dependencies};
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::backend::{BuildPlan, Declaration, InputSource, recipe_inside_sources};
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::contract::BuildRequest;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::contract::{ExecutionMode, RootPreparation};
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::install::StepOp;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::install::{InstallPhase, Step};
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::runner::RunAs;
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
use buildcrab_core::runner::{PosixPath, StepText};

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Engine host arch in RPM spelling: Rust target names
/// and RPM arches differ even natively (a little-endian
/// powerpc64 engine is the ppc64le host, a big-endian
/// one the ppc64 host).
fn rpm_host_arch(host: &str) -> &str {
    match host {
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        other => other,
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Whether installing a `target` root on a `host` engine
/// needs rpm's `--ignorearch`: any foreign-arch root, as
/// stock init_buildsystem passes it under binfmt. The
/// pair is not allowlisted: qemu-user registration decides
/// what executes, and a missing registration fails the
/// install by name. i586/i686 targets are native compat
/// on x86_64 and noarch targets install anywhere; both
/// keep RPM's architecture check, as do native installs.
pub(crate) fn ignorearch_needed(host: &str, target: &str) -> bool {
    let host = rpm_host_arch(host);
    host != target
        && target != "noarch"
        && !matches!((host, target), ("x86_64" | "x86", "i586" | "i686"))
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Install steps for a resolved rpm closure staged under
/// `deps/`: stock obs-build unpacks the preinstall set, then
/// installs every cumulated package in one dependency-ordered
/// transaction with scriptlets running; scriptlet-created
/// state (alts configs, ldconfig cache, user/group entries,
/// gcc defaults) is part of the root the build sees. The
/// preinstall bootstrap therefore installs without scriptlets
/// (no shell exists in the empty root yet), then one
/// transaction installs every dependency with scriptlets
/// running, preinstall packages included via --replacepkgs,
/// so scriptlets and triggers fire once, in rpm dependency
/// order, as in the stock cumulated transaction. The
/// runscripts flag selects nothing in this mode: stock runs
/// every cumulated package's scriptlets in the chroot
/// transaction, so the flag is redundant here. Shared by the
/// rpm backend and the flatpak backend's OBS closure shape,
/// whose base system is the same cumulated rpm set, and by
/// every rpm-closure image backend through
/// [`rpm_install_plan`]. The backend's judged epoch
/// stamps the canonical build environment on both install
/// steps and pins the canonical umask around the rpm
/// transaction, so install scriptlets see the judged
/// epoch, timezone, locale, and hostname instead of
/// ambient values and scriptlet-created file modes
/// follow the profile, not the ambient umask: the
/// declared `source_date_epoch` where that is the epoch
/// the backend stamps, or a consumed
/// `container-timestamp` flag epoch with no declared
/// epoch beside it (kiwi). An explicit zero epoch stamps
/// `SOURCE_DATE_EPOCH=0` alone, arming no profile, and
/// no judged epoch carries no step environment; both
/// keep the stock command shape.
pub(crate) fn rpm_closure_install_steps(
    request: &BuildRequest,
    epoch: Option<u64>,
) -> Result<Vec<Step>, BackendError> {
    let staged = staged_dependencies(request)?;
    let epoch_env = match epoch {
        Some(0) => Some(std::collections::BTreeMap::from([(
            "SOURCE_DATE_EPOCH".to_owned(),
            StepText::literal("0"),
        )])),
        Some(epoch) => Some(
            buildcrab_core::reproducible::canonical_build_environment(epoch)
                .map_err(|error| BackendError::Unsupported(error.to_string()))?
                .into_iter()
                .map(|(key, value)| (key, StepText::literal(value)))
                .collect::<std::collections::BTreeMap<String, StepText>>(),
        ),
        None => None,
    };
    let mut install_steps = Vec::new();
    for (id, phase, select) in [
        ("preinstall", InstallPhase::Prepare, 0),
        ("install", InstallPhase::Bulk, 1),
    ] {
        let files: Vec<StepText> = staged
            .iter()
            .filter(|(_, dependency, _)| {
                if dependency.is_noinstall() {
                    return false;
                }
                match select {
                    0 => dependency.is_preinstall() || dependency.is_vminstall(),
                    _ => true,
                }
            })
            .map(|(_, _, path)| {
                buildcrab_core::backend::posix_path(path).and_then(|path| {
                    PosixPath::new(format!("/{path}"))
                        .map(StepText::root_path)
                        .map_err(|error| BackendError::Unsupported(error.to_string()))
                })
            })
            .collect::<Result<_, _>>()?;
        if files.is_empty() {
            continue;
        }
        // rpm requires an absolute --root; the root path
        // segment resolves to the prepared root as the
        // executor sees it.
        let mut args = vec![
            StepText::literal("--root"),
            StepText::root_path(PosixPath::new("/").unwrap()),
            StepText::literal("--install"),
            StepText::literal("--nodeps"),
        ];
        if ignorearch_needed(std::env::consts::ARCH, request.arch()) {
            args.push(StepText::literal("--ignorearch"));
        }
        if id == "preinstall" {
            args.push(StepText::literal("--noscripts"));
        } else {
            args.push(StepText::literal("--replacepkgs"));
        }
        args.extend(files);
        // rpm --root chroots into the root for the
        // transaction and its scriptlets. Under a nonzero
        // judged epoch the transaction runs under the
        // canonical umask, so modes scriptlets create by
        // redirection follow the profile; the epoch-less
        // and explicit-zero shapes stay stock exactly.
        let command = BuildCommand::new_typed("rpm", args)?;
        let mut step = Step::install(id, phase, command).with_sys_chroot(true);
        if matches!(epoch, Some(epoch) if epoch > 0) {
            // Declared, not wrapped in shell: the
            // executor sets the canonical mask.
            step = step.with_umask(0o022);
        }
        if let Some(env) = &epoch_env {
            step = step.with_env(env.clone());
        }
        install_steps.push(step);
    }
    Ok(install_steps)
}

/// How a backend stamps an explicit zero epoch in its
/// reproducible step environment.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) enum ZeroEpoch {
    /// The backend profile at epoch zero, like any other
    /// declared epoch.
    Profile,
    /// `SOURCE_DATE_EPOCH=0` alone, arming no profile.
    StampOnly,
}

/// Step environment from a backend's reproducible profile:
/// the profile at the judged epoch, the backend's
/// no-epoch environment when no epoch is judged (empty
/// for most backends; deb stamps its changelog profile),
/// and the backend's zero-epoch rule. Profile refusal
/// surfaces as unsupported, naming the profile error.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn reproducible_step_env(
    epoch: Option<u64>,
    profile: fn(u64) -> Result<BTreeMap<String, String>, buildcrab_core::reproducible::ReproError>,
    no_epoch: fn() -> BTreeMap<String, String>,
    zero_epoch: ZeroEpoch,
) -> Result<BTreeMap<String, StepText>, BackendError> {
    let env = match epoch {
        None => no_epoch(),
        Some(0) if zero_epoch == ZeroEpoch::StampOnly => {
            BTreeMap::from([("SOURCE_DATE_EPOCH".to_owned(), "0".to_owned())])
        }
        Some(epoch) => {
            profile(epoch).map_err(|error| BackendError::Unsupported(error.to_string()))?
        }
    };
    Ok(env
        .into_iter()
        .map(|(key, value)| (key, value.into()))
        .collect())
}

/// Typed host-side tar extraction of a staged package or
/// runtime tarball into the prepared root: the Arch and
/// apk bootstrap unpack and the flatpak runtime/SDK
/// unpack. The executor runs the `TarExtract` op in Rust
/// against the root; members extract as found and the
/// op's JSON record names the shapes it skipped (a member
/// resolving outside the destination, device/fifo
/// members), duplicates, and stripped special modes.
/// Paths are root-relative.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn tar_extract_step(
    id: String,
    phase: InstallPhase,
    label: &str,
    archive: PosixPath,
    dest: PosixPath,
    excludes: &[&str],
) -> Step {
    Step::install_op(
        id,
        phase,
        StepOp::TarExtract {
            label: label.to_owned(),
            archive,
            dest,
            excludes: excludes
                .iter()
                .map(|exclude| (*exclude).to_owned())
                .collect(),
        },
    )
}

/// Request fields the container image backends (docker,
/// kiwi) honour: the image fields plus the typed
/// `source_date_epoch` the `container-timestamp:
/// source_date_epoch` buildflag resolves through, the
/// package summaries enablement stock carries as the
/// `repos/.pkgsummaries` marker, and the SBOM
/// generation dist/configdir stock passes to the
/// docker generation and the kiwi container generation
/// (each backend judges that leg whole). Preinstallimage
/// and productcompose honour the epoch through
/// [`IMAGE_EPOCH_REQUEST_FIELDS`] but not package
/// summaries, so package summaries travelling to either
/// refuse instead of dropping; no other stock recipe
/// writes the sidecar.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) const CONTAINER_REQUEST_FIELDS: &[&str] = &[
    "metadata",
    "release",
    "variant",
    "sbom",
    "source_date_epoch",
    "package_summaries",
];

/// Request fields the preinstallimage and productcompose
/// backends honour: scheduler metadata and the release
/// counter, accepted unstamped (the image tools stamp no
/// scheduler counter into the artifact name the
/// declaration carries), the variant where the format
/// names one, and the typed `source_date_epoch` arming
/// each backend's reproducible profile (preinstallimage:
/// canonical install and step environment, GNU-tar mtime
/// clamp, member order, ACLs and payload extended
/// attributes, single-threaded compression, artifact
/// mode/mtime pins; productcompose: canonical install,
/// composer, and milestone-writer environment, milestone
/// mode/mtime pins). Neither backend honours the SBOM generation
/// inputs: `sbom` rides the list only so
/// [`validate_image_init`] refuses that dist/configdir
/// field by name for these backends instead of the
/// generic field refusal; the docker and kiwi backends
/// honour it through [`CONTAINER_REQUEST_FIELDS`]. The
/// container-only package summaries field refuses here
/// instead of dropping, and
/// a field outside this list refuses at init through the
/// shared field validation, never dropped.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) const IMAGE_EPOCH_REQUEST_FIELDS: &[&str] = &[
    "metadata",
    "release",
    "variant",
    "sbom",
    "source_date_epoch",
];

/// Request fields the preinstallimage backend honours: the
/// image epoch fields plus `jobs`, which sets the zstd
/// compression thread count in its plan. The other image
/// backends (docker, kiwi, productcompose) model no
/// parallelism for their tools, so `jobs` refuses there by
/// name through the shared field validation instead of
/// being silently ignored.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) const PREINSTALLIMAGE_REQUEST_FIELDS: &[&str] = &[
    "metadata",
    "release",
    "variant",
    "sbom",
    "source_date_epoch",
    "jobs",
];

/// Package-summaries enablement for a container backend:
/// the request field, or the staged stock marker
/// `repos/.pkgsummaries` judged as stock `test -e`
/// judges it (a dangling or looping marker disables
/// summaries). A marker resolving outside the staged
/// sources refuses instead of being followed: only its
/// existence is judged, never outside content.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn package_summaries_enabled(
    request: &BuildRequest,
    label: &str,
) -> Result<bool, BackendError> {
    let marker = request.sources().join("repos/.pkgsummaries");
    let staged = marker.exists();
    if staged
        && let Ok(canonical) = marker.canonicalize()
        && let Ok(root) = request.sources().canonicalize()
        && !canonical.starts_with(&root)
    {
        return Err(BackendError::Unsupported(format!(
            "{label} repos/.pkgsummaries marker escapes the staged sources; refusing"
        )));
    }
    Ok(request.package_summaries() || staged)
}

/// Dependency flags the rpm-closure image backends
/// honour, shared with the rpm backend's closure shape.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) const IMAGE_DEPENDENCY_FLAGS: &[&str] =
    &["preinstall", "noinstall", "runscripts", "vminstall"];

/// Init judgement shared by the image backends (docker,
/// kiwi, productcompose, preinstallimage): the scheduler
/// release counter shape and the sbom/annotation field
/// shapes. These backends model a cross build: a
/// metadata host_arch differing from the target plans as
/// one and no pair is allowlisted. The package backends
/// (rpm, deb, arch, apk, flatpak) refuse a differing
/// host_arch in [`validate_metadata`] instead.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_image_init(request: &BuildRequest, label: &str) -> Result<(), BackendError> {
    if !matches!(label, "docker" | "kiwi") && request.sbom().is_some() {
        return Err(BackendError::Unsupported(format!(
            "request field sbom is not supported by the {label} backend; \
             refusing instead of dropping it"
        )));
    }
    if label != "docker" && request.metadata().container_annotation().is_some() {
        return Err(BackendError::Unsupported(format!(
            "metadata container_annotation is a docker base-container input and \
             {label} does not consume it; refusing instead of dropping it"
        )));
    }
    validate_scheduler_release(request.release(), label)
}

/// Plan-time judgement shared by the image backends:
/// request shape, honoured fields and dependency flags,
/// distro settings (only `applied_settings` honoured, the
/// rest refuse naming the key), and the init judgement
/// re-checked so plan and init cannot drift.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_image_plan(
    request: &BuildRequest,
    label: &str,
    applied_settings: &[&str],
    request_fields: &[&str],
) -> Result<(), BackendError> {
    validate_request(request)?;
    buildcrab_core::backend::validate_request_fields(request, request_fields)?;
    buildcrab_core::backend::validate_dependency_flags(request, IMAGE_DEPENDENCY_FLAGS)?;
    validate_distro_settings(request, applied_settings)?;
    validate_image_init(request, label)
}

/// Install plan for an image backend over the resolved
/// rpm closure, stamping the backend's judged epoch on
/// the install steps (see [`rpm_closure_install_steps`]).
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn rpm_install_plan(
    request: &BuildRequest,
    epoch: Option<u64>,
) -> Result<buildcrab_core::install::InstallPlan, BackendError> {
    buildcrab_core::install::InstallPlan::new(rpm_closure_install_steps(request, epoch)?)
        .map_err(|error| BackendError::Unsupported(error.to_string()))
}

/// Artifact spec under the layout other directory.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn other_artifact_spec(
    request: &BuildRequest,
    kind: &str,
    glob: &str,
) -> Result<ArtifactSpec, BackendError> {
    let other = buildcrab_core::backend::posix_path(request.root_layout().other())?;
    ArtifactSpec::new(kind, format!("{other}/{glob}"))
        .map_err(|error| BackendError::Unsupported(error.to_string()))
}

/// A bare package or image name: one token, no path, no
/// glob, no leading dash or bang (the stock packdep
/// drop/conflict forms), no whitespace or control. The
/// refused value is never echoed.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_bare_name(what: &str, name: &str) -> Result<(), BackendError> {
    if name.is_empty()
        || name.starts_with(['-', '!'])
        || name.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '*' | '?' | '[' | ']')
        })
    {
        Err(BackendError::InvalidRecipe(format!(
            "{what} is not a bare name"
        )))
    } else {
        Ok(())
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Recipe path resolved against the source tree.
pub(crate) fn recipe_path(request: &BuildRequest) -> PathBuf {
    if request.recipe().is_absolute() {
        request.recipe().to_owned()
    } else {
        request.sources().join(request.recipe())
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Host directory beside the recipe: where stock looks
/// for recipe-side files such as the modulemd sidecar.
/// Lexical only -- no containment resolution -- so a
/// declaration from a parsed summary alone, carrying no
/// readable source tree, judges absent there.
pub(crate) fn host_recipe_dir(request: &BuildRequest) -> PathBuf {
    let recipe = recipe_path(request);
    match recipe.parent() {
        Some(parent) => parent.to_owned(),
        None => request.sources().to_owned(),
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The modulemd sidecar stock would stamp from `dir`, by
/// name: non-empty `_modulemd.yml`, `_modulemd.yaml`, or
/// `_modulemd.pst`, later names winning (stock `test -s`
/// order, a directory counting as present). An empty or
/// dangling entry is absent to stock and never shadows a
/// non-empty sibling.
pub(crate) fn chosen_modulemd_sidecar(dir: &Path) -> Option<&'static str> {
    let mut chosen = None;
    for name in ["_modulemd.yml", "_modulemd.yaml", "_modulemd.pst"] {
        let candidate = dir.join(name);
        if candidate
            .metadata()
            .is_ok_and(|meta| meta.len() > 0 || meta.is_dir())
        {
            chosen = Some(name);
        }
    }
    chosen
}

/// Refuse a modulemd sidecar beside the recipe in a
/// backend that does not model the module artifact:
/// stock stamps `OTHER/_modulemd.yaml` beside any recipe
/// whatever the format, so building without it would
/// silently drop the artifact stock writes. Name-only:
/// nothing is read, so the refusal holds at init before
/// any root is touched and leaks no sidecar content.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn refuse_modulemd_sidecar(
    request: &BuildRequest,
    label: &str,
) -> Result<(), BackendError> {
    refuse_modulemd_sidecar_in(&host_recipe_dir(request), label)
}

/// [`refuse_modulemd_sidecar`] for a backend whose stock
/// sidecar directory is not the recipe parent (deb: the
/// source root above `debian/control`).
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn refuse_modulemd_sidecar_in(dir: &Path, label: &str) -> Result<(), BackendError> {
    match chosen_modulemd_sidecar(dir) {
        Some(name) => Err(BackendError::Unsupported(format!(
            "{label} recipe carries non-empty {name} modulemd sidecar; \
             stock stamps OTHER/_modulemd.yaml beside any recipe and the \
             {label} backend does not model the module artifact; refusing \
             instead of dropping it"
        ))),
        None => Ok(()),
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Recipe-text bound for every backend recipe and the
/// recipe-adjacent text a backend judges whole (control,
/// series, baselibs config, generated changelog): a file
/// past it refuses naming the bound instead of
/// materialising without limit.
pub(crate) const MAX_RECIPE_TEXT_BYTES: usize = 4 * 1024 * 1024;

/// Bound for `_scmsync.obsinfo`: the file carries one
/// `mtime:` line among a few identity lines, so a file
/// past this refuses naming the bound.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
const MAX_SCM_OBSINFO_BYTES: usize = 64 * 1024;

#[cfg(any(
    feature = "obs-conversion",
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Why opening a judged regular file refused, for the
/// caller to name in its own error shape.
pub(crate) enum OpenRegularError {
    Io(std::io::Error),
    NotRegular,
}

#[cfg(any(
    feature = "obs-conversion",
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Why a bounded read refused, for the caller to name in
/// its own error shape.
pub(crate) enum BoundedReadError {
    Io(std::io::Error),
    NotRegular,
    OverBound,
}

#[cfg(any(
    feature = "obs-conversion",
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
impl From<OpenRegularError> for BoundedReadError {
    fn from(error: OpenRegularError) -> Self {
        match error {
            OpenRegularError::Io(error) => Self::Io(error),
            OpenRegularError::NotRegular => Self::NotRegular,
        }
    }
}

#[cfg(any(
    feature = "obs-conversion",
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Open `path` for reading and judge the descriptor
/// regular before returning it: on unix the open is
/// non-blocking, so a FIFO or device swapped in for the
/// judged file refuses instead of blocking the open or
/// streaming without limit. With `no_follow`, on unix a
/// final symlink refuses at the open instead of being
/// read through, however the name was swapped after any
/// earlier check; off unix `no_follow` has no open-time
/// effect, so only the caller's earlier check refuses a
/// static symlink there and a swapped-in one is read
/// through.
pub(crate) fn open_regular(
    path: &Path,
    no_follow: bool,
) -> Result<std::fs::File, OpenRegularError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
        if no_follow {
            flags |= libc::O_NOFOLLOW;
        }
        options.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = no_follow;
    let file = options.open(path).map_err(OpenRegularError::Io)?;
    if !file.metadata().map_err(OpenRegularError::Io)?.is_file() {
        return Err(OpenRegularError::NotRegular);
    }
    Ok(file)
}

#[cfg(any(
    feature = "obs-conversion",
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Read `path` whole, at most `bound` bytes, through
/// [`open_regular`]: a non-regular swap refuses at the
/// open, and growth under the read still refuses at the
/// bound.
pub(crate) fn read_bounded(
    path: &Path,
    bound: usize,
    no_follow: bool,
) -> Result<Vec<u8>, BoundedReadError> {
    use std::io::Read;
    let mut file = open_regular(path, no_follow)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(bound as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;
    if bytes.len() > bound {
        return Err(BoundedReadError::OverBound);
    }
    Ok(bytes)
}

/// Read one recipe-adjacent text file whole inside
/// [`MAX_RECIPE_TEXT_BYTES`], refusing past the bound
/// naming `what` and the bound.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn read_bounded_text(path: &Path, what: &str) -> Result<String, BackendError> {
    let bytes = read_bounded(path, MAX_RECIPE_TEXT_BYTES, false).map_err(|error| {
        BackendError::InvalidRecipe(match error {
            BoundedReadError::Io(error) => format!("cannot read {what}: {error}"),
            BoundedReadError::NotRegular => {
                format!("cannot read {what}: not a regular file")
            }
            BoundedReadError::OverBound => {
                format!("{what} is over the {MAX_RECIPE_TEXT_BYTES} byte recipe bound; refusing")
            }
        })
    })?;
    String::from_utf8(bytes).map_err(|_| {
        BackendError::InvalidRecipe(format!(
            "cannot read {what}: stream did not contain valid UTF-8"
        ))
    })
}

#[cfg(feature = "obs-conversion")]
/// Stock `changelog2spec` `.changes` selection
/// (`map_changes`): the file the converter reads for a
/// recipe stem among the `.changes` names beside it.
/// Several files are the flavour shape (one recipe per
/// flavour sharing a directory), not an ambiguity: the
/// stem is tried as `<stem>.changes`, then with its last
/// `-`/`.` component stripped, repeatedly, keeping the
/// names containing that spelling; the shortest remaining
/// name (then alphabetical) wins, and with no match at
/// any strip the shortest name overall wins. A
/// `_service:<service>:` prefix is stripped for matching
/// on both sides and the original name returned. `None`
/// only when no candidate exists.
pub(crate) fn select_changes_file(stem: &str, candidates: &[String]) -> Option<String> {
    fn stripped(name: &str) -> &str {
        match name.strip_prefix("_service:") {
            Some(rest) => match rest.rfind(':') {
                Some(index) => &rest[index + 1..],
                None => name,
            },
            None => name,
        }
    }
    fn by_length_then_name(a: &&str, b: &&str) -> std::cmp::Ordering {
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }
    // Stock builds a hash keyed by the stripped name over
    // the length-sorted candidates, so a later original
    // with the same stripped name replaces an earlier one.
    let mut sorted: Vec<&String> = candidates.iter().collect();
    sorted.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let mut by_key: BTreeMap<&str, &String> = BTreeMap::new();
    for name in sorted {
        by_key.insert(stripped(name), name);
    }
    let mut keys: Vec<&str> = by_key.keys().copied().collect();
    keys.sort_by(by_length_then_name);
    if keys.is_empty() {
        return None;
    }
    let mut remaining = keys.clone();
    if keys.len() > 1 {
        let mut file = stripped(stem).to_owned();
        while !file.is_empty() {
            let needle = format!("{file}.changes");
            let matched: Vec<&str> = keys
                .iter()
                .copied()
                .filter(|key| key.contains(&needle))
                .collect();
            if !matched.is_empty() {
                remaining = matched;
                break;
            }
            match file.rfind(['-', '.']) {
                Some(index) => file.truncate(index),
                None => break,
            }
        }
    }
    remaining.sort_by(by_length_then_name);
    by_key.get(remaining[0]).map(|name| (*name).clone())
}

#[cfg(feature = "obs-conversion")]
/// A Debian package name: at least two characters, starting
/// lowercase alphanumeric, then lowercase alphanumeric or
/// `+`, `-`, `.`. Shared with the `.changes` converter.
pub(crate) fn valid_package_name(name: &str) -> bool {
    if name.len() < 2 {
        return false;
    }
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
}

#[cfg(feature = "obs-conversion")]
pub(crate) fn parse_debian_version(version: &str) -> Option<debversion::Version> {
    let parsed = version.parse::<debversion::Version>().ok()?;
    let modelled = parsed
        .upstream_version
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
        && (parsed.epoch.is_some() || !parsed.upstream_version.contains(':'))
        && (parsed.debian_revision.is_some() || !parsed.upstream_version.ends_with('-'));
    modelled.then_some(parsed)
}

#[cfg(feature = "obs-conversion")]
/// Whether `version` is a modelled Debian version, by the
/// same narrowed `debversion` judging declaration uses.
/// Shared with the `.changes` converter.
pub(crate) fn valid_debian_version(version: &str) -> bool {
    parse_debian_version(version).is_some()
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn read_recipe(request: &BuildRequest) -> Result<String, BackendError> {
    let path = recipe_inside_sources(request)?;
    read_bounded_text(&path, "recipe")
}
#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
/// Expanded-node bound for one YAML recipe, counted
/// through anchor/alias expansion: an alias-amplified
/// recipe refuses at the bound instead of exhausting
/// memory in the materialised value.
const MAX_YAML_NODES: usize = 100_000;
#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
/// Nesting bound for one YAML recipe, counted through
/// alias expansion, so recursive walks over the parsed
/// value stay bounded too.
const MAX_YAML_DEPTH: usize = 64;

#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
/// Judge a YAML recipe against the byte, expanded-node,
/// and depth bounds before the backend materialises it.
/// The counting pass discards values as it walks, so
/// alias expansion trips the node bound during the walk
/// rather than after the expanded value exists. A syntax
/// error is not judged here: the backend parse that
/// follows reports it in its own shape.
pub(crate) fn judge_yaml_bounds(text: &str, what: &str) -> Result<(), BackendError> {
    if text.len() > MAX_RECIPE_TEXT_BYTES {
        return Err(BackendError::InvalidRecipe(format!(
            "{what}: {} bytes is over the {MAX_RECIPE_TEXT_BYTES} byte recipe bound; refusing",
            text.len()
        )));
    }
    let seed = YamlBudgetSeed {
        nodes: std::rc::Rc::new(std::cell::Cell::new(0)),
        exceeded: std::rc::Rc::new(std::cell::Cell::new(None)),
        depth: 0,
    };
    for document in yaml_serde::Deserializer::from_str(text) {
        let result =
            <YamlBudgetSeed as serde::de::DeserializeSeed>::deserialize(seed.clone(), document);
        // A parse error stops the count: the backend parse
        // reports it in its own shape, and a failing
        // document must not be recounted without limit.
        if seed.exceeded.get().is_some() || result.is_err() {
            break;
        }
    }
    match seed.exceeded.get() {
        Some("nodes") => Err(BackendError::InvalidRecipe(format!(
            "{what}: expanded node count is over the {MAX_YAML_NODES} node bound; refusing"
        ))),
        Some(_) => Err(BackendError::InvalidRecipe(format!(
            "{what}: nesting depth is over the {MAX_YAML_DEPTH} depth bound; refusing"
        ))),
        None => Ok(()),
    }
}

#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
/// Counting seed for [`judge_yaml_bounds`]: one node per
/// scalar, sequence, mapping, and tagged value, keys
/// included, depth through nesting and alias expansion.
#[derive(Clone)]
struct YamlBudgetSeed {
    nodes: std::rc::Rc<std::cell::Cell<usize>>,
    exceeded: std::rc::Rc<std::cell::Cell<Option<&'static str>>>,
    depth: usize,
}

#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
impl YamlBudgetSeed {
    fn child(&self) -> Self {
        Self {
            nodes: std::rc::Rc::clone(&self.nodes),
            exceeded: std::rc::Rc::clone(&self.exceeded),
            depth: self.depth + 1,
        }
    }
}

#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
impl<'de> serde::de::DeserializeSeed<'de> for YamlBudgetSeed {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_YAML_DEPTH {
            self.exceeded.set(Some("depth"));
            return Err(serde::de::Error::custom("yaml depth bound"));
        }
        let nodes = self.nodes.get() + 1;
        self.nodes.set(nodes);
        if nodes > MAX_YAML_NODES {
            self.exceeded.set(Some("nodes"));
            return Err(serde::de::Error::custom("yaml node bound"));
        }
        deserializer.deserialize_any(YamlBudgetVisitor { seed: self })
    }
}

#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
struct YamlBudgetVisitor {
    seed: YamlBudgetSeed,
}

#[cfg(any(feature = "rpm", feature = "flatpak", feature = "productcompose"))]
impl<'de> serde::de::Visitor<'de> for YamlBudgetVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_string<E: serde::de::Error>(self, _: String) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        <YamlBudgetSeed as serde::de::DeserializeSeed>::deserialize(self.seed, deserializer)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(self.seed.child())?.is_some() {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key_seed(self.seed.child())?.is_some() {
            map.next_value_seed(self.seed.child())?;
        }
        Ok(())
    }

    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        use serde::de::VariantAccess as _;
        let ((), variant) = data.variant_seed(self.seed.child())?;
        variant.newtype_variant_seed(self.seed.child())
    }
}

#[cfg(any(
    feature = "arch",
    feature = "rpm",
    feature = "flatpak",
    feature = "productcompose"
))]
/// Validate a URL a recipe declares for host-side
/// materialization: the core contract validation (absolute,
/// host present, no credentials, percent triplets) plus the
/// backend's scheme list. The value is never named in the
/// error: a refused URL may carry credentials. Only the
/// construct and, for a scheme refusal, the parsed scheme
/// (a plain token) are named.
pub(crate) fn validate_declared_source_url(
    what: &str,
    value: &str,
    schemes: &[&str],
) -> Result<(), BackendError> {
    // Backslash and an empty authority are forms URL parsing
    // silently rewrites onto a different URL than declared.
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
    if value.contains('\\') || authority.is_none_or(str::is_empty) {
        return Err(BackendError::Unsupported(format!(
            "{what} URL is not a valid declared URL"
        )));
    }
    buildcrab_core::contract::validate_declared_url(value).map_err(|_| {
        BackendError::Unsupported(format!("{what} URL is not a valid declared URL"))
    })?;
    let scheme = url::Url::parse(value)
        .map(|parsed| parsed.scheme().to_owned())
        .unwrap_or_default();
    if schemes.contains(&scheme.as_str()) {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!(
            "{what} URL scheme {scheme:?} is not supported"
        )))
    }
}

/// Refuse distro settings the backend does not apply, naming
/// the key. A setting the plan cannot honour is never dropped
/// unverified, whether or not the engine already checked it.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_distro_settings(
    request: &BuildRequest,
    applied: &[&str],
) -> Result<(), BackendError> {
    for key in request.distro().settings().keys() {
        if !applied.contains(&key.as_str()) {
            return Err(BackendError::Unsupported(format!(
                "distro setting {key:?} is not supported by this backend"
            )));
        }
    }
    Ok(())
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Scheduler metadata the package backends (rpm, deb,
/// arch, apk, flatpak) accept: package, disturl,
/// incarnation, buildtime and vcs are recorded identity
/// the adapter renders into `_buildenv`; the one field a
/// plan must judge is `host_arch` -- a host arch
/// differing from the target is a cross build these
/// backends do not model, refused by name instead of
/// silently building native. The image backends model
/// cross builds and judge metadata in
/// [`validate_image_init`] instead.
pub(crate) fn validate_metadata(request: &BuildRequest) -> Result<(), BackendError> {
    if request.metadata().container_annotation().is_some() {
        return Err(BackendError::Unsupported(
            "metadata container_annotation is a docker base-container input and \
             this backend does not consume it; refusing instead of dropping it"
                .into(),
        ));
    }
    if let Some(host_arch) = request.metadata().host_arch()
        && host_arch != request.arch()
    {
        return Err(BackendError::Unsupported(
            "metadata host_arch differs from the target architecture; \
             cross builds are not supported"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The OBS package identity for package-scoped buildflags:
/// the package the caller named (`--obs-package` / request
/// metadata), else the package the scheduler stamped into
/// the disturl tail
/// (`obs://host/project/repository/<srcmd5>-<package>`).
/// The recipe stem is never identity: a flavor spec stem
/// differs from the OBS package name. Unknown identity is
/// `None` and package-scoped flags refuse on it, in the
/// direction each flag's semantics demand.
pub fn package_identity<'a>(package: Option<&'a str>, disturl: Option<&'a str>) -> Option<&'a str> {
    if let Some(package) = package {
        return Some(package);
    }
    let tail = disturl?.rsplit('/').next()?;
    let (srcmd5, package) = tail.split_once('-')?;
    if srcmd5.len() == 32 && srcmd5.chars().all(|c| c.is_ascii_hexdigit()) && !package.is_empty() {
        Some(package)
    } else {
        None
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// What a backend honours beyond the scheduler/publisher
/// buildflags every backend passes. The rpm backend
/// honours changelog timestamps, `useccache` through the
/// sccache request field, and `maxjobs` against the jobs
/// field; a backend honouring none of those (deb, arch,
/// apk, flatpak, preinstallimage, productcompose in the
/// OBS adapter) takes
/// [`BuildflagPolicy::scheduler_only`], where a flag that
/// would change what the build produces refuses naming
/// it instead of dropping silently. Docker and kiwi take
/// [`BuildflagPolicy::docker`] / [`BuildflagPolicy::kiwi`]:
/// stock generates their SBOM beside the build artifacts,
/// and stock docker additionally consumes `dockerarg`
/// build arguments; both plans model the SBOM
/// generation, the docker plan also the build arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildflagPolicy {
    /// `changelogfulltimestamps` is honoured (rpm stamps
    /// the changelog heading form it selects).
    pub changelog_full_timestamps: bool,
    /// `useccache` applying to this package is honoured
    /// through sccache; otherwise it refuses when it
    /// applies (or identity is unknown, so it may apply).
    pub useccache_through_sccache: bool,
    /// `maxjobs` is honoured against the jobs field.
    pub maxjobs: bool,
    /// `excludebuild:<package>:<flavor>` naming this
    /// package with a flavor does not exclude this build
    /// (the rpm reading); otherwise the first segment
    /// naming this package refuses.
    pub excludebuild_flavor_scoped: bool,
    /// `sbom:<format>` is generated by the stock recipe
    /// beside the build artifacts (docker, kiwi). Where
    /// the plan does not model that generation
    /// ([`Self::sbom_modelled`] false) the flag refuses
    /// naming it instead of dropping silently. Where the
    /// publisher generates the repository SBOM (rpm, deb,
    /// arch, apk, flatpak, preinstallimage,
    /// productcompose) the flag passes.
    pub sbom_recipe_generated: bool,
    /// The plan models stock-recipe SBOM generation
    /// (docker, kiwi), so a modelled `sbom:<format>` passes
    /// and an unmodelled format refuses naming the flag.
    pub sbom_modelled: bool,
    /// `dockerarg:NAME=value` is consumed by the stock
    /// docker recipe as a `--build-arg` (and loaded into
    /// its recipe-expansion variables). Where the plan
    /// does not model that consumption
    /// ([`Self::dockerarg_modelled`] false) the flag
    /// refuses naming it instead of dropping silently.
    /// No other stock recipe consumes it, so it passes
    /// elsewhere.
    pub dockerarg_recipe_consumed: bool,
    /// The plan models build arguments (docker) as
    /// `--build-arg` stamps judged whole at the
    /// stock-passed shape: a bare, empty, or
    /// silently-ignored shape refuses naming the flag
    /// instead of stock dropping it.
    pub dockerarg_modelled: bool,
    /// `productcompose-buildoption:<option>` is consumed
    /// by the stock productcompose recipe as a
    /// `--build-option` stamp. Where the plan does not
    /// model that consumption it refuses naming the
    /// flag instead of dropping silently. No other
    /// stock recipe consumes it, so it passes elsewhere.
    pub productcompose_buildoption_recipe_consumed: bool,
    /// The plan models build options (productcompose)
    /// as `--build-option` stamps judged whole.
    pub productcompose_buildoption_modelled: bool,
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
impl BuildflagPolicy {
    /// The rpm backend's honoured set.
    pub const fn rpm() -> Self {
        Self {
            changelog_full_timestamps: true,
            useccache_through_sccache: true,
            maxjobs: true,
            excludebuild_flavor_scoped: true,
            sbom_recipe_generated: false,
            sbom_modelled: false,
            dockerarg_recipe_consumed: false,
            dockerarg_modelled: false,
            productcompose_buildoption_recipe_consumed: false,
            productcompose_buildoption_modelled: false,
        }
    }

    /// Scheduler/publisher flags only: everything that
    /// changes what the build produces refuses.
    pub const fn scheduler_only() -> Self {
        Self {
            changelog_full_timestamps: false,
            useccache_through_sccache: false,
            maxjobs: false,
            excludebuild_flavor_scoped: false,
            sbom_recipe_generated: false,
            sbom_modelled: false,
            dockerarg_recipe_consumed: false,
            dockerarg_modelled: false,
            productcompose_buildoption_recipe_consumed: false,
            productcompose_buildoption_modelled: false,
        }
    }

    /// The docker backend's policy: scheduler/publisher
    /// flags, with `dockerarg:NAME=value` modelled as a
    /// `--build-arg` and `sbom:<format>` modelled as
    /// SBOM generation beside the archive. The stock
    /// docker recipe generates the SBOM beside the build
    /// artifacts and passes each dockerarg as a
    /// `--build-arg`.
    pub const fn docker() -> Self {
        Self {
            changelog_full_timestamps: false,
            useccache_through_sccache: false,
            maxjobs: false,
            excludebuild_flavor_scoped: false,
            sbom_recipe_generated: true,
            sbom_modelled: true,
            dockerarg_recipe_consumed: true,
            dockerarg_modelled: true,
            productcompose_buildoption_recipe_consumed: false,
            productcompose_buildoption_modelled: false,
        }
    }

    /// The productcompose backend's policy:
    /// scheduler/publisher flags, with
    /// `productcompose-buildoption:<option>` modelled
    /// as a `--build-option` stamp.
    pub const fn productcompose() -> Self {
        Self {
            changelog_full_timestamps: false,
            useccache_through_sccache: false,
            maxjobs: false,
            excludebuild_flavor_scoped: false,
            sbom_recipe_generated: false,
            sbom_modelled: false,
            dockerarg_recipe_consumed: false,
            dockerarg_modelled: false,
            productcompose_buildoption_recipe_consumed: true,
            productcompose_buildoption_modelled: true,
        }
    }

    /// The kiwi backend's policy: scheduler/publisher
    /// flags, with `sbom:<format>` modelled as SBOM
    /// generation beside the image artifacts. The stock
    /// kiwi recipe generates the SBOM beside the build
    /// artifacts; it does not consume `dockerarg`.
    pub const fn kiwi() -> Self {
        Self {
            changelog_full_timestamps: false,
            useccache_through_sccache: false,
            maxjobs: false,
            excludebuild_flavor_scoped: false,
            sbom_recipe_generated: true,
            sbom_modelled: true,
            dockerarg_recipe_consumed: false,
            dockerarg_modelled: false,
            productcompose_buildoption_recipe_consumed: false,
            productcompose_buildoption_modelled: false,
        }
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The request facts buildflag validation judges against.
#[derive(Debug, Clone, Copy, Default)]
pub struct BuildflagContext<'a> {
    /// Package identity from [`package_identity`].
    pub package: Option<&'a str>,
    /// Sccache is enabled for this build.
    pub sccache_enabled: bool,
    /// The jobs field, for `maxjobs`.
    pub jobs: Option<u32>,
    /// Changelog text travels with the request, for
    /// `changelogfulltimestamps`.
    pub changelog_present: bool,
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The package named by a `package[:flavor]` buildflag
/// value, when every segment is nonempty; empty segments
/// are malformed. Bare-flag behaviour differs per flag and
/// stays in the callers.
fn package_flavor_package(value: &str) -> Option<&str> {
    let mut segments = value.split(':');
    let package = segments.next()?;
    (!package.is_empty() && segments.all(|segment| !segment.is_empty())).then_some(package)
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// One `dockerarg:NAME=value` value judged whole, at
/// the shape stock passes: `build-recipe-docker`
/// forwards any kv matching `[a-zA-Z0-9_]*=*` (first
/// character alphanumeric or underscore, the rest
/// free, so digit-start and dash/dot/colon names stamp
/// as stock stamps them and podman consumes them), and
/// silently ignores the rest. The silently-ignored
/// shapes (no `=`, empty or bad first character,
/// whitespace/control in the name token) refuse here
/// instead of dropping; an empty value is stock's
/// `NAME=` stamp, and a value carries no control.
pub(crate) fn parse_dockerarg(value: &str) -> Option<(&str, &str)> {
    let (name, value) = value.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphanumeric() || first == '_')
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
        || value.chars().any(char::is_control)
    {
        return None;
    }
    Some((name, value))
}

/// The `--build-arg` stamps a `buildflags` setting
/// carries for the docker plan: each
/// `dockerarg:NAME=value` in config order (duplicates
/// kept, as stock passes them; podman judges the last),
/// judged whole through [`parse_dockerarg`]. Other
/// buildflags are the shared validator's judgement, not
/// stamps. A malformed dockerarg refuses naming the
/// flag, never echoing its value.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn docker_build_args(values: &[String]) -> Result<Vec<String>, BackendError> {
    let refuse = || {
        BackendError::Unsupported(
            "buildflag dockerarg is not supported by this backend; refusing \
             instead of dropping it"
                .into(),
        )
    };
    let mut stamps = Vec::new();
    for flag in values {
        let Some(value) = flag.strip_prefix("dockerarg:") else {
            if flag == "dockerarg" {
                return Err(refuse());
            }
            continue;
        };
        if parse_dockerarg(value).is_none() {
            return Err(refuse());
        }
        stamps.push(value.to_owned());
    }
    Ok(stamps)
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The judged `container-timestamp:VALUE` buildflag the
/// stock docker and kiwi container recipes consume: a
/// numeric epoch, `source_date_epoch` (the build
/// environment epoch, carried here as the typed request
/// field), or `scm` (the `_scmsync.obsinfo` commit
/// mtime in the sources). Stock passes any other value
/// to podman verbatim, silently drops a non-numeric
/// value for kiwi, and warns-and-continues when the
/// named input is missing, building at build time
/// instead of the pinned time. Judged whole instead,
/// deliberately diverging from stock warn-and-continue:
/// only the three modelled forms pass, a numeric epoch
/// is a plausible timestamp (the
/// `source_date_epoch` ceiling; an explicit `0` pin
/// stays modelled), conflicting repeats refuse, and a
/// missing or malformed named input refuses naming the
/// flag instead of building unpinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerTimestamp {
    SourceDateEpoch,
    Scm,
    Epoch(u64),
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// 2100-01-01 UTC, the plausible-epoch ceiling the
/// request `source_date_epoch` field judges against.
const CONTAINER_TIMESTAMP_CEILING: u64 = 4_102_444_800;

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
fn parse_container_timestamp(value: Option<&str>) -> Option<ContainerTimestamp> {
    match value {
        Some("source_date_epoch") => Some(ContainerTimestamp::SourceDateEpoch),
        Some("scm") => Some(ContainerTimestamp::Scm),
        Some(value) if !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()) => value
            .parse::<u64>()
            .ok()
            .filter(|epoch| *epoch <= CONTAINER_TIMESTAMP_CEILING)
            .map(ContainerTimestamp::Epoch),
        _ => None,
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The judged container timestamp the request's
/// `buildflags` distro setting carries, if any, with
/// the whole setting validated under `policy` first so
/// a malformed sibling flag refuses at the same
/// boundary. Conflicting repeats refuse in
/// [`validate_buildflags`]; identical repeats judge as
/// one.
pub fn container_timestamp_flag(
    request: &BuildRequest,
    policy: BuildflagPolicy,
) -> Result<Option<ContainerTimestamp>, BackendError> {
    let Some(values) = request.distro().settings().get("buildflags") else {
        return Ok(None);
    };
    validate_buildflags(
        values,
        policy,
        BuildflagContext {
            package: package_identity(request.metadata().package(), request.metadata().disturl()),
            ..Default::default()
        },
    )?;
    Ok(values.iter().find_map(|flag| {
        flag.strip_prefix("container-timestamp:")
            .and_then(|value| parse_container_timestamp(Some(value)))
    }))
}

/// The `scm` input judged whole: `_scmsync.obsinfo` at
/// the sources root, a regular file (never a symlink
/// out of the sources) carrying exactly one `mtime:`
/// line with a plausible epoch. Stock takes the first
/// `mtime:` line verbatim and warns-and-continues when
/// the file is absent; a missing file, a missing or
/// repeated mtime, and a malformed epoch refuse here.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn scm_timestamp(request: &BuildRequest) -> Result<u64, BackendError> {
    let refuse = |why: &str| {
        BackendError::Unsupported(format!(
            "buildflag container-timestamp:scm {why}; refusing instead of \
             building unpinned"
        ))
    };
    let path = request.sources().join("_scmsync.obsinfo");
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| refuse("has no _scmsync.obsinfo in the sources"))?;
    if !metadata.is_file() {
        return Err(refuse("_scmsync.obsinfo is not a regular file"));
    }
    // The read itself is bounded, and on unix no-follow:
    // a name swapped for a symlink or a padded file after
    // the check above refuses instead of reading outside
    // the sources or materialising without limit. Off
    // unix the bound still applies and the check above
    // refuses a static symlink, but a swapped-in one is
    // read through.
    let bytes = read_bounded(&path, MAX_SCM_OBSINFO_BYTES, true).map_err(|error| match error {
        BoundedReadError::OverBound => refuse(&format!(
            "_scmsync.obsinfo is over the {MAX_SCM_OBSINFO_BYTES} byte bound"
        )),
        BoundedReadError::NotRegular => refuse("_scmsync.obsinfo is not a regular file"),
        BoundedReadError::Io(error) => {
            #[cfg(not(unix))]
            let _ = &error;
            #[cfg(unix)]
            if error.raw_os_error() == Some(libc::ELOOP) {
                return refuse("_scmsync.obsinfo is not a regular file");
            }
            refuse("_scmsync.obsinfo is not readable UTF-8")
        }
    })?;
    let text =
        String::from_utf8(bytes).map_err(|_| refuse("_scmsync.obsinfo is not readable UTF-8"))?;
    let mut mtime: Option<u64> = None;
    for line in text.lines() {
        let Some(value) = line.strip_prefix("mtime:") else {
            continue;
        };
        let epoch = parse_container_timestamp(Some(value.trim()))
            .and_then(|parsed| match parsed {
                ContainerTimestamp::Epoch(epoch) if epoch > 0 => Some(epoch),
                _ => None,
            })
            .ok_or_else(|| refuse("_scmsync.obsinfo mtime is not a plausible epoch"))?;
        if mtime.replace(epoch).is_some() {
            return Err(refuse("_scmsync.obsinfo repeats the mtime line"));
        }
    }
    mtime.ok_or_else(|| refuse("_scmsync.obsinfo carries no mtime line"))
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Buildflags the plan honours, shared by every backend
/// and the OBS adapter: scheduler/publisher-decided flags
/// (already reflected in the dispatch, the resolved
/// dependency set, or a later publishing/signing stage)
/// pass; flags honoured through another request field
/// pass only when that field carries them and the policy
/// honours them; anything that changes what the build
/// produces, and every unknown flag, refuses naming the
/// flag instead of building claimed with different
/// semantics. Package-scoped flags resolve identity
/// through [`package_identity`]: `excludebuild` refuses
/// unknown identity outright, while `useccache` under the
/// rpm policy treats unknown identity as applying and so
/// requires sccache enabled — both fail closed, in the
/// direction each flag's semantics demand. The refused
/// value is never echoed.
pub fn validate_buildflags(
    values: &[String],
    policy: BuildflagPolicy,
    context: BuildflagContext<'_>,
) -> Result<(), BackendError> {
    let mut full_timestamps: Option<&str> = None;
    let mut ccache_type: Option<&str> = None;
    let mut container_timestamp: Option<ContainerTimestamp> = None;
    let mut container_format: Option<&str> = None;
    let mut container_compression: Option<&str> = None;
    let mut useccache_applies = false;
    for flag in values {
        let (name, value) = match flag.split_once(':') {
            Some((name, value)) => (name, Some(value)),
            None => (flag.as_str(), None),
        };
        // A known name with a malformed value is not honoured:
        // the value shape is part of the flag, so an empty
        // argument, a non-numeric numeric flag, or a value on
        // a bare flag refuses like an unknown flag.
        let numeric = value
            .is_some_and(|value| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()));
        let argument = value.is_some_and(|value| !value.is_empty());
        let honoured = match name {
            "changelogfulltimestamps" if policy.changelog_full_timestamps => {
                full_timestamps = Some(value.unwrap_or("1"));
                matches!(value, None | Some("0" | "1"))
            }
            // Decided before dispatch or after the build:
            // meta generation, build exclusion, VM filesystem,
            // publisher diff, signing flavor, and worker idle
            // limit change nothing the backend produces here.
            "genmetaalgo" | "logidlelimit" => numeric,
            // excludebuild naming this package excludes it
            // from this repository/arch: building it claimed
            // would contradict the prjconf. Naming another
            // package does not apply here; unknown identity
            // refuses rather than guessing.
            "excludebuild" => {
                // Value is package[:flavor], as useccache:
                // a bare flag names nothing and empty
                // segments are malformed, under either
                // policy. Flavor-scoped (rpm) compares the
                // whole value, so naming this package with
                // a flavor does not exclude this build;
                // otherwise the first segment naming this
                // package refuses.
                let named = value.and_then(package_flavor_package);
                if policy.excludebuild_flavor_scoped {
                    named.is_some()
                        && context
                            .package
                            .is_some_and(|package| value != Some(package))
                } else {
                    named.is_some()
                        && context
                            .package
                            .is_some_and(|package| named != Some(package))
                }
            }
            "vmfstype" | "vmfsoptions" | "signflavor" => argument,
            // The stock docker recipe passes each
            // dockerarg:NAME=value as --build-arg and loads
            // it into its recipe-expansion variables; a
            // stock config default (TARGETARCH), not an
            // exotic shape. The docker plan models the
            // stamp, judged whole: a bare, empty, or
            // malformed shape refuses instead of stock
            // silently ignoring it. A recipe that consumes
            // it without the plan modelling the stamp
            // refuses every shape instead of dropping it.
            // No other stock recipe consumes it, so a
            // nonempty value passes under the other
            // policies.
            "dockerarg" if policy.dockerarg_modelled => {
                value.is_some_and(|value| parse_dockerarg(value).is_some())
            }
            // Consumed by the stock recipe but not modelled
            // by the plan: refuse naming the flag instead
            // of passing it through to be dropped silently,
            // mirroring the sbom recipe-generated arm below.
            "dockerarg" if policy.dockerarg_recipe_consumed => false,
            "dockerarg" => argument,
            // The stock docker recipe stamps the judged
            // value as podman --timestamp and the stock
            // kiwi container recipe as the kiwi-ng
            // SOURCE_DATE_EPOCH; no other stock recipe
            // consumes it, so a judged value passes
            // elsewhere like dockerarg. Garbage refuses
            // under every policy instead of stock passing
            // it to podman, dropping it for kiwi, or
            // warning-and-building-unpinned, and
            // conflicting repeats refuse instead of one
            // silently winning.
            "container-timestamp" => {
                let judged = parse_container_timestamp(value);
                if let Some(judged) = judged {
                    match container_timestamp {
                        Some(existing) if existing != judged => {
                            return Err(BackendError::Unsupported(
                                "buildflag container-timestamp repeats with conflicting \
                                 values; refusing instead of one silently winning"
                                    .into(),
                            ));
                        }
                        _ => container_timestamp = Some(judged),
                    }
                }
                judged.is_some()
            }
            // The stock docker recipe builds --format docker
            // unless container-build-format is exactly oci,
            // silently ignoring every other value, and saves
            // a docker archive unless
            // container-compression-format names a non-gzip
            // compression, passing any string to podman.
            // Judged whole instead: only the modelled values
            // pass, conflicting repeats refuse, and the
            // docker plan stamps the choice. No other stock
            // recipe consumes either flag, so a judged value
            // passes elsewhere like dockerarg.
            "container-build-format" => {
                let judged = matches!(value, Some("docker" | "oci"));
                if judged {
                    match container_format {
                        Some(existing) if Some(existing) != value => {
                            return Err(BackendError::Unsupported(
                                "buildflag container-build-format is not supported by this backend; \
                                 refusing instead of dropping it"
                                    .into(),
                            ));
                        }
                        _ => container_format = value,
                    }
                }
                judged
            }
            "container-compression-format" => {
                let judged = matches!(value, Some("gzip" | "zstd" | "zstd:chunked"));
                if judged {
                    match container_compression {
                        Some(existing) if Some(existing) != value => {
                            return Err(BackendError::Unsupported(
                                "buildflag container-compression-format is not supported by this backend; \
                                 refusing instead of dropping it"
                                    .into(),
                            ));
                        }
                        _ => container_compression = value,
                    }
                }
                judged
            }
            "obsgendiff" => matches!(value, None | Some("0" | "1")),
            // SBOM files for a repository are generated
            // by the publisher, and onlydirectrepos constrains
            // product composition; neither changes what
            // the backend produces for this recipe. Where
            // the stock recipe itself generates the SBOM
            // beside the artifacts, the docker and kiwi
            // plans model that generation (spdx,
            // cyclonedx, and the spdx3 format
            // generate_sbom also emits).
            "sbom" if policy.sbom_modelled => {
                matches!(value, Some("spdx" | "cyclonedx" | "spdx3"))
            }
            "sbom" if !policy.sbom_recipe_generated => {
                matches!(value, Some("spdx" | "cyclonedx"))
            }
            "productcompose-onlydirectrepos" => value.is_none(),
            // The stock productcompose recipe passes each
            // productcompose-buildoption value as
            // --build-option, in config order. Judged
            // whole: a bare, empty, dash-leading, or
            // whitespace-carrying shape refuses instead
            // of stock silently skipping it. No other
            // stock recipe consumes it, so a judged value
            // passes elsewhere.
            "productcompose-buildoption" if policy.productcompose_buildoption_modelled => value
                .is_some_and(|value| {
                    !value.is_empty()
                        && !value.starts_with('-')
                        && value.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '=')
                        })
                }),
            "productcompose-buildoption" if policy.productcompose_buildoption_recipe_consumed => {
                false
            }
            "productcompose-buildoption" => argument,
            // SLSA provenance is generated by bs_worker from
            // the buildinfo materials, not by the engine;
            // Leap enables it where Tumbleweed does not.
            "slsaprovenance" => value.is_none(),
            // setvcs asks the scheduler to set the vcs stamp,
            // consumed as the %vcs macro when present; with no
            // stamp there is nothing to define, as stock.
            "setvcs" => value.is_none(),
            // ccachetype selects the cache the scheduler
            // dispatch carries for useccache packages. It is
            // judged after the loop against whether useccache
            // applies here: a non-sccache type for this
            // package refuses, for another package it changes
            // nothing in this build.
            "ccachetype" => {
                let well_formed = argument
                    && value.is_some_and(|value| {
                        !value.contains(':')
                            && value
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    });
                if well_formed {
                    match ccache_type {
                        Some(existing) if Some(existing) != value => {
                            return Err(BackendError::Unsupported(
                                "buildflag ccachetype is not supported by this backend; \
                                 refusing instead of dropping it"
                                    .into(),
                            ));
                        }
                        _ => ccache_type = value,
                    }
                }
                well_formed
            }
            "useccache" => {
                // `useccache[:<package>[:<flavor>]]`: bare
                // applies to this build; naming a package
                // applies only when it is this one — the
                // package is the first segment only, so a
                // flavor named like this package does not
                // make another package's flag apply here.
                let named = value.map(package_flavor_package);
                let well_formed = named.is_none_or(|named| named.is_some());
                if policy.useccache_through_sccache {
                    let applies = match named {
                        None => true,
                        Some(named) => context.package.is_none_or(|package| named == Some(package)),
                    };
                    if well_formed && applies {
                        useccache_applies = true;
                    }
                    well_formed && (!applies || context.sccache_enabled)
                } else {
                    // No sccache honoured here: the flag
                    // passes only naming another package,
                    // with known identity proving it.
                    well_formed
                        && named.is_some_and(|named| {
                            context
                                .package
                                .is_some_and(|package| named != Some(package))
                        })
                }
            }
            "maxjobs" if policy.maxjobs => value
                .and_then(|value| value.parse::<u32>().ok())
                .is_some_and(|max| context.jobs.is_some_and(|jobs| jobs <= max)),
            _ => false,
        };
        if !honoured {
            // The flag name is echoed only in its identifier
            // form; a value carrying anything else is refused
            // without echo.
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(BackendError::Unsupported(format!(
                    "buildflag {name} is not supported by this backend; refusing \
                     instead of dropping it"
                )));
            }
            return Err(BackendError::Unsupported(
                "a buildflag value is not supported by this backend; refusing \
                 instead of dropping it"
                    .into(),
            ));
        }
    }
    if useccache_applies
        && let Some(cache_type) = ccache_type
        && cache_type != "sccache"
    {
        return Err(BackendError::Unsupported(
            "buildflag ccachetype is not supported by this backend; refusing \
             instead of dropping it"
                .into(),
        ));
    }
    if full_timestamps == Some("1") && context.changelog_present {
        return Err(BackendError::Unsupported(
            "buildflag changelogfulltimestamps is not supported; refusing \
             instead of stamping a different changelog heading form"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// The modelled scheduler release: the concrete counter
/// shape OBS substitutes for `<CI_CNT>.<B_CNT>` — digit
/// segments joined by single dots. Anything else (a
/// template, a hyphen, an underscore) refuses naming the
/// release, at init and again in declare/plan. Shared by
/// the backends stamping or accepting the counter
/// unstamped; `label` names the backend in the refusal.
pub fn validate_scheduler_release(release: Option<&str>, label: &str) -> Result<(), BackendError> {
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
        Some(_) => Err(BackendError::Unsupported(format!(
            "{label} release stamp is not a modelled scheduler counter \
             (digit segments joined by dots)"
        ))),
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
/// Whether a concrete release matches a buildconfig Release
/// template: `<CI_CNT>`/`<B_CNT>` placeholders consume digit
/// runs, every other character is literal. Any other
/// placeholder form does not match.
pub(crate) fn release_template_matches(template: &str, release: &str) -> bool {
    let mut rest = release;
    let mut template = template;
    loop {
        match template.find('<') {
            None => return template == rest,
            Some(index) => {
                let (literal, placeholder) = template.split_at(index);
                let Some(stripped) = rest.strip_prefix(literal) else {
                    return false;
                };
                rest = stripped;
                let Some(end) = placeholder.find('>') else {
                    return false;
                };
                if !matches!(&placeholder[..=end], "<CI_CNT>" | "<B_CNT>") {
                    return false;
                }
                let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
                if digits == 0 {
                    return false;
                }
                rest = &rest[digits..];
                template = &placeholder[end + 1..];
            }
        }
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_request(request: &BuildRequest) -> Result<(), BackendError> {
    buildcrab_core::backend::validate_request_shape(request)
}

/// Declaration names are unique: a repeated field, package, or
/// input name is ambiguous (first-wins lookups would silently
/// drop the rest), so it is refused naming the duplicate.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn check_unique(
    seen: &mut HashSet<String>,
    what: &str,
    name: &str,
) -> Result<(), BackendError> {
    if seen.insert(name.to_owned()) {
        Ok(())
    } else {
        Err(BackendError::InvalidRecipe(format!("{what}: duplicate")))
    }
}

/// A declared file name must be one bare component: no path
/// separators, no `.`/`..`, not empty, and not option- or
/// glob-shaped (leading `-`, any of `*?[]{}` — the core
/// artifact-glob syntax): declared names are materialized
/// host-side and reach argv and artifact lists.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_bare_filename(what: &str, name: &str) -> Result<(), BackendError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.starts_with('-')
        || name.contains(['*', '?', '[', ']', '{', '}'])
        || matches!(name, "." | "..")
    {
        Err(BackendError::InvalidRecipe(format!(
            "{what} is not a bare filename"
        )))
    } else {
        Ok(())
    }
}

#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn validate_recipe_name(
    request: &BuildRequest,
    expected: &str,
) -> Result<(), BackendError> {
    buildcrab_core::backend::validate_recipe_name(request, expected)
}

/// Source-tree-relative recipe directory inside the staged root:
/// the engine stages the source tree under the layout sources
/// directory, so build steps work there.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn staged_recipe_dir(request: &BuildRequest) -> PathBuf {
    let sources = request.root_layout().sources();
    // An absolute recipe inside an absolute source tree stages by
    // its source-tree-relative directory; one that cannot be
    // reduced lexically keeps its absolute parent, which the
    // root-relative path validation then refuses.
    let recipe = request.recipe();
    let relative = if recipe.is_absolute() {
        recipe.strip_prefix(request.sources()).unwrap_or(recipe)
    } else {
        recipe
    };
    match relative.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let mut dir = sources.to_owned();
            for component in parent.components() {
                match component {
                    Component::Normal(part) => dir.push(part),
                    Component::CurDir => {}
                    _ => return sources.join(parent),
                }
            }
            dir
        }
        _ => sources.to_owned(),
    }
}

/// A build step carrying a typed image operation: the
/// executor runs the operation in the engine process,
/// and the command carries only the operation name as
/// typed argv for plan display.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn operation_step(
    id: &str,
    operation: buildcrab_core::image_operation::ImageOperation,
) -> Result<Step, BackendError> {
    operation_step_as(id, operation, RunAs::Root)
}

/// An image-operation step declaring `run_as`: the
/// engine logic stays in the engine process, while
/// the operation's external tools spawn as that
/// identity and its published files belong to it.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn operation_step_as(
    id: &str,
    operation: buildcrab_core::image_operation::ImageOperation,
    run_as: RunAs,
) -> Result<Step, BackendError> {
    Ok(Step::new(
        id,
        buildcrab_core::Stage::Build,
        BuildCommand::new_typed(
            "buildcrab-image-operation",
            vec![StepText::literal(operation.name())],
        )?,
    )
    .with_run_as(run_as)
    .with_image_operation(operation))
}

/// Posix workdir for a root-relative directory. The
/// empty path and `.` name the root itself, represented
/// explicitly as `/` instead of refusing through the
/// component-clean path judgement.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn workdir(directory: &Path) -> Result<buildcrab_core::runner::PosixPath, BackendError> {
    if directory.as_os_str().is_empty() || directory.as_os_str() == "." {
        return Ok(buildcrab_core::runner::PosixPath::root());
    }
    buildcrab_core::runner::PosixPath::new(format!(
        "/{}",
        buildcrab_core::backend::posix_path(directory)?
    ))
    .map_err(|error| BackendError::Unsupported(error.to_string()))
}

/// Whether the request explicitly selects provider-owns-root.
/// Init validation judges provider-only refusals only then; a
/// plan in that mode re-checks through the same helpers.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_mode_requested(request: &BuildRequest) -> bool {
    request.execution_mode() == Some(ExecutionMode::ProviderOwnsRoot)
}

/// Provider-owns-root request judgement shared by the wrapper
/// backends, returning the resolved local package files as
/// root-relative paths for the wrapper's local-package flag
/// (`sbuild --extra-package`, `makechrootpkg -I`, flatpak
/// `--bundle`); `flag` is `None` where the wrapper has no
/// such flag (`abuild rootbld`, flatpak with no resolved
/// dependencies), and any resolved dependency then refuses
/// naming it. The wrapper resolves and installs its
/// own dependencies from its repositories, so dependency
/// flags selecting engine install phases or staging
/// (`preinstall`, `vminstall`, `runscripts`, `noinstall`,
/// `installonly`, `sysroot`) refuse naming the flag, a
/// resolved dependency without a location refuses (the
/// wrapper is never handed a bare name to fetch), and a
/// location must be a component-clean root-relative path:
/// staging is skipped in this mode, so the caller places
/// local packages under the root layout, as it places the
/// source tree at the layout sources directory. Sccache,
/// materialized URL inputs, and a root preparation other
/// than init are engine-root preparation and refuse naming
/// the field.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_local_packages(
    request: &BuildRequest,
    label: &str,
    flag: Option<&str>,
) -> Result<Vec<PathBuf>, BackendError> {
    if request.root_preparation() != RootPreparation::Init {
        return Err(BackendError::Unsupported(format!(
            "root preparation {} cannot be honoured in provider-owns-root mode",
            request.root_preparation().name()
        )));
    }
    if buildcrab_core::sccache::enabled(request) {
        return Err(BackendError::Unsupported(format!(
            "sccache cannot be honoured in provider-owns-root mode for {label}: \
             cache directory and archive staging are engine-root preparation"
        )));
    }
    if !request.materialized_inputs().is_empty() {
        return Err(BackendError::Unsupported(format!(
            "materialized inputs cannot be honoured in provider-owns-root mode \
             for {label}: staging is skipped, so no materialized file reaches \
             the wrapper"
        )));
    }
    let mut packages = Vec::new();
    for dependency in request.dependencies().iter() {
        for (name, set) in [
            ("preinstall", dependency.is_preinstall()),
            ("vminstall", dependency.is_vminstall()),
            ("runscripts", dependency.is_runscripts()),
            ("noinstall", dependency.is_noinstall()),
            ("installonly", dependency.is_installonly()),
            ("sysroot", dependency.is_sysroot()),
        ] {
            if set {
                return Err(BackendError::Unsupported(format!(
                    "dependency {:?} sets {name}, which cannot be honoured in \
                     provider-owns-root mode for {label}: the wrapper installs \
                     its own dependencies, with no engine install phase or staging",
                    dependency.name()
                )));
            }
        }
        let Some(flag) = flag else {
            return Err(BackendError::Unsupported(format!(
                "resolved dependency {:?} cannot be honoured in \
                 provider-owns-root mode for {label}: the wrapper has no \
                 local-package flag and resolves its own dependencies",
                dependency.name()
            )));
        };
        let Some(location) = dependency.location() else {
            return Err(BackendError::Unsupported(format!(
                "resolved dependency {:?} has no location; in \
                 provider-owns-root mode for {label} a resolved dependency \
                 reaches the wrapper only as a local package file through {flag}",
                dependency.name()
            )));
        };
        // The location names a file under the root layout, in
        // the same root-relative form artifact specs use; an
        // absolute or escaping caller-side path names nothing
        // the wrapper step can see.
        buildcrab_core::backend::posix_path(location).map_err(|_| {
            BackendError::Unsupported(format!(
                "resolved dependency {:?} location is not a root-relative \
                 path under the layout; in provider-owns-root mode for \
                 {label} local packages stand under the root for {flag}",
                dependency.name()
            ))
        })?;
        packages.push(location.to_owned());
    }
    Ok(packages)
}

/// A declaration carrying a URL input cannot plan in
/// provider-owns-root mode: the engine stages no materialized
/// file beside the recipe, and the wrapper is never left to
/// fetch the declared URL itself.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_declaration_check(
    declaration: &Declaration,
    label: &str,
) -> Result<(), BackendError> {
    for input in declaration.inputs.iter() {
        if matches!(input.source, InputSource::Url(_)) {
            return Err(BackendError::Unsupported(format!(
                "declared URL input {:?} cannot be honoured in \
                 provider-owns-root mode for {label}: staging is skipped, \
                 so no materialized file reaches the wrapper",
                input.name
            )));
        }
    }
    Ok(())
}

/// Root-relative path argument for a wrapper step: the
/// executor resolves it against the root as the step sees it,
/// never the host layout root.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_root_arg(path: &Path) -> Result<StepText, BackendError> {
    Ok(StepText::root_path(workdir(path)?))
}

/// `--flag=<root-relative path>` wrapper argument.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_root_option(flag: &str, path: &Path) -> Result<StepText, BackendError> {
    Ok(StepText::literal_then_root_path(
        format!("{flag}="),
        workdir(path)?,
    ))
}

/// The layout directories a provider plan writes under. The
/// engine creates no layout directories in this mode, so the
/// plan creates its own artifact/build directories before the
/// wrapper runs; root preparation itself stays the wrapper's.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_dirs_step(directories: &[PathBuf]) -> Result<Step, BackendError> {
    let mut args = vec![StepText::literal("-p")];
    for directory in directories {
        args.push(provider_root_arg(directory)?);
    }
    Ok(Step::build(
        "provider-dirs",
        BuildCommand::new_typed("mkdir", args)?,
    ))
}

/// Artifact spec under a layout directory.
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_spec(
    directory: &Path,
    kind: &str,
    glob: &str,
    optional: bool,
) -> Result<ArtifactSpec, BackendError> {
    let pattern = format!("{}/{glob}", buildcrab_core::backend::posix_path(directory)?);
    let spec = ArtifactSpec::new(kind, pattern)
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    Ok(if optional { spec.optional() } else { spec })
}

/// A provider-owns-root plan: build steps and artifact specs
/// only. No install steps (the wrapper installs its own
/// dependencies), no staging, config files, or plan
/// directories (the engine skips all three in this mode, so
/// carrying them would silently drop them).
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
#[cfg(any(
    feature = "rpm",
    feature = "deb",
    feature = "arch",
    feature = "apk",
    feature = "flatpak",
    feature = "docker",
    feature = "kiwi",
    feature = "productcompose",
    feature = "preinstallimage"
))]
pub(crate) fn provider_plan(
    declaration: Declaration,
    build_steps: Vec<Step>,
    artifact_specs: Vec<ArtifactSpec>,
) -> Result<BuildPlan, BackendError> {
    let plan = BuildPlan::new(declaration, ExecutionMode::ProviderOwnsRoot)
        .with_build_steps(build_steps)
        .with_artifact_specs(artifact_specs);
    plan.validate()?;
    Ok(plan)
}

#[cfg(all(
    test,
    any(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    )
))]
pub(crate) fn test_root() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\build\root")
    } else {
        PathBuf::from("/build/root")
    }
}

/// Engine-side bind source for recording executor tests. This
/// is not the host layout root: `build_invocation` requires a
/// leading `/` on every platform, including Windows.
#[cfg(all(
    test,
    any(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    )
))]
pub(crate) fn test_engine_root() -> PathBuf {
    PathBuf::from("/srv/root")
}

#[cfg(all(
    test,
    any(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    )
))]
pub(crate) fn test_request(
    recipe: &str,
    sources: PathBuf,
    arch: &str,
    distro: &str,
) -> BuildRequest {
    use buildcrab_core::contract::{DistroConfig, RootLayout};
    BuildRequest::new(
        None,
        recipe,
        sources,
        arch,
        DistroConfig::new(distro).unwrap(),
        RootLayout::new(test_root()).unwrap(),
    )
    .unwrap()
}

/// Run plan steps through a container executor whose mount
/// point is not expansion-safe, recording invocations. Backends
/// whose argv/environment carry no root-relative path (deb and
/// Arch always; flatpak with no resolved runtime/SDK
/// dependency: relative argv, typed workdir) run unchanged;
/// apk, rpm, and flatpak with a resolved pair (its pinned
/// installation-directory environment) refuse in their own
/// tests.
#[cfg(all(
    test,
    any(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    )
))]
pub(crate) fn run_steps_under_expansion_unsafe_mount(
    steps: &[buildcrab_core::install::Step],
    mount: &str,
) -> Vec<buildcrab_core::runner::Invocation> {
    use std::sync::{Arc, Mutex};

    use buildcrab_core::install::StepExecutor;
    use buildcrab_core::runner::{
        BuildUser, ContainerEngine, ContainerExecutor, Invocation, PosixPath, ProcessError,
        ProcessExecutor, ProcessOutcome, RootSpec,
    };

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
        test_engine_root(),
        "buildhost",
        BuildUser::abuild(1000, 1000).unwrap(),
    )
    .unwrap()
    .with_mount_point(PosixPath::new(mount).unwrap())
    .unwrap();
    let mut executor = ContainerExecutor::new(
        ContainerEngine::Podman,
        "example.invalid/build:latest",
        root,
        Box::new(recording.clone()),
    )
    .unwrap();
    for step in steps {
        executor.run_step(step, None).unwrap();
    }
    recording.0.lock().unwrap().clone()
}

#[cfg(all(
    test,
    any(feature = "rpm", feature = "flatpak", feature = "productcompose")
))]
mod tests {
    use super::*;
    use buildcrab_core::backend::validate_dependency_flags;
    use std::path::PathBuf;

    fn request(arch: &str, distro: &str) -> BuildRequest {
        test_request("recipe", PathBuf::from("."), arch, distro)
    }

    #[test]
    fn reproducible_step_env_preserves_backend_epoch_rules() {
        use buildcrab_core::reproducible::{
            deb_changelog_profile_environment, deb_profile_environment, kiwi_profile_environment,
        };
        let rendered = |env: BTreeMap<String, StepText>| {
            env.into_iter()
                .map(|(key, value)| (key, value.resolve("")))
                .collect::<BTreeMap<String, String>>()
        };
        // No judged epoch: the no-epoch environment stands
        // (empty for kiwi, the changelog profile for deb).
        assert!(
            reproducible_step_env(
                None,
                kiwi_profile_environment,
                BTreeMap::new,
                ZeroEpoch::StampOnly,
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            rendered(
                reproducible_step_env(
                    None,
                    deb_profile_environment,
                    deb_changelog_profile_environment,
                    ZeroEpoch::Profile,
                )
                .unwrap()
            ),
            deb_changelog_profile_environment()
        );
        // Explicit zero: kiwi stamps the epoch alone, deb
        // arms its profile at zero.
        assert_eq!(
            rendered(
                reproducible_step_env(
                    Some(0),
                    kiwi_profile_environment,
                    BTreeMap::new,
                    ZeroEpoch::StampOnly,
                )
                .unwrap()
            ),
            BTreeMap::from([("SOURCE_DATE_EPOCH".to_owned(), "0".to_owned())])
        );
        assert_eq!(
            rendered(
                reproducible_step_env(
                    Some(0),
                    deb_profile_environment,
                    deb_changelog_profile_environment,
                    ZeroEpoch::Profile,
                )
                .unwrap()
            ),
            deb_profile_environment(0).unwrap()
        );
        // A judged epoch arms the profile exactly.
        assert_eq!(
            rendered(
                reproducible_step_env(
                    Some(1_767_225_600),
                    kiwi_profile_environment,
                    BTreeMap::new,
                    ZeroEpoch::StampOnly,
                )
                .unwrap()
            ),
            kiwi_profile_environment(1_767_225_600).unwrap()
        );
    }

    #[test]
    fn workdir_names_the_root_explicitly() {
        assert_eq!(workdir(Path::new("")).unwrap().as_str(), "/");
        assert_eq!(workdir(Path::new(".")).unwrap().as_str(), "/");
        assert_eq!(workdir(Path::new("usr/src")).unwrap().as_str(), "/usr/src");
        assert!(workdir(Path::new("../escape")).is_err());
    }

    #[test]
    fn rpm_closure_install_steps_carry_the_canonical_epoch_environment() {
        use buildcrab_core::contract::DependencyRef;
        let dependency = |name: &str, preinstall: bool| {
            DependencyRef::new(name)
                .unwrap()
                .with_location(format!("deps/{name}.rpm"))
                .unwrap()
                .with_preinstall(preinstall)
        };
        let request = request("x86_64", "openSUSE:Factory")
            .with_dependencies(
                [dependency("bash", true), dependency("coreutils", false)]
                    .into_iter()
                    .collect(),
            )
            .unwrap();
        // No judged epoch: no step environment and the
        // stock rpm command shape on either phase.
        let steps = rpm_closure_install_steps(&request, None).unwrap();
        assert_eq!(steps.len(), 2);
        for step in &steps {
            assert!(step.env.is_empty(), "{} env", step.id);
            assert_eq!(step.command.program(), "rpm", "{}", step.id);
            assert!(step.umask.is_none(), "{} umask", step.id);
        }
        // Judged epoch with no declared epoch beside it
        // (the kiwi container-timestamp flag shape): both
        // phases carry the canonical environment, so
        // scriptlets in the bulk transaction see judged
        // values, not ambient. A declared epoch judged
        // the same way stamps identically.
        let steps = rpm_closure_install_steps(&request, Some(1_767_225_600)).unwrap();
        assert_eq!(steps.len(), 2);
        for step in &steps {
            // The transaction declares the canonical
            // umask, so scriptlet-created modes follow
            // the profile, not the ambient umask; the
            // command stays the stock rpm argv.
            assert_eq!(step.command.program(), "rpm", "{}", step.id);
            assert_eq!(step.umask, Some(0o022), "{} umask", step.id);
            for (key, expected) in
                buildcrab_core::reproducible::canonical_build_environment(1_767_225_600).unwrap()
            {
                assert_eq!(
                    step.env.get(&key).map(|value| value.resolve("")),
                    Some(expected.to_owned()),
                    "{} {key}",
                    step.id
                );
            }
        }
        // Explicit zero epoch: the stock stamp alone on
        // both phases, no profile armed and no umask pin.
        let steps = rpm_closure_install_steps(&request, Some(0)).unwrap();
        assert_eq!(steps.len(), 2);
        for step in &steps {
            assert_eq!(step.command.program(), "rpm", "{}", step.id);
            assert_eq!(
                step.env
                    .get("SOURCE_DATE_EPOCH")
                    .map(|value| value.resolve("")),
                Some("0".to_owned()),
                "{} env",
                step.id
            );
            assert!(!step.env.contains_key("TZ"), "{} env", step.id);
            assert!(step.umask.is_none(), "{} umask", step.id);
        }
    }

    #[test]
    fn container_annotation_refuses_on_non_docker_backends() {
        use buildcrab_core::contract::{BuildMetadata, ContainerAnnotation};
        let annotation = ContainerAnnotation::new(
            vec![],
            Some("registry.example.invalid/base:1.2".into()),
            None,
            None,
        )
        .unwrap();
        let request = request("x86_64", "openSUSE:Factory")
            .with_metadata(BuildMetadata::default().with_container_annotation(annotation));
        // Docker consumes the annotation; every other
        // backend refuses it by name instead of dropping
        // it silently.
        assert!(validate_image_init(&request, "docker").is_ok());
        for label in ["kiwi", "preinstallimage", "productcompose"] {
            let error = validate_image_init(&request, label).unwrap_err();
            assert!(
                error.to_string().contains("container_annotation"),
                "{label}: {error}"
            );
        }
        let error = validate_metadata(&request).unwrap_err();
        assert!(
            error.to_string().contains("container_annotation"),
            "{error}"
        );
    }

    #[test]
    fn recipe_and_scm_reads_refuse_past_their_bounds() {
        // A recipe past the shared recipe-text bound
        // refuses naming the bound instead of
        // materialising whole, whatever the backend; a
        // recipe at the bound reads whole. The scm
        // obsinfo is one mtime line: a padded file past
        // its bound and a symlinked obsinfo refuse
        // instead of being read through.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-bounded-reads-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let request = test_request("recipe", dir.clone(), "x86_64", "openSUSE:Factory");
        std::fs::write(dir.join("recipe"), "x".repeat(MAX_RECIPE_TEXT_BYTES)).unwrap();
        assert_eq!(read_recipe(&request).unwrap().len(), MAX_RECIPE_TEXT_BYTES);
        std::fs::write(dir.join("recipe"), "x".repeat(MAX_RECIPE_TEXT_BYTES + 1)).unwrap();
        let error = read_recipe(&request).map(|text| text.len()).unwrap_err();
        assert!(error.to_string().contains("byte"), "{error}");
        assert!(error.to_string().contains("bound"), "{error}");
        std::fs::write(
            dir.join("_scmsync.obsinfo"),
            format!("mtime: 1767225600\n# {}\n", "x".repeat(128 * 1024)),
        )
        .unwrap();
        let error = scm_timestamp(&request).unwrap_err();
        assert!(error.to_string().contains("_scmsync.obsinfo"), "{error}");
        assert!(error.to_string().contains("bound"), "{error}");
        #[cfg(unix)]
        {
            std::fs::remove_file(dir.join("_scmsync.obsinfo")).unwrap();
            std::fs::write(dir.join("outside.obsinfo"), "mtime: 1767225600\n").unwrap();
            std::os::unix::fs::symlink(dir.join("outside.obsinfo"), dir.join("_scmsync.obsinfo"))
                .unwrap();
            assert!(scm_timestamp(&request).is_err());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn yaml_bounds_judge_bytes_nodes_and_depth() {
        // A small recipe passes; a syntax error is left
        // for the backend parse to report; bytes, alias
        // expansion, and nesting past their bounds refuse
        // naming the bound.
        assert!(judge_yaml_bounds("name: example\n", "test YAML").is_ok());
        assert!(judge_yaml_bounds("name: [unclosed\n", "test YAML").is_ok());
        let big = "x".repeat(MAX_RECIPE_TEXT_BYTES + 1);
        let error = judge_yaml_bounds(&big, "test YAML").unwrap_err();
        assert!(error.to_string().contains("byte recipe bound"), "{error}");
        let anchored = vec!["\"lol\""; 1000].join(", ");
        let mut text = format!("xa: &a [{anchored}]\n");
        let mut previous = "a";
        for name in ["b", "c", "d"] {
            let aliases = vec![format!("*{previous}"); 9].join(", ");
            text.push_str(&format!("x{name}: &{name} [{aliases}]\n"));
            previous = name;
        }
        let error = judge_yaml_bounds(&text, "test YAML").unwrap_err();
        assert!(error.to_string().contains("node bound"), "{error}");
        let deep = format!("x: {}{}\n", "[".repeat(100), "]".repeat(100));
        let error = judge_yaml_bounds(&deep, "test YAML").unwrap_err();
        assert!(error.to_string().contains("depth bound"), "{error}");
        // Anchors within the bounds still pass.
        assert!(judge_yaml_bounds("x: &a [1, 2]\ny: *a\n", "test YAML").is_ok());
    }

    #[test]
    fn tokens_are_plain_lowercase_segments() {
        for token in [
            "x86_64",
            "amd64",
            "aarch64",
            "x86_64_v3",
            "trixie",
            "alpine-3.22",
        ] {
            assert!(
                validate_request(&request(token, "trixie")).is_ok(),
                "{token}"
            );
        }
        for token in [
            "Alpine",
            "X86_64",
            "alpine..3",
            "alpine-",
            "-alpine",
            "alpine.",
            "a--b",
            "a__b",
            "a.-b",
            "a+",
            "..",
            "a/b",
        ] {
            // Refused at request construction or at backend
            // validation; either way it never validates.
            let refused = BuildRequest::new(
                None,
                "recipe",
                PathBuf::from("."),
                token,
                buildcrab_core::contract::DistroConfig::new("trixie").unwrap(),
                buildcrab_core::contract::RootLayout::new(test_root()).unwrap(),
            )
            .map(|request| validate_request(&request).is_ok())
            .unwrap_or(false);
            let refused = !refused;
            assert!(refused, "{token}");
        }
    }

    #[test]
    fn token_validation_never_echoes_the_value() {
        let error = validate_request(&request("S3cr3tvalue", "trixie")).unwrap_err();
        assert!(!error.to_string().contains("S3cr3tvalue"), "{error}");
        assert!(error.to_string().contains("target architecture"), "{error}");
    }

    #[test]
    fn bare_filenames_reject_paths_and_option_like_names() {
        for name in ["fix.patch", ".SRCINFO", "hello_1.0-1_amd64.deb"] {
            assert!(validate_bare_filename("name", name).is_ok(), "{name}");
        }
        for name in [
            "", ".", "..", "a/b", "a\\b", "-foo", "*", "a*b", "a?b", "a[1]b", "a]b", "a{b,c}d",
            "a}b",
        ] {
            assert!(validate_bare_filename("name", name).is_err(), "{name}");
        }
    }

    #[test]
    fn declared_source_url_validation_never_echoes_credentials() {
        assert!(
            validate_declared_source_url("source", "https://example.org/a.tar.gz", &["https"])
                .is_ok()
        );
        for url in [
            "https://user:secret@example.org/a.tar.gz",
            "https://@example.org/a.tar.gz",
            "https:///a.tar.gz",
            "https://example.org\\a.tar.gz",
            "https://example.org/%{name}.tar.gz",
        ] {
            let error = validate_declared_source_url("source", url, &["https"]).unwrap_err();
            let message = error.to_string();
            assert!(!message.contains("secret"), "{message}");
            assert!(!message.contains("user"), "{message}");
            assert!(message.contains("source"), "{message}");
        }
        let error =
            validate_declared_source_url("source", "ftp://example.org/a.tar.gz", &["https"])
                .unwrap_err();
        assert!(error.to_string().contains("ftp"), "{error}");
    }

    #[test]
    fn distro_settings_and_flag_combinations_fail_closed() {
        use buildcrab_core::contract::{DependencyRef, DistroConfig};
        let request = request("amd64", "trixie").with_distro(
            DistroConfig::new("trixie")
                .unwrap()
                .with_setting("prefer", vec!["gcc".into()])
                .unwrap(),
        );
        let error = validate_distro_settings(&request, &[]).unwrap_err();
        assert!(error.to_string().contains("prefer"), "{error}");
        assert!(validate_distro_settings(&request, &["prefer"]).is_ok());

        let dependency = DependencyRef::new("gcc")
            .unwrap()
            .with_noinstall(true)
            .with_runscripts(true);
        let request = request
            .with_dependencies([dependency].into_iter().collect())
            .unwrap();
        let error = validate_dependency_flags(&request, &["noinstall", "runscripts"]).unwrap_err();
        assert!(error.to_string().contains("runscripts"), "{error}");
    }

    #[cfg(all(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    ))]
    #[test]
    fn sccache_capability_declared_for_stock_recipe_types_only() {
        use buildcrab_core::backend::RecipeBackend;
        // Stock obs-build enables the compiler cache for arch,
        // spec, and dsc recipes only.
        assert!(RpmBackend::new().capabilities().contains(&"sccache"));
        assert!(DebBackend::new().capabilities().contains(&"sccache"));
        assert!(ArchBackend::new().capabilities().contains(&"sccache"));
        assert!(!ApkBackend::new().capabilities().contains(&"sccache"));
        assert!(
            !FlatpakBackend::default()
                .capabilities()
                .contains(&"sccache")
        );
        for fields in [
            RpmBackend::new().supported_request_fields(),
            DebBackend::new().supported_request_fields(),
            ArchBackend::new().supported_request_fields(),
        ] {
            assert!(fields.contains(&"sccache_store"), "{fields:?}");
            assert!(fields.contains(&"sccache_create_archive"), "{fields:?}");
        }
    }

    #[cfg(all(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    ))]
    #[test]
    fn sbom_request_field_honoured_by_docker_and_kiwi_only() {
        use buildcrab_core::backend::RecipeBackend;
        // The sbom dist/configdir field rides the image
        // field list for docker and kiwi (the kiwi
        // container generation stock passes it to; the
        // kiwi backend judges consumption whole); every
        // other image backend refuses it by name at
        // init/plan, and no other backend declares the
        // field, so the shared field validation refuses
        // it there instead of dropping.
        let request = request("x86_64", "openSUSE:Factory").with_sbom(
            buildcrab_core::contract::SbomConfig::new("tumbleweed", "/usr/lib/build/configs")
                .unwrap(),
        );
        assert!(validate_image_init(&request, "docker").is_ok());
        assert!(validate_image_init(&request, "kiwi").is_ok());
        for label in ["preinstallimage", "productcompose"] {
            let error = validate_image_init(&request, label).unwrap_err();
            assert!(error.to_string().contains("sbom"), "{label}: {error}");
            let error =
                validate_image_plan(&request, label, &[], IMAGE_EPOCH_REQUEST_FIELDS).unwrap_err();
            assert!(error.to_string().contains("sbom"), "{label}: {error}");
        }
        for fields in [
            RpmBackend::new().supported_request_fields(),
            DebBackend::new().supported_request_fields(),
            ArchBackend::new().supported_request_fields(),
            ApkBackend::new().supported_request_fields(),
            FlatpakBackend::default().supported_request_fields(),
        ] {
            assert!(!fields.contains(&"sbom"), "{fields:?}");
        }
        assert!(
            DockerBackend::new()
                .supported_request_fields()
                .contains(&"sbom")
        );
        assert!(
            KiwiBackend::new()
                .supported_request_fields()
                .contains(&"sbom")
        );
    }

    #[cfg(all(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    ))]
    #[test]
    fn jobs_request_field_honoured_or_refused_per_backend() {
        use buildcrab_core::backend::RecipeBackend;
        // jobs is consumed by the package backends and by
        // preinstallimage compression; the image backends
        // with no modelled parallelism refuse it by name
        // through the shared field validation instead of
        // silently ignoring it.
        for fields in [
            RpmBackend::new().supported_request_fields(),
            DebBackend::new().supported_request_fields(),
            ArchBackend::new().supported_request_fields(),
            ApkBackend::new().supported_request_fields(),
            FlatpakBackend::default().supported_request_fields(),
            crate::preinstallimage::PreinstallImageBackend::new().supported_request_fields(),
        ] {
            assert!(fields.contains(&"jobs"), "{fields:?}");
        }
        for fields in [
            DockerBackend::new().supported_request_fields(),
            KiwiBackend::new().supported_request_fields(),
            crate::productcompose::ProductComposeBackend::new().supported_request_fields(),
        ] {
            assert!(!fields.contains(&"jobs"), "{fields:?}");
        }
        let request =
            request("x86_64", "openSUSE:Factory").with_jobs(std::num::NonZeroU32::new(4).unwrap());
        let error = buildcrab_core::backend::validate_request_fields(
            &request,
            KiwiBackend::new().supported_request_fields(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("jobs"), "{error}");
    }

    #[test]
    fn buildflag_policies_fail_closed_per_backend() {
        let flags = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>()
        };
        let known = BuildflagContext {
            package: Some("demo"),
            sccache_enabled: true,
            jobs: Some(4),
            changelog_present: false,
        };
        let unknown = BuildflagContext {
            package: None,
            ..known
        };
        // Scheduler/publisher flags pass under both policies.
        for policy in [BuildflagPolicy::rpm(), BuildflagPolicy::scheduler_only()] {
            assert!(
                validate_buildflags(
                    &flags(&[
                        "genmetaalgo:1",
                        "vmfstype:ext4",
                        "dockerarg:TARGETARCH=amd64",
                        "sbom:spdx",
                        "setvcs",
                        "excludebuild:other",
                        "excludebuild:other:flavor",
                        "useccache:other:flavor",
                        "ccachetype:sccache",
                    ]),
                    policy,
                    known,
                )
                .is_ok(),
                "{policy:?}"
            );
            // Unknown, malformed, and this-package exclusion
            // refuse under both, without echoing the value.
            for flag in [
                "frobnicate:secret-value",
                "genmetaalgo:",
                "excludebuild:demo",
                "excludebuild:",
                "excludebuild:demo:",
                "excludebuild::flavor",
                "useccache:demo:",
                "useccache::flavor",
                "ccachetype:a:b",
            ] {
                let error = validate_buildflags(&flags(&[flag]), policy, known).unwrap_err();
                assert!(!error.to_string().contains("secret"), "{error}");
            }
            assert!(validate_buildflags(&flags(&["excludebuild:other"]), policy, unknown).is_err());
            assert!(
                validate_buildflags(
                    &flags(&["ccachetype:sccache", "ccachetype:ccache"]),
                    policy,
                    known,
                )
                .is_err()
            );
        }
        // Rpm-only honoured set.
        let rpm = BuildflagPolicy::rpm();
        assert!(validate_buildflags(&flags(&["useccache:demo"]), rpm, known).is_ok());
        assert!(validate_buildflags(&flags(&["useccache"]), rpm, unknown).is_ok());
        assert!(validate_buildflags(&flags(&["maxjobs:4"]), rpm, known).is_ok());
        assert!(validate_buildflags(&flags(&["maxjobs:2"]), rpm, known).is_err());
        assert!(validate_buildflags(&flags(&["changelogfulltimestamps:1"]), rpm, known).is_ok());
        assert!(
            validate_buildflags(
                &flags(&["changelogfulltimestamps:1"]),
                rpm,
                BuildflagContext {
                    changelog_present: true,
                    ..known
                },
            )
            .is_err()
        );
        // Flavor-scoped exclusion is the rpm reading only.
        assert!(validate_buildflags(&flags(&["excludebuild:demo:flavor"]), rpm, known).is_ok());
        // Scheduler-only: applying useccache, maxjobs, and
        // changelog timestamps refuse; unknown identity
        // cannot prove useccache names another package.
        let scheduler = BuildflagPolicy::scheduler_only();
        for flag in [
            "useccache:demo",
            "useccache",
            "maxjobs:4",
            "changelogfulltimestamps:1",
            "excludebuild:demo:flavor",
        ] {
            assert!(
                validate_buildflags(&flags(&[flag]), scheduler, known).is_err(),
                "{flag}"
            );
        }
        assert!(validate_buildflags(&flags(&["useccache:other"]), scheduler, unknown).is_err());
        // Docker/kiwi: the stock recipe generates the SBOM
        // beside the artifacts. The docker plan models
        // that generation, so modelled formats pass there
        // and a malformed format refuses; the kiwi plan
        // models the same generation, so the same shapes
        // pass and refuse there. Scheduler flags beside
        // it still pass.
        let docker_sbom = BuildflagPolicy::docker();
        assert!(
            validate_buildflags(
                &flags(&["sbom:spdx", "sbom:cyclonedx", "sbom:spdx3"]),
                docker_sbom,
                known
            )
            .is_ok()
        );
        for flag in ["sbom:banana", "sbom:", "sbom"] {
            let error = validate_buildflags(&flags(&[flag]), docker_sbom, known).unwrap_err();
            assert!(error.to_string().contains("sbom"), "{flag}: {error}");
        }
        for policy in [BuildflagPolicy::docker(), BuildflagPolicy::kiwi()] {
            assert!(
                validate_buildflags(
                    &flags(&["genmetaalgo:1", "excludebuild:other"]),
                    policy,
                    known
                )
                .is_ok(),
                "{policy:?}"
            );
        }
        let kiwi_sbom = BuildflagPolicy::kiwi();
        assert!(
            validate_buildflags(
                &flags(&["sbom:spdx", "sbom:cyclonedx", "sbom:spdx3"]),
                kiwi_sbom,
                known
            )
            .is_ok()
        );
        for flag in ["sbom:banana", "sbom:", "sbom"] {
            let error = validate_buildflags(&flags(&[flag]), kiwi_sbom, known).unwrap_err();
            assert!(error.to_string().contains("sbom"), "{flag}: {error}");
        }
        // Docker only: the stock docker recipe passes each
        // dockerarg:NAME=value as --build-arg and the plan
        // models the stamp judged whole at the
        // stock-passed shape: those stamps pass (empty
        // value included), every silently-ignored shape
        // refuses naming the flag
        // without echoing the value, instead of stock
        // silently ignoring it. The container format
        // flags and container-timestamp are modelled
        // below; garbage values refuse the same way.
        let docker = BuildflagPolicy::docker();
        assert!(
            validate_buildflags(
                &flags(&["dockerarg:TARGETARCH=amd64", "dockerarg:EMPTY="]),
                docker,
                known
            )
            .is_ok()
        );
        for flag in [
            "dockerarg:TARGETARCH=amd64",
            "dockerarg:KUBEVIRTFROM=opensuse/tumbleweed",
            "dockerarg:EMPTY=",
            "dockerarg:_PRIVATE=x",
            // Stock-passed shapes: digit-start and
            // dash/dot/colon names stamp as stock stamps
            // them; a whitespace value podman consumes.
            "dockerarg:9LIVES=amd64",
            "dockerarg:HAS-DASH=amd64",
            "dockerarg:HAS.DOT=amd64",
            "dockerarg:HAS:COLON=amd64",
            "dockerarg:NAME=has space",
        ] {
            assert!(
                validate_buildflags(&flags(&[flag]), docker, known).is_ok(),
                "{flag}"
            );
        }
        for flag in [
            "dockerarg:banana",
            "dockerarg:=secret",
            "dockerarg:",
            "dockerarg",
            "dockerarg:=amd64",
            "dockerarg:-DASH=amd64",
            "dockerarg:HAS SPACE=amd64",
            "container-build-format:banana",
            "container-build-format",
            "container-compression-format:banana",
            "container-compression-format",
        ] {
            let error = validate_buildflags(&flags(&[flag]), docker, known).unwrap_err();
            let name = flag.split(':').next().unwrap();
            assert!(error.to_string().contains(name), "{flag}: {error}");
            assert!(!error.to_string().contains("secret"), "{flag}: {error}");
        }
        // The stamps travel in config order, duplicates
        // kept; other flags are not stamps, and a
        // malformed dockerarg refuses the extraction too.
        assert_eq!(
            docker_build_args(&flags(&[
                "genmetaalgo:1",
                "dockerarg:TARGETARCH=amd64",
                "dockerarg:TARGETARCH=arm64",
            ]))
            .unwrap(),
            ["TARGETARCH=amd64", "TARGETARCH=arm64"]
        );
        assert!(docker_build_args(&flags(&["dockerarg:banana"])).is_err());
        assert!(docker_build_args(&flags(&["dockerarg"])).is_err());
        // Judged container format values pass under every
        // policy (only the docker plan stamps them);
        // conflicting repeats refuse naming the flag.
        for flag in [
            "container-build-format:docker",
            "container-build-format:oci",
            "container-compression-format:gzip",
            "container-compression-format:zstd",
            "container-compression-format:zstd:chunked",
        ] {
            for policy in [
                docker,
                BuildflagPolicy::kiwi(),
                BuildflagPolicy::rpm(),
                BuildflagPolicy::scheduler_only(),
            ] {
                assert!(
                    validate_buildflags(&flags(&[flag]), policy, known).is_ok(),
                    "{flag}"
                );
            }
        }
        for pair in [
            [
                "container-build-format:docker",
                "container-build-format:oci",
            ],
            [
                "container-compression-format:gzip",
                "container-compression-format:zstd",
            ],
        ] {
            let error = validate_buildflags(&flags(&pair), docker, known).unwrap_err();
            assert!(
                error.to_string().contains("container-"),
                "{pair:?}: {error}"
            );
        }
        // Consumed but unmodelled refuses every dockerarg
        // shape naming the flag, mirroring the sbom
        // recipe-generated pair: a future policy combining
        // consumed=true with modelled=false must not pass
        // the flag through to be dropped silently.
        let consumed_unmodelled = BuildflagPolicy {
            dockerarg_modelled: false,
            ..BuildflagPolicy::docker()
        };
        for flag in [
            "dockerarg:TARGETARCH=amd64",
            "dockerarg:banana",
            "dockerarg",
        ] {
            let error =
                validate_buildflags(&flags(&[flag]), consumed_unmodelled, known).unwrap_err();
            assert!(error.to_string().contains("dockerarg"), "{flag}: {error}");
        }
        // Kiwi does not consume dockerarg, so its existing
        // behaviour is unchanged: a value passes, a bare
        // flag refuses. Its own stock recipe-consumed
        // container flags refuse as unknown names.
        let kiwi = BuildflagPolicy::kiwi();
        assert!(validate_buildflags(&flags(&["dockerarg:TARGETARCH=amd64"]), kiwi, known).is_ok());
        assert!(validate_buildflags(&flags(&["dockerarg:banana"]), kiwi, known).is_ok());
        for flag in ["dockerarg", "kiwiprofile:demo"] {
            let error = validate_buildflags(&flags(&[flag]), kiwi, known).unwrap_err();
            let name = flag.split(':').next().unwrap();
            assert!(error.to_string().contains(name), "{flag}: {error}");
        }
        // Judged container-timestamp values pass under
        // every policy (only the docker/kiwi container
        // plans stamp them); garbage, a bare flag, an
        // implausible epoch, and conflicting repeats
        // refuse naming the flag instead of stock
        // warn-and-continue.
        for policy in [
            BuildflagPolicy::rpm(),
            BuildflagPolicy::scheduler_only(),
            BuildflagPolicy::docker(),
            BuildflagPolicy::kiwi(),
        ] {
            for flag in [
                "container-timestamp:123",
                "container-timestamp:0",
                "container-timestamp:source_date_epoch",
                "container-timestamp:scm",
            ] {
                assert!(
                    validate_buildflags(&flags(&[flag]), policy, known).is_ok(),
                    "{flag} {policy:?}"
                );
            }
            for flag in [
                "container-timestamp",
                "container-timestamp:",
                "container-timestamp:banana",
                "container-timestamp:-1",
                "container-timestamp:+123",
                "container-timestamp:123.0",
                "container-timestamp:4102444801",
                "container-timestamp:99999999999999999999",
                "container-timestamp:scm:extra",
            ] {
                let error = validate_buildflags(&flags(&[flag]), policy, known).unwrap_err();
                assert!(
                    error.to_string().contains("container-timestamp"),
                    "{flag}: {error}"
                );
            }
            assert!(
                validate_buildflags(
                    &flags(&["container-timestamp:123", "container-timestamp:0123"]),
                    policy,
                    known
                )
                .is_ok(),
                "{policy:?}"
            );
            for pair in [
                ["container-timestamp:123", "container-timestamp:456"],
                ["container-timestamp:scm", "container-timestamp:123"],
                [
                    "container-timestamp:source_date_epoch",
                    "container-timestamp:scm",
                ],
            ] {
                let error = validate_buildflags(&flags(&pair), policy, known).unwrap_err();
                assert!(
                    error.to_string().contains("container-timestamp"),
                    "{pair:?}: {error}"
                );
            }
        }
        // Package identity: named package wins, disturl tail
        // needs the srcmd5 shape, recipe stem never counts.
        assert_eq!(package_identity(Some("demo"), None), Some("demo"));
        assert_eq!(
            package_identity(
                None,
                Some("obs://host/proj/repo/0123456789abcdef0123456789abcdef-demo")
            ),
            Some("demo")
        );
        assert_eq!(
            package_identity(None, Some("obs://host/proj/repo/demo")),
            None
        );
        assert_eq!(package_identity(None, None), None);
        // Scheduler release counter shape, labelled.
        assert!(validate_scheduler_release(None, "deb").is_ok());
        assert!(validate_scheduler_release(Some("1.2"), "deb").is_ok());
        let error = validate_scheduler_release(Some("1-2"), "deb").unwrap_err();
        assert!(error.to_string().contains("deb release stamp"), "{error}");
    }

    #[test]
    fn modulemd_sidecar_choice_follows_stock_precedence() {
        // Stock `test -s` order shared by the rpm reader
        // and the non-rpm refusal: later non-empty names
        // win, empty and dangling entries are absent and
        // never shadow, a directory counts as present.
        let dir =
            std::env::temp_dir().join(format!("buildcrab-modulemd-choice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(chosen_modulemd_sidecar(&dir), None);
        std::fs::write(dir.join("_modulemd.yml"), "x").unwrap();
        assert_eq!(chosen_modulemd_sidecar(&dir), Some("_modulemd.yml"));
        std::fs::write(dir.join("_modulemd.yaml"), "x").unwrap();
        assert_eq!(chosen_modulemd_sidecar(&dir), Some("_modulemd.yaml"));
        std::fs::write(dir.join("_modulemd.pst"), "").unwrap();
        assert_eq!(chosen_modulemd_sidecar(&dir), Some("_modulemd.yaml"));
        std::fs::write(dir.join("_modulemd.pst"), "x").unwrap();
        assert_eq!(chosen_modulemd_sidecar(&dir), Some("_modulemd.pst"));
        std::fs::remove_file(dir.join("_modulemd.pst")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("missing"), dir.join("_modulemd.pst")).unwrap();
            assert_eq!(chosen_modulemd_sidecar(&dir), Some("_modulemd.yaml"));
            std::fs::remove_file(dir.join("_modulemd.pst")).unwrap();
        }
        std::fs::create_dir(dir.join("_modulemd.pst")).unwrap();
        assert_eq!(chosen_modulemd_sidecar(&dir), Some("_modulemd.pst"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(all(
        feature = "rpm",
        feature = "deb",
        feature = "arch",
        feature = "apk",
        feature = "flatpak",
        feature = "docker",
        feature = "kiwi",
        feature = "productcompose",
        feature = "preinstallimage"
    ))]
    #[test]
    fn modulemd_sidecar_refuses_on_every_non_rpm_backend() {
        // Stock stamps OTHER/_modulemd.yaml beside any
        // recipe; only rpm models it. Every other backend
        // refuses by name at init, declare, and plan
        // instead of silently dropping the artifact --
        // claimed tuple or not, provider mode or not: the
        // refusal is the first judgement each surface
        // makes.
        use buildcrab_core::backend::{PlanContext, RecipeBackend};
        let dir =
            std::env::temp_dir().join(format!("buildcrab-modulemd-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("debian")).unwrap();
        std::fs::write(dir.join("_modulemd.yaml"), "document: modulemd\n").unwrap();
        let backends: Vec<(&str, &str, Box<dyn RecipeBackend>)> = vec![
            ("apk", "APKBUILD", Box::new(ApkBackend::new())),
            ("arch", "PKGBUILD", Box::new(ArchBackend::new())),
            ("deb", "debian/control", Box::new(DebBackend::new())),
            ("docker", "Dockerfile", Box::new(DockerBackend::new())),
            ("flatpak", "demo.yaml", Box::new(FlatpakBackend::default())),
            ("kiwi", "demo.kiwi", Box::new(KiwiBackend::new())),
            (
                "preinstallimage",
                "_preinstallimage",
                Box::new(PreinstallImageBackend::new()),
            ),
            (
                "productcompose",
                "demo.productcompose",
                Box::new(ProductComposeBackend::new()),
            ),
        ];
        for (label, recipe, backend) in &backends {
            let request = test_request(recipe, dir.clone(), "x86_64", "example");
            for error in [
                backend.validate_init(&request).unwrap_err(),
                backend.declare(&request).unwrap_err(),
                backend
                    .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                    .unwrap_err(),
            ] {
                assert!(
                    error.to_string().contains("_modulemd.yaml")
                        && error.to_string().contains(label),
                    "{label}: {error}"
                );
            }
        }
        // An empty sidecar is absent to stock: no refusal.
        std::fs::write(dir.join("_modulemd.yaml"), "").unwrap();
        let request = test_request("APKBUILD", dir.clone(), "x86_64", "example");
        assert!(refuse_modulemd_sidecar(&request, "apk").is_ok());
        // Deb: a sidecar inside debian/ is tree content,
        // not the stock sidecar at the source root.
        std::fs::write(dir.join("debian/_modulemd.yaml"), "document: modulemd\n").unwrap();
        let request = test_request("debian/control", dir.clone(), "x86_64", "example");
        if let Err(error) = DebBackend::new().validate_init(&request) {
            assert!(
                !error.to_string().contains("modulemd sidecar"),
                "debian/ sidecar must not refuse as stock sidecar: {error}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One hand-built ustar member: the planted shapes a
    /// filesystem tree cannot express (a file below a
    /// symlink member, a device node) without a tar crate
    /// in this crate's dependencies.
    #[cfg(unix)]
    fn tar_member(name: &str, mode: u32, typeflag: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
        tar_member_uname(name, mode, typeflag, linkname, data, "root")
    }

    #[cfg(unix)]
    fn tar_member_uname(
        name: &str,
        mode: u32,
        typeflag: u8,
        linkname: &str,
        data: &[u8],
        uname: &str,
    ) -> Vec<u8> {
        let mut header = [0u8; 512];
        fn field(header: &mut [u8; 512], range: std::ops::Range<usize>, value: &[u8]) {
            header[range.clone()].fill(0);
            header[range.start..range.start + value.len()].copy_from_slice(value);
        }
        field(&mut header, 0..100, name.as_bytes());
        field(&mut header, 100..108, format!("{mode:07o}\0").as_bytes());
        field(&mut header, 108..116, b"0000000\0");
        field(&mut header, 116..124, b"0000000\0");
        field(
            &mut header,
            124..136,
            format!("{:011o}\0", data.len()).as_bytes(),
        );
        field(&mut header, 136..148, b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = typeflag;
        field(&mut header, 157..257, linkname.as_bytes());
        field(&mut header, 257..263, b"ustar\0");
        field(&mut header, 263..265, b"00");
        field(&mut header, 265..297, uname.as_bytes());
        field(&mut header, 297..329, b"root");
        if typeflag == b'3' || typeflag == b'4' {
            field(&mut header, 329..337, b"0000001\0");
            field(&mut header, 337..345, b"0000003\0");
        }
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        field(
            &mut header,
            148..156,
            format!("{checksum:06o}\0 ").as_bytes(),
        );
        let mut member = header.to_vec();
        member.extend_from_slice(data);
        member.resize(member.len().div_ceil(512) * 512, 0);
        member
    }

    #[cfg(unix)]
    #[test]
    fn tar_extract_records_planted_members_and_extracts_as_found() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!(
            "buildcrab-tar-extract-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_text = outside.to_string_lossy().into_owned();
        std::fs::write(outside.join("secret"), "secret\n").unwrap();
        // Each planted archive extracts what resolves
        // inside the destination, records the rest, and
        // writes nothing outside it.
        let planted: Vec<(&str, Vec<Vec<u8>>)> = vec![
            (
                "absolute-symlink-ancestor",
                vec![
                    tar_member("x", 0o777, b'2', &outside_text, &[]),
                    tar_member("x/pwn", 0o644, b'0', "", b"pwn\n"),
                ],
            ),
            (
                "escaping-symlink-ancestor",
                vec![
                    tar_member("x", 0o777, b'2', "../outside", &[]),
                    tar_member("x/pwn", 0o644, b'0', "", b"pwn\n"),
                ],
            ),
            (
                "absolute-hardlink",
                vec![tar_member("stolen", 0o644, b'1', "/etc/hostname", &[])],
            ),
            (
                "escaping-hardlink",
                vec![tar_member("stolen", 0o644, b'1', "../outside/secret", &[])],
            ),
            (
                "device-node",
                vec![tar_member("dev/null2", 0o666, b'3', "", &[])],
            ),
            ("fifo", vec![tar_member("fifo", 0o644, b'6', "", &[])]),
            (
                "escaping-member",
                vec![tar_member("../escape", 0o644, b'0', "", b"x\n")],
            ),
            (
                "absolute-member",
                vec![tar_member("/abs/path", 0o644, b'0', "", b"x\n")],
            ),
        ];
        let run = |case: &str, members: &[Vec<u8>], dest_name: &str| {
            let archive_name = format!("{case}.tar.gz");
            let plain = base.join(format!("{case}.tar"));
            let mut bytes: Vec<u8> = members.concat();
            bytes.resize(bytes.len() + 1024, 0);
            std::fs::write(&plain, &bytes).unwrap();
            let status = std::process::Command::new("gzip")
                .args(["-c"])
                .arg(&plain)
                .stdout(std::fs::File::create(base.join(&archive_name)).unwrap())
                .status()
                .unwrap();
            assert!(status.success(), "{case} gzip");
            let step = tar_extract_step(
                format!("preinstall-{case}"),
                InstallPhase::Prepare,
                "test bootstrap",
                PosixPath::new(format!("/{archive_name}")).unwrap(),
                PosixPath::new(format!("/{dest_name}")).unwrap(),
                &[".PKGINFO", ".INSTALL"],
            );
            buildcrab_core::step_op::run_op(&step, &base, &std::collections::BTreeMap::new(), None)
                .unwrap()
        };
        for (case, members) in &planted {
            let dest_name = format!("dest-{case}");
            let outcome = run(case, members, &dest_name);
            assert_eq!(outcome.exit_code, Some(0), "{case}: {}", outcome.output);
            assert!(
                outcome.output.contains("\"record\":\"tar-extract\""),
                "{case}: {}",
                outcome.output
            );
            assert!(
                !outside.join("pwn").exists(),
                "{case} wrote outside the destination"
            );
            // The `../escape` member would land beside
            // the destination directory, not in outside/.
            assert!(
                !base.join("escape").exists(),
                "{case} wrote beside the destination"
            );
            assert_eq!(
                std::fs::read_to_string(outside.join("secret")).unwrap(),
                "secret\n",
                "{case} touched the outside secret"
            );
        }
        // A duplicate member extracts as found: the later
        // copy wins and the record names the duplicate.
        let outcome = run(
            "duplicate-member",
            &[
                tar_member("usr/bin/foo", 0o644, b'0', "", b"one\n"),
                tar_member("usr/bin/foo", 0o644, b'0', "", b"two\n"),
            ],
            "dest-duplicate",
        );
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert!(
            outcome.output.contains("duplicate member"),
            "{}",
            outcome.output
        );
        assert_eq!(
            std::fs::read_to_string(base.join("dest-duplicate/usr/bin/foo")).unwrap(),
            "two\n"
        );
        // Legitimate payload extracts: an absolute symlink
        // leaf, a merged-usr relative symlink traversed by
        // a later member, a hardlink to an earlier member,
        // and a setuid file whose special mode strips.
        let outcome = run(
            "legit",
            &[
                tar_member(".PKGINFO", 0o644, b'0', "", b"pkgname = x\n"),
                tar_member("etc/mtab", 0o777, b'2', "/proc/self/mounts", &[]),
                tar_member("lib", 0o777, b'2', "usr/lib", &[]),
                tar_member("usr/lib/", 0o755, b'5', "", &[]),
                tar_member("lib/foo", 0o644, b'0', "", b"via-lib\n"),
                tar_member("usr/bin/suid", 0o4755, b'0', "", b"#!/bin/sh\n"),
                tar_member("usr/bin/hard", 0o755, b'1', "usr/bin/suid", &[]),
                tar_member(".INSTALL", 0o666, b'3', "", &[]),
            ],
            "dest-legit",
        );
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        let dest = base.join("dest-legit");
        assert!(!dest.join(".PKGINFO").exists(), "excluded member extracted");
        assert!(!dest.join(".INSTALL").exists(), "excluded member extracted");
        assert_eq!(
            std::fs::read_link(dest.join("etc/mtab")).unwrap(),
            std::path::Path::new("/proc/self/mounts")
        );
        assert_eq!(
            std::fs::read_to_string(dest.join("usr/lib/foo")).unwrap(),
            "via-lib\n"
        );
        let suid = std::fs::metadata(dest.join("usr/bin/suid")).unwrap();
        assert_eq!(suid.mode() & 0o7000, 0, "setuid mode preserved");
        assert_eq!(
            suid.ino(),
            std::fs::metadata(dest.join("usr/bin/hard")).unwrap().ino(),
            "hardlink member not linked"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn target_arch_must_be_concrete() {
        assert!(validate_request(&request("amd64", "trixie")).is_ok());
        assert!(validate_request(&request("any", "trixie")).is_err());
        assert!(validate_request(&request("all", "trixie")).is_err());
        assert!(validate_request(&request("noarch", "alpine")).is_err());
    }
}
