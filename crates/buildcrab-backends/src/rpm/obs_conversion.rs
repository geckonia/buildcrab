//! OBS conversion API: the buildconfig-to-settings and
//! `.changes`-to-changelog conversions an OBS caller (the
//! obs-build adapter in the binary, geectl local builds)
//! applies before dispatching a contract request. One
//! implementation, linked by both callers, so the settings
//! and changelog a local build stamps are the ones the
//! engine's own OBS surface stamps.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::{BoundedReadError, read_bounded, select_changes_file};

use super::MacroSet;
use super::config::is_verbatim_directive;

/// A converted `.changes` stamp: the changelog text, the
/// SOURCE_DATE_EPOCH its latest entry names, and the
/// `.changes` file it came from (named in refusals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogStamp {
    pub text: String,
    pub epoch: u64,
    pub changes_name: String,
}

/// The outcome of [`changelog_from_changes`]: a stamp, or
/// no stamp with the warning the caller logs (no `.changes`
/// beside the recipe, or an empty one: the stock
/// no-changelog build).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogOutcome {
    pub stamp: Option<ChangelogStamp>,
    pub warning: Option<String>,
}

/// Cap on a `.changes` file read whole, as the OBS surface
/// caps it: past any real instance, refusing naming the
/// file instead of materialising an unbounded caller file.
const MAX_CHANGES_BYTES: u64 = 32 * 1024 * 1024;

/// Read a `.changes` file whole inside
/// [`MAX_CHANGES_BYTES`] through the crate's bounded
/// regular-file reader, naming the file in refusals.
fn read_changes_capped(path: &Path) -> Result<Vec<u8>, String> {
    read_bounded(path, MAX_CHANGES_BYTES as usize, false).map_err(|error| match error {
        BoundedReadError::Io(error) => {
            format!("cannot read .changes {}: {error}", path.display())
        }
        BoundedReadError::NotRegular => format!(
            "cannot read .changes {}: not a regular file; refusing",
            path.display()
        ),
        BoundedReadError::OverBound => format!(
            "cannot read .changes {}: exceeds the {MAX_CHANGES_BYTES} byte cap; refusing",
            path.display()
        ),
    })
}

/// obs-build recipe type, from the recipe file name. The
/// conversion API names it so a caller converting a
/// buildconfig for one recipe type refuses a config for
/// another instead of applying it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObsBuildType {
    Spec,
    Dsc,
    Arch,
    Apk,
    Flatpak,
    Docker,
    Kiwi,
    ProductCompose,
    PreinstallImage,
    Other(&'static str),
}

impl ObsBuildType {
    pub fn name(self) -> &'static str {
        match self {
            ObsBuildType::Spec => "spec",
            ObsBuildType::Dsc => "dsc",
            ObsBuildType::Arch => "arch",
            ObsBuildType::Apk => "apk",
            ObsBuildType::Flatpak => "flatpak",
            ObsBuildType::Docker => "docker",
            ObsBuildType::Kiwi => "kiwi",
            ObsBuildType::ProductCompose => "productcompose",
            ObsBuildType::PreinstallImage => "preinstallimage",
            ObsBuildType::Other(name) => name,
        }
    }

    /// Binary format the type builds, as buildconfig
    /// `Binarytype:` names it. Docker, kiwi,
    /// productcompose, and other types have no modelled
    /// binary format: no stock spelling is evidenced, so
    /// none is invented to refuse against.
    pub fn binary_type(self) -> Option<&'static str> {
        match self {
            // Preinstallimage is derived from the recipe
            // name in an rpm-shaped project.
            ObsBuildType::Spec | ObsBuildType::Flatpak | ObsBuildType::PreinstallImage => {
                Some("rpm")
            }
            ObsBuildType::Dsc => Some("deb"),
            ObsBuildType::Arch => Some("arch"),
            ObsBuildType::Apk => Some("apk"),
            _ => None,
        }
    }
}

/// The macro name one rendered macro line defines or
/// undefines (`%name value`, `%define name value`,
/// `%global name value`, `%undefine name`, `%undef name`),
/// or `None` for a line shape carrying no single macro name
/// (a verbatim
/// directive, a continuation body, a conditional).
pub(crate) fn macro_line_name(line: &str) -> Option<&str> {
    let rest = line.strip_prefix('%')?;
    let (head, tail) = match rest.find(|c: char| c.is_ascii_whitespace()) {
        Some(index) => (&rest[..index], rest[index..].trim_start()),
        None => (rest, ""),
    };
    let name = match head {
        // Conditional and other verbatim directives define
        // no macro, exactly as classify_verbatim judges
        // them in the rpm config parser: `%ifarch x86_64`
        // names no macro `ifarch`.
        head if is_verbatim_directive(head) => return None,
        "define" | "global" | "undefine" | "undef" => tail
            .split(|c: char| c.is_ascii_whitespace() || c == '(')
            .next()
            .unwrap_or_default(),
        _ => head,
    };
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// Scheduler project/identity macros a non-spec buildconfig
/// may carry: consumed by the identity proof, never
/// travelling to a backend with no macro environment. A
/// format whose scheduler config carries another such macro
/// adds it here, not a branch in `buildconfig_settings`.
const SCHEDULER_IDENTITY_MACROS: &[&str] = &[
    "_project",
    "_repository",
    "_is_this_project",
    "_is_in_project",
    "arch_linux",
    "debian",
    "debian_version",
    "vendor",
    "_vendor",
    "distribution",
    "suse_version",
    "is_opensuse",
    "leap_version",
    "sle_version",
    "fedora",
    "rhel",
    "gcc_version",
];

/// Scheduler solver macros judged exactly in
/// `buildconfig_settings` for the backends whose
/// project config layers over the Tumbleweed auxiliary
/// config (kiwi, docker, productcompose):
/// `%qemu_tools` feeds the
/// kiwi-image:iso Substitute and is arch-matched
/// (`qemu-tools` on the arches whose config defines it
/// so, `%nil` elsewhere); `%image_package_conflicts`
/// feeds the build-packages:kiwi Substitute as a list
/// of `!package` conflict tokens; `%_buildcrab_corpus`
/// marks the harness corpus auxiliary config and is
/// judged only under the obs-harness feature (the
/// default build refuses it as unmodelled); the maintained
/// Tumbleweed config's toolchain preference macros
/// (lua/php/ffmpeg/ruby/python/rust prefs and friends)
/// are judged by name and plain token shape. All are solver data
/// already reflected in the rpmlist, with no
/// consumer in those backends: the judged shape neither travels nor
/// refuses, any other value refuses naming the macro.
fn judged_solver_macro(line: &str, name: &str, arch: &str) -> bool {
    // The macro parser renders a nil definition as
    // %{nil}; the source spelling is %nil. Both are the
    // same judged empty value.
    let expected: &[&str] = match name {
        "qemu_tools" => {
            if matches!(arch, "x86_64" | "aarch64" | "ppc64le" | "s390x" | "riscv64") {
                &["qemu-tools"]
            } else {
                &["%nil", "%{nil}"]
            }
        }
        #[cfg(feature = "obs-harness")]
        "_buildcrab_corpus" => &["1"],
        // Judged by token shape below, not exact value:
        // the maintained config's conflict list drifts
        // with the mini-package set, and its toolchain
        // preference values drift with the toolchain.
        "image_package_conflicts"
        | "lua_pref"
        | "php_pref"
        | "ffmpeg_pref"
        | "_with_ruby40"
        | "_with_ruby34"
        | "rb_default_ruby"
        | "rb_default_ruby_suffix"
        | "rb_default_ruby_abi"
        | "rb_build_ruby_abis"
        | "rb_build_versions"
        | "primary_python"
        | "modern_python"
        | "skip_python2"
        | "_without_python2"
        | "rust_arches"
        | "rust_tier1_arches"
        | "skelcd_compat"
        | "default_firewall_backend" => &[],
        _ => return false,
    };
    let Some(rest) = line.strip_prefix('%') else {
        return false;
    };
    let (head, tail) = match rest.find(|c: char| c.is_ascii_whitespace()) {
        Some(index) => (&rest[..index], rest[index..].trim()),
        None => (rest, ""),
    };
    let value = match head {
        // An undefine of a judged maintained macro
        // (the ruby34 opt-out beside _with_ruby40)
        // carries no value.
        "undefine" | "undef" if tail == name => "",
        "define" | "global" => {
            let Some(value) = tail.strip_prefix(name) else {
                return false;
            };
            // A parametric define (`%define name(args)`)
            // or a longer name sharing the prefix is not
            // the judged plain definition.
            if !value.starts_with(|c: char| c.is_ascii_whitespace()) {
                return false;
            }
            value.trim()
        }
        _ if head == name => tail,
        _ => return false,
    };
    let exact_value = name == "qemu_tools"
        || name == "image_package_conflicts"
        || (cfg!(feature = "obs-harness") && name == "_buildcrab_corpus");
    if !exact_value {
        // Maintained toolchain preference: plain token
        // list (a macro reference like modern_python's
        // %{primary_python} included), or the empty
        // undefine shape above.
        return value.split_whitespace().all(|token| {
            token.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '-' | '_' | '.' | '+' | ':' | '%' | '{' | '}')
            })
        });
    }
    if name == "image_package_conflicts" {
        return !value.is_empty()
            && value.split_whitespace().all(|token| {
                token.strip_prefix('!').is_some_and(|package| {
                    !package.is_empty()
                        && package.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+')
                        })
                })
            });
    }
    expected.contains(&value)
}

/// Buildconfig directives as distro settings: only what the
/// engine consumes travels. Solver and publishing directives
/// (Substitute, Prefer, Conflict, FileProvides, RepoURL, ...)
/// are already reflected in the resolved rpmlist and dispatch
/// the worker hands over; carrying them would refuse every
/// real prjconf for data no layer here re-decides. Directives
/// that change what the build produces and are not modelled
/// (Target) refuse, and a Type or Binarytype naming a
/// format other than the recipe's own refuses naming the
/// mismatch: a buildconfig for another format is not this
/// build's configuration.
pub fn buildconfig_settings(
    config: &super::buildconfig::BuildConfig,
    arch: &str,
    build_type: ObsBuildType,
) -> Result<Vec<(&'static str, Vec<String>)>, String> {
    if let Some(target) = &config.target {
        return Err(format!(
            "Target: {target} is not modelled; refusing instead of building for the wrong target"
        ));
    }
    if let Some(recipe_type) = &config.recipe_type
        && recipe_type != build_type.name()
    {
        return Err(format!(
            "Type: {recipe_type} is not a {} build; refusing",
            build_type.name()
        ));
    }
    if let Some(binary_type) = &config.binary_type
        && let Some(expected) = build_type.binary_type()
        && binary_type != expected
    {
        return Err(format!(
            "Binarytype: {binary_type} is not {expected}; refusing"
        ));
    }
    // Release, BuildFlags, and Optflags travel as
    // settings for every build type bar preinstallimage
    // (below): resolve_distro consumes buildflags
    // through the shared validator for non-spec
    // backends, arch applies the Release template as
    // its pkgrel stamp, spec travels all three to the
    // rpm backend, and every other combination refuses
    // as an unapplied setting there instead of dropping
    // silently here. The Macros block validates below
    // for every backend bar flatpak and preinstallimage,
    // whose base macros neither travel nor refuse:
    // identity macros are consumed by the identity
    // proof, any other definition refuses naming it
    // instead of dropping unverified.
    let mut settings: Vec<(&'static str, Vec<String>)> = Vec::new();
    if let Some(release) = &config.release {
        settings.push(("release", vec![release.clone()]));
    }
    if !config.build_flags.is_empty() {
        settings.push(("buildflags", config.build_flags.clone()));
    }
    // Optflags in stock queryconfig form: the arch entry,
    // then the all-arch entry appended, rendered only when
    // an arch entry exists (stock prints no rpmrc line for a
    // lone all-arch entry). Duplicate entries are a hash in
    // stock, so the last entry per arch wins.
    // The last entry per arch wins. An arch entry that
    // exists with empty flags (the Leap shape:
    // `Optflags: x86_64` beside a flagged all-arch entry)
    // still prints in stock queryconfig, with the
    // all-arch flags appended; only a lone all-arch entry
    // prints nothing.
    let last_entry = |wanted: &str| {
        config
            .optflags
            .iter()
            .rev()
            .find(|(entry_arch, _)| entry_arch == wanted)
            .map(|(_, flags)| flags.as_str())
    };
    let mut optflags: Vec<&str> = Vec::new();
    if let Some(flags) = last_entry(arch) {
        if !flags.is_empty() {
            optflags.push(flags);
        }
        if let Some(all) = last_entry("*").filter(|flags| !flags.is_empty()) {
            optflags.push(all);
        }
    }
    if !optflags.is_empty() {
        // Optflags travel as rpmrc text, not a %optflags
        // macro define: rpmbuild reloads the platform
        // macros for --target after argv defines, so a
        // --define optflags is silently replaced by the
        // rpm platform default. Stock carries the
        // queryconfig optflags line in ~/.rpmrc, which
        // rpm reads after the platform macros. The
        // buildconfig `%%` escape is unescaped here:
        // rpmrc carries the literal `%{?_lto_cflags}`
        // macro reference.
        settings.push((
            "optflags",
            vec![format!("{arch} {}", optflags.join(" ").replace("%%", "%"))],
        ));
    }
    if build_type == ObsBuildType::PreinstallImage {
        // The preinstallimage project carries the maintained
        // Tumbleweed config directly: stock derives the type
        // from the recipe name in an rpm-shaped project, so
        // there is no reduced config to model against. Its
        // macros (qemu_tools, image_package_conflicts,
        // lua_pref, ...), optflags, and release template are
        // scheduler solver data already reflected in the
        // rpmlist closure, with no preinstallimage consumer:
        // the backend tars the installed root and writes the
        // info file, applying none of them. The identity
        // proof reads the modelled tuple in
        // distro_from_buildconfig_identity. BuildFlags still
        // travel for the shared validator in resolve_distro
        // (excludebuild naming this package refuses there);
        // Target/Type/Binarytype agreement above still
        // refuses. Like flatpak below, ordinary base macros
        // neither travel nor refuse.
        settings.retain(|(key, _)| *key == "buildflags");
        return Ok(settings);
    }
    if build_type == ObsBuildType::Flatpak {
        // The flatpak base is the Tumbleweed rpm config:
        // its macros are base-closure solver data with no
        // flatpak consumer, and the identity proof reads
        // the modelled tuple in
        // flatpak_distro_from_buildconfig. The rpmmacros
        // staging validation and the flattening/refusal
        // checks below guard settings a backend applies;
        // flatpak applies none, so ordinary base macros
        // (image_package_conflicts, lua_pref,
        // primary_python, continued definitions, ...)
        // neither travel nor refuse.
        // Target/Type/Binarytype agreement above still
        // refuses.
        return Ok(settings);
    }
    // Kiwi stages no macros, so it skips the rpmmacros
    // staging validation that refuses the eager judged
    // %qemu_tools %nil shape. The line gate below retains
    // that validation's non-staging refusals for kiwi:
    // %dnl, eager identity references, and continued
    // %define/%global/%undefine/%undef heads. Plain
    // continued definitions and the judged solver shape
    // stay exempt.
    if build_type != ObsBuildType::Kiwi {
        config
            .macros
            .validate_rpmmacros()
            .map_err(|error| error.to_string())?;
    }
    let rendered = config.macros.render_macro_lines();
    if !rendered.is_empty() {
        // One macro line per setting value; setting values carry
        // no control characters, and the plan parses each value
        // as rpmmacros text, preserving backslash continuations
        // and %undefine/%global lines for plan validation. A
        // rendered line that is neither a macro definition nor
        // a comment, outside a continuation, would be corrupted
        // by this flattening.
        // Continuation state matches rpm: standalone
        // comments/%dnl do not continue, body lines continue
        // physically on a trailing backslash.
        let mut continued = false;
        for line in rendered.lines() {
            // Classify by trimmed text: indented comments
            // and whitespace-only lines are preserved
            // verbatim by the macro parser and are not
            // multiline macro bodies. Body bytes below stay
            // exactly as rendered.
            let trimmed = line.trim_start();
            if !continued
                && !trimmed.is_empty()
                && !trimmed.starts_with('%')
                && !trimmed.starts_with('#')
            {
                return Err("multiline macro in Macros: block cannot be represented \
                     faithfully; refusing"
                    .to_owned());
            }
            continued = if continued {
                line.ends_with('\\')
            } else {
                let trimmed = line.trim_start();
                let comment = trimmed.starts_with('#')
                    || trimmed.strip_prefix("%dnl").is_some_and(|rest| {
                        rest.chars()
                            .next()
                            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                    });
                line.ends_with('\\') && !comment
            };
        }
        if continued {
            return Err("dangling macro continuation in Macros: block; refusing".to_owned());
        }
        // Blank lines terminate a continued body in rpm;
        // dropping one would swallow the next definition,
        // so blanks inside a continuation stay.
        let mut values = Vec::new();
        let mut in_body = false;
        for line in rendered.lines() {
            if line.trim().is_empty() && !in_body {
                continue;
            }
            values.push(line.to_owned());
            in_body = if in_body {
                line.ends_with('\\')
            } else {
                let trimmed = line.trim_start();
                let comment = trimmed.starts_with('#')
                    || trimmed.strip_prefix("%dnl").is_some_and(|rest| {
                        rest.chars()
                            .next()
                            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                    });
                line.ends_with('\\') && !comment
            };
        }
        if build_type != ObsBuildType::Spec {
            // Scheduler project/identity macros are consumed
            // by the identity proof and never travel: a
            // non-spec backend has no macro environment to
            // apply them to. The scheduler toolchain version
            // (gcc_version) is the same shape: only a spec
            // macro environment consumes it, and the stock
            // non-spec backends ignore it. The scheduler
            // solver macros are judged exactly beside
            // them for the auxiliary-config backends
            // (judged_solver_macro). Any other macro
            // definition refuses naming it, never dropped
            // unverified.
            let mut in_body = false;
            for value in &values {
                let trimmed = value.trim_start();
                let dnl = trimmed.strip_prefix("%dnl").is_some_and(|rest| {
                    rest.chars()
                        .next()
                        .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
                });
                // Continuation state as above: comments
                // and %dnl do not continue, body lines
                // continue physically. Only a top-level
                // line is a directive head; a body line
                // reading as one is body text.
                let was_body = in_body;
                in_body = if was_body {
                    value.ends_with('\\')
                } else {
                    value.ends_with('\\') && !trimmed.starts_with('#') && !dnl
                };
                // Kiwi skips the rpmmacros staging
                // validation above, so its refusals that
                // are not staging shape stay here: %dnl, an
                // eager identity definition carrying a
                // macro reference, and a continued
                // %define/%global/%undefine/%undef head
                // refuse as they did there. A plain
                // continued definition and the judged
                // solver shape stay exempt.
                if trimmed.is_empty()
                    || trimmed.starts_with('#')
                    || (dnl && build_type != ObsBuildType::Kiwi)
                {
                    continue;
                }
                let eager_reference = trimmed
                    .strip_prefix("%global")
                    .is_some_and(|rest| rest.contains('%'));
                let name = macro_line_name(trimmed);
                let head = trimmed
                    .strip_prefix('%')
                    .map(|rest| {
                        rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                            .next()
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                if build_type == ObsBuildType::Kiwi
                    && !was_body
                    && trimmed.ends_with('\\')
                    && matches!(head, "define" | "global" | "undefine" | "undef")
                {
                    return Err(format!(
                        "continued %{head} directive in Macros: block is not modelled \
                         for the kiwi backend; refusing"
                    ));
                }
                match name {
                    Some(name)
                        if SCHEDULER_IDENTITY_MACROS.contains(&name)
                            && !(build_type == ObsBuildType::Kiwi && eager_reference) => {}
                    Some(name)
                        if matches!(
                            build_type,
                            ObsBuildType::Kiwi
                                | ObsBuildType::Docker
                                | ObsBuildType::ProductCompose
                        ) && judged_solver_macro(trimmed, name, arch) => {}
                    Some(name) => {
                        return Err(format!(
                            "buildconfig macro {name} is not modelled for the {} backend; refusing",
                            build_type.name()
                        ));
                    }
                    None => {
                        return Err(format!(
                            "buildconfig macro line is not modelled for the {} backend; refusing",
                            build_type.name()
                        ));
                    }
                }
            }
            if matches!(
                build_type,
                ObsBuildType::Kiwi | ObsBuildType::Docker | ObsBuildType::ProductCompose
            ) {
                // Release/optflags are auxiliary-config
                // solver data with no consumer in these
                // backends, like the judged macros above;
                // only BuildFlags travel, for the shared
                // validator and the docker/kiwi policies.
                settings.retain(|(key, _)| *key == "buildflags");
            }
            return Ok(settings);
        }
        settings.push(("macros", values));
    }
    if matches!(
        build_type,
        ObsBuildType::Kiwi | ObsBuildType::Docker | ObsBuildType::ProductCompose
    ) {
        // Optflags are scheduler solver data with no
        // consumer in these backends, like the judged
        // macros above; only BuildFlags travel, for
        // the shared validator.
        settings.retain(|(key, _)| *key == "buildflags");
    }
    Ok(settings)
}

pub(crate) fn changelog_full_timestamps(settings: &BTreeMap<String, Vec<String>>) -> bool {
    let mut value: Option<&str> = None;
    if let Some(flags) = settings.get("buildflags") {
        for flag in flags {
            match flag.split_once(':') {
                Some(("changelogfulltimestamps", rest)) => value = Some(rest),
                None if flag == "changelogfulltimestamps" => value = Some("1"),
                _ => {}
            }
        }
    }
    value == Some("1")
}

/// Whether changelog headings keep only the mail address: the
/// stock rule is a nonzero `suse_version`, no nonzero
/// `is_opensuse` (SLE/ALP define it as 0), and no
/// `fullname_in_changelog` definition at all. The last macro
/// definition wins and `%undefine` removes one. A relevant
/// macro whose value is not a plain number refuses instead of
/// guessing the heading form from an unexpanded value.
pub(crate) fn email_only_headings(
    settings: &BTreeMap<String, Vec<String>>,
) -> Result<bool, String> {
    // The distro macro lines are read through the same
    // MacroSet model the backend renders them with, so the
    // canonical empty definition (`%suse_version %{nil}`)
    // reads as empty here exactly as it does there, instead
    // of a second hand parser diverging on it.
    let mut macros = MacroSet::new();
    if let Some(lines) = settings.get("macros") {
        for line in lines {
            let trimmed = line.trim_start();
            // A conditional or include can define the relevant
            // macros where the set cannot see it; guessing the
            // heading form from the visible lines would stamp
            // the wrong one, so it refuses naming the construct.
            if ["%if", "%else", "%endif", "%include", "%load"]
                .iter()
                .any(|keyword| {
                    trimmed.strip_prefix(keyword).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with(char::is_whitespace)
                    })
                })
            {
                return Err(
                    "distro macros carry a conditional or include; refusing instead of \
                     guessing the changelog heading form"
                        .to_owned(),
                );
            }
            macros
                .verbatim_line(line.clone())
                .map_err(|error| error.to_string())?;
        }
    }
    let nonzero = |name: &str| -> Result<bool, String> {
        match macros.get(name) {
            // Defined without a single-line value (continued):
            // present, not absent; guessing refuses.
            None if macros.is_defined(name) => Err(format!(
                "distro macro {name} has no single-line value; \
                 refusing instead of guessing the changelog heading form"
            )),
            None => Ok(false),
            Some(value) if value.chars().all(|c| c.is_ascii_digit()) => {
                Ok(value.chars().any(|c| c != '0'))
            }
            Some(value) => Err(format!(
                "distro macro {name} value {value:?} is not a plain number; \
                 refusing instead of guessing the changelog heading form"
            )),
        }
    };
    Ok(!macros.is_defined("fullname_in_changelog")
        && nonzero("suse_version")?
        && !nonzero("is_opensuse")?)
}

/// The converted `.changes` stamp for an rpm recipe under
/// `--changelog`, as a [`ChangelogOutcome`]: a converted
/// `.changes` is `Ok` with `stamp: Some(..)` and
/// `warning: None`; a missing or empty `.changes` is also
/// `Ok` -- the stock no-changelog build -- with
/// `stamp: None` and `warning: Some(..)`, and the caller
/// must surface that warning instead of dropping it with
/// the absent stamp. Selection is stock
/// `changelog2spec` selection
/// among the `.changes` files in the recipe directory: the
/// recipe stem, then its stripped forms, then the shortest
/// name. The distro macros decide the stock
/// email-only heading form (SLE: nonzero `suse_version`,
/// no nonzero `is_opensuse`, no `fullname_in_changelog`); a
/// `changelogfulltimestamps` buildflag refuses naming it, as
/// full-timestamp headings are not modelled.
pub fn changelog_from_changes(
    recipe_dir: &Path,
    recipe_file_name: &str,
    settings: &BTreeMap<String, Vec<String>>,
) -> Result<ChangelogOutcome, String> {
    if changelog_full_timestamps(settings) {
        return Err(
            "buildflag changelogfulltimestamps is not supported; refusing instead of stamping a different changelog heading form"
                .to_owned(),
        );
    }
    let file_name = recipe_file_name;
    let stem = file_name
        .strip_suffix(".src.rpm")
        .or_else(|| file_name.strip_suffix(".spec"))
        .unwrap_or(file_name);
    let mut candidates: Vec<String> = Vec::new();
    let entries = fs::read_dir(recipe_dir)
        .map_err(|error| format!("cannot read {}: {error}", recipe_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read recipe directory: {error}"))?;
        // A non-UTF-8 `.changes` candidate refuses like the
        // deb form's: filtering it out would select a
        // different file than the sources carry.
        if entry.file_name().to_str().is_none()
            && entry.file_name().to_string_lossy().ends_with(".changes")
        {
            return Err(format!(
                "{} is not modelled; .changes names are UTF-8; refusing",
                entry.file_name().to_string_lossy()
            ));
        }
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(".changes")
        {
            // A non-file candidate refuses instead of being
            // silently excluded from selection into the
            // no-.changes warning or a different file.
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                return Err(format!(
                    "{} is not a regular file; refusing",
                    entry.file_name().to_string_lossy()
                ));
            }
            candidates.push(name.to_owned());
        }
    }
    let Some(chosen) = select_changes_file(stem, &candidates) else {
        return Ok(ChangelogOutcome {
            stamp: None,
            warning: Some(format!(
                "WARNING: --changelog given but no .changes file beside {recipe_file_name}; building without a stamped changelog"
            )),
        });
    };
    let changes_path = recipe_dir.join(chosen);
    // Legacy-encoded `.changes` bytes refuse here, never
    // transcoded by a guessed decode: stock `changelog2spec`
    // is byte-transparent, so legacy bytes reach the stamped
    // `%changelog` verbatim and rpm then refuses the spec
    // (`invalid utf-8 encoding in Changelogtext`); a UTF-16
    // `.changes` stock refuses outright (`unknown changelog
    // format`). Refusing at this boundary keeps the stock
    // net outcome -- no build -- with the file named.
    let bytes = read_changes_capped(&changes_path)?;
    let text = String::from_utf8(bytes).map_err(|error| {
        format!(
            "cannot read .changes {} as UTF-8 text: {error}; \
             legacy-encoded .changes is refused, not transcoded; refusing",
            changes_path.display()
        )
    })?;
    let email_only = email_only_headings(settings)?;
    let (converted, epoch) = super::changes::convert_changes_with_epoch(&text, email_only)
        .map_err(|error| {
            format!(
                "{}: {error}",
                changes_path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            )
        })?;
    // An empty .changes converts to no text: the stock
    // no-stamp build, logged like a missing file.
    if converted.is_empty() {
        return Ok(ChangelogOutcome {
            stamp: None,
            warning: Some(format!(
                "WARNING: --changelog given but {} carries no entries; building without a stamped changelog",
                changes_path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            )),
        });
    }
    let epoch = epoch.expect("non-empty .changes carries a latest epoch");
    // The filename travels with the epoch: the request
    // builder's epoch bound (beyond 2100-01-01) refuses
    // after this path would otherwise be discarded, and the
    // diagnostic must name the .changes like every other
    // malformed-heading refusal above.
    let changes_name = changes_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(ChangelogOutcome {
        stamp: Some(ChangelogStamp {
            text: converted,
            epoch,
            changes_name,
        }),
        warning: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(macros: Vec<&str>, flags: Vec<&str>) -> BTreeMap<String, Vec<String>> {
        BTreeMap::from([
            (
                "macros".to_owned(),
                macros.iter().map(|line| (*line).to_owned()).collect(),
            ),
            (
                "buildflags".to_owned(),
                flags.iter().map(|flag| (*flag).to_owned()).collect(),
            ),
        ])
    }

    #[test]
    fn macro_line_name_skips_verbatim_directives() {
        for line in [
            "%ifarch x86_64",
            "%if 0%{?suse_version}",
            "%elifarch aarch64",
            "%else",
            "%endif",
            "%include /etc/rpm/macros",
            "%load /usr/lib/rpm/macros",
            "%dnl a comment",
        ] {
            assert_eq!(macro_line_name(line), None, "{line}");
        }
        assert_eq!(macro_line_name("%vendor suse"), Some("vendor"));
        assert_eq!(macro_line_name("%define demo_macro 1"), Some("demo_macro"));
        assert_eq!(macro_line_name("%global demo_macro 1"), Some("demo_macro"));
        assert_eq!(macro_line_name("%undefine demo_macro"), Some("demo_macro"));
        assert_eq!(macro_line_name("%undef demo_macro"), Some("demo_macro"));
    }

    #[test]
    fn email_only_headings_follow_macro_values() {
        assert!(
            email_only_headings(&settings(
                vec!["%suse_version 1600", "%is_opensuse 0"],
                vec![]
            ))
            .unwrap()
        );
        assert!(email_only_headings(&settings(vec!["%define suse_version 1500"], vec![])).unwrap());
        assert!(
            !email_only_headings(&settings(
                vec!["%suse_version 1699", "%is_opensuse 1"],
                vec![]
            ))
            .unwrap()
        );
        assert!(
            !email_only_headings(&settings(
                vec!["%suse_version 1500", "%fullname_in_changelog 0"],
                vec![]
            ))
            .unwrap()
        );
        assert!(!email_only_headings(&settings(vec![], vec![])).unwrap());
        assert!(
            email_only_headings(&settings(
                vec![
                    "%suse_version 1500",
                    "%is_opensuse 1",
                    "%is_opensuse 0",
                    "%fullname_in_changelog 1",
                    "%undefine fullname_in_changelog",
                ],
                vec![]
            ))
            .unwrap()
        );
        assert!(
            email_only_headings(&settings(vec!["%suse_version %{?sle_version}"], vec![])).is_err()
        );
        assert!(!email_only_headings(&settings(vec!["%suse_version %{nil}"], vec![])).unwrap());
        assert!(
            email_only_headings(&settings(
                vec!["%suse_version 1600", "%is_opensuse %{nil}"],
                vec![]
            ))
            .unwrap()
        );
        assert!(
            email_only_headings(&settings(
                vec!["%if 1", "%suse_version 1600", "%endif"],
                vec![]
            ))
            .is_err()
        );
        assert!(changelog_full_timestamps(&settings(
            vec![],
            vec!["changelogfulltimestamps"]
        )));
        assert!(changelog_full_timestamps(&settings(
            vec![],
            vec!["changelogfulltimestamps:1"]
        )));
        assert!(!changelog_full_timestamps(&settings(
            vec![],
            vec!["changelogfulltimestamps:0"]
        )));
        assert!(!changelog_full_timestamps(&settings(
            vec![],
            vec!["changelogfulltimestamps:1", "changelogfulltimestamps:0"]
        )));
    }

    #[test]
    fn changelog_full_timestamps_refusal_text_is_exact() {
        // The public diagnostic, pinned whole: a stray run
        // of spaces in it is a consumer-visible defect.
        let error = changelog_from_changes(
            Path::new("recipe-dir"),
            "demo.spec",
            &settings(vec![], vec!["changelogfulltimestamps:1"]),
        )
        .unwrap_err();
        assert_eq!(
            error,
            "buildflag changelogfulltimestamps is not supported; refusing instead of stamping a different changelog heading form"
        );
    }
}
