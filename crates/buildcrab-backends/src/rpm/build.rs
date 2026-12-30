//! `rpmbuild` argv construction. No shell: program and arguments
//! stay separate, and every caller-supplied token is validated
//! before it can reach argv.

use std::path::Path;

use buildcrab_core::backend::{BackendError, BuildCommand, ConfigFile, posix_path};
use buildcrab_core::contract::BuildRequest;
use buildcrab_core::runner::{PosixPath, StepText};

use crate::rpm::config::{RpmConfig, Stage};

/// Recipe file names this backend claims, for registry detection.
pub const RECIPE_PATTERNS: &[&str] = &["*.spec"];

/// Whether a recipe file name is a spec name with a non-empty stem.
pub fn is_spec_recipe(file_name: &str) -> bool {
    file_name
        .strip_suffix(".spec")
        .is_some_and(|stem| !stem.is_empty() && !stem.contains('/') && !stem.contains('\\'))
}

/// Validate a recipe path for this backend. The whole path is
/// one argv token, so a leading `-` in its first component would
/// reach `rpmbuild` as an option. The contract refuses
/// current-directory components, so a leading-dash file name has
/// no safe relative spelling and is refused.
pub fn validate_recipe_path(recipe: &Path) -> Result<(), BackendError> {
    let Some(recipe_str) = recipe.to_str() else {
        return Err(BackendError::InvalidRecipe(
            "recipe path is not valid UTF-8".into(),
        ));
    };
    if recipe_str.chars().any(|c| c.is_control()) {
        return Err(BackendError::InvalidRecipe(
            "recipe path contains control characters".into(),
        ));
    }
    if recipe_str.starts_with('-') {
        return Err(BackendError::InvalidRecipe(
            "recipe path must not start with '-'".into(),
        ));
    }
    let Some(file_name) = recipe.file_name().and_then(|name| name.to_str()) else {
        return Err(BackendError::InvalidRecipe(
            "recipe path has no UTF-8 file name".into(),
        ));
    };
    if !is_spec_recipe(file_name) {
        return Err(BackendError::InvalidRecipe(
            "recipe is not a .spec file".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_token(what: &str, value: &str) -> Result<(), BackendError> {
    let mut chars = value.chars();
    let valid = matches!(chars.next(), Some(first) if first.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'));
    if valid {
        Ok(())
    } else {
        Err(BackendError::Unsupported(format!("invalid {what}")))
    }
}

/// Whether an executor-namespace path spelling is absolute.
/// Host `Path` semantics must not classify these paths: on
/// Windows `/build/topdir` is rooted but not absolute, so
/// `is_relative()` would send it down the root-relative
/// branch. The leading `/` is the absolute spelling.
fn executor_absolute(text: &str) -> bool {
    text.starts_with('/')
}

/// Whether an executor-namespace path spelling is host-shaped:
/// a drive prefix (`C:/…`, `C:root`) or a leading `//` or
/// backslash UNC/rooted spelling names a host location, not
/// an in-root path, on every host. Only the drive colon
/// refuses; a colon later in the path is a plain name
/// character.
fn host_shaped(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with("//")
        || text.starts_with('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// The executor-namespace text for a layout path, with
/// whether it is already absolute there: an absolute
/// spelling is literal, the dot path is the root itself,
/// and a relative path renders root-relative with the
/// component conversion `posix_path` applies (a layout
/// spelled `a//b` renders `/a/b`, never the raw spelling
/// `PosixPath` rejects for empty components). Host-shaped
/// and non-UTF-8 spellings refuse rather than rendering
/// lossily into a different in-root path. This is the
/// one conversion the rpmbuild `_topdir` define, the
/// baselibs script, the post-build checks script, and
/// the srpms path all share, so every root script
/// receives the same path for a noncanonical layout
/// spelling, on every host.
pub(crate) fn executor_path_text(path: &Path) -> Result<(String, bool), BackendError> {
    let Some(text) = path.to_str() else {
        return Err(BackendError::Unsupported(
            "executor path is not valid UTF-8".into(),
        ));
    };
    if host_shaped(text) {
        return Err(BackendError::Unsupported(
            "executor path is host-shaped (drive, UNC, or \
             backslash-rooted); it names an executor-namespace \
             path, not a host path"
                .into(),
        ));
    }
    if executor_absolute(text) {
        Ok((text.to_owned(), true))
    } else if text == "." {
        Ok(("/".to_owned(), false))
    } else {
        Ok((format!("/{}", posix_path(path)?), false))
    }
}

/// One `rpmbuild` invocation: the command plus the config
/// files that must be staged into the root before it runs.
/// Caller and distro macros travel in the staged
/// `~/.rpmmacros`, never argv, so the command alone is not
/// a complete invocation; callers stage `config_files`
/// alongside it or the configured definitions are lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmbuildInvocation {
    pub command: BuildCommand,
    pub config_files: Vec<ConfigFile>,
}

/// Build the `rpmbuild` invocation run inside the prepared root.
///
/// Argument order is deterministic: stage, `--target`, `--buildroot`, the
/// engine `_topdir` `--define` (the only argv macro: caller and
/// distro macros travel in the staged `~/.rpmmacros`, loaded
/// after the platform macros rpmbuild reloads for `--target`),
/// `--with`/`--without` toggles,
/// then the recipe path as given. The request distro identifier is
/// not interpreted; distro macros arrive as config data. A
/// relative config topdir is root-relative: the `_topdir`
/// define carries it as a root-relative path for the executor
/// to resolve against the mount point or prepared root
/// directory, so it is absolute in the executor namespace and
/// never names the host layout root. An absolute topdir is
/// caller data in the executor namespace and passes through.
/// Topdir and buildroot must be expansion-safe either way:
/// both are RPM macro bodies (`%` syntax in either expands
/// before use) and expand into spec shell sections, and a
/// relative topdir's resolved prefix is checked by the
/// executor at resolution. Topdir and buildroot name paths
/// in the executor namespace, not on the host: an absolute
/// spelling starts with `/` on every host, and a host-shaped
/// spelling (drive, UNC, backslash-rooted) is refused rather
/// than rendered into the root.
pub fn rpmbuild_command(
    config: &RpmConfig,
    request: &BuildRequest,
) -> Result<RpmbuildInvocation, BackendError> {
    rpmbuild_command_for_stage(config, request, config.effective_stage())
}

/// Build the `rpmbuild` command for one explicit stage, with the
/// rest of the configuration unchanged.
pub fn rpmbuild_command_for_stage(
    config: &RpmConfig,
    request: &BuildRequest,
    stage: Stage,
) -> Result<RpmbuildInvocation, BackendError> {
    let mut staged = config.clone();
    staged.set_stage(Some(stage));
    let config = &staged;
    validate_recipe_path(request.recipe())?;
    validate_token("target architecture", request.arch())?;
    buildcrab_core::contract::validate_canonical_distro(request.distro().id())
        .map_err(|error| BackendError::Unsupported(error.to_string()))?;
    for (what, path) in [
        ("topdir", Some(config.topdir())),
        ("buildroot", config.buildroot()),
    ] {
        let Some(path) = path else { continue };
        let Some(text) = path.to_str() else {
            return Err(BackendError::InvalidRecipe(format!(
                "{what} is not valid UTF-8"
            )));
        };
        if host_shaped(text) {
            return Err(BackendError::Unsupported(format!(
                "{what} is host-shaped (drive, UNC, or backslash-rooted); \
                 it names an executor-namespace path, not a host path"
            )));
        }
        // A relative topdir is root-relative, so check its
        // complete rendering with the leading slash, never
        // the raw relative text standalone: a first component
        // starting with `~` resolves under the executor
        // prefix as a plain name character. An absolute
        // topdir and the buildroot are literal executor
        // paths and are checked as given.
        let checked = if what == "topdir" && !executor_absolute(text) {
            executor_path_text(path)?.0
        } else {
            text.to_owned()
        };
        if !buildcrab_core::runner::expansion_safe_path(&checked) {
            return Err(BackendError::Unsupported(format!(
                "{what} {text:?} is not expansion-safe: it is an RPM macro \
                 body and expands into spec shell sections"
            )));
        }
    }
    let Some(recipe) = request.recipe().to_str() else {
        return Err(BackendError::InvalidRecipe(
            "recipe path is not valid UTF-8".into(),
        ));
    };

    // Validates the caller _topdir and jobs conflicts; the
    // macro set itself travels in the staged rpmmacros
    // file returned with the command. The staged file and
    // the --undefine argv derive from this one final set.
    let _effective = config.effective_macros()?;
    let staged_macros = config.staged_macros()?;
    staged_macros.validate_rpmmacros()?;

    let mut args: Vec<StepText> = vec![
        stage.flag().into(),
        "--target".into(),
        request.arch().into(),
    ];
    if let Some(buildroot) = config.buildroot() {
        // Judged UTF-8 above; refuse again rather than
        // render a replacement-character path.
        let Some(buildroot) = buildroot.to_str() else {
            return Err(BackendError::InvalidRecipe(
                "buildroot is not valid UTF-8".into(),
            ));
        };
        args.push("--buildroot".into());
        args.push(buildroot.to_owned().into());
    }
    // Only _topdir and final-state undefines ride argv:
    // _topdir as a root-relative path for a relative topdir
    // so the executor resolves it against the prepared
    // root, undefines because a macro file cannot undefine
    // and rpm applies argv undefines after the macro files.
    for name in staged_macros.undefines() {
        args.push(format!("--undefine={name}").into());
    }
    args.push("--define".into());
    let (topdir_text, topdir_absolute) = executor_path_text(config.topdir())?;
    if topdir_absolute {
        args.push(format!("_topdir {topdir_text}").into());
    } else {
        let root_path = PosixPath::new(topdir_text)
            .map_err(|error| BackendError::Unsupported(error.to_string()))?;
        args.push(StepText::literal_then_root_path("_topdir ", root_path));
    }
    for feature in config.with() {
        args.push("--with".into());
        args.push(feature.clone().into());
    }
    for feature in config.without() {
        args.push("--without".into());
        args.push(feature.clone().into());
    }
    for (enabled, flag) in [
        (config.nodeps(), "--nodeps"),
        (config.nocheck(), "--nocheck"),
    ] {
        if enabled {
            args.push(flag.into());
        }
    }
    if let Some(flag) = config.verbosity().flag() {
        args.push(flag.into());
    }
    args.push(buildcrab_core::backend::posix_path(Path::new(recipe))?.into());
    let command = BuildCommand::new_typed("rpmbuild", args)?;
    // Macro transport is the stock rpmmacros file in the
    // build user's home, loaded after the platform macros:
    // argv --define values are replaced when rpmbuild
    // reloads platform macros for --target, and the
    // debuginfo %prep/%package insertion only declares its
    // subpackages from the macro file. Only _topdir stays
    // an argv define, as a root-relative path.
    let rendered = staged_macros.render_rpmmacros();
    let config_files = if rendered.trim_ascii().is_empty() {
        Vec::new()
    } else {
        vec![ConfigFile {
            path: request.root_layout().home().join(".rpmmacros"),
            contents: rendered,
            mode: 0o644,
        }]
    };
    Ok(RpmbuildInvocation {
        command,
        config_files,
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;
    use crate::rpm::config::BuildMode;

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
    fn argv_is_deterministic_and_shell_free() {
        let mut config = RpmConfig::new("/build/topdir").unwrap();
        config.macros_mut().define("dist", ".example").unwrap();
        config.with_feature("docs").unwrap();
        config.without_feature("check").unwrap();
        config.set_jobs(NonZeroU32::new(8));
        let command = rpmbuild_command(&config, &request()).unwrap().command;
        assert_eq!(command.program(), "rpmbuild");
        assert_eq!(
            command.args(),
            [
                "-ba",
                "--target",
                "x86_64",
                "--define",
                "_topdir /build/topdir",
                "--with",
                "docs",
                "--without",
                "check",
                "demo.spec",
            ]
        );
    }

    #[test]
    fn expansion_unsafe_topdir_and_buildroot_refused() {
        // `_topdir` and the buildroot are RPM macro bodies
        // and expand into spec shell sections; an
        // expansion-unsafe literal refuses at command
        // construction, relative or absolute. The resolved
        // prefix of a relative topdir is the executor's check.
        for topdir in [
            "my topdir",
            "/build root/topdir",
            "topdir*",
            "/build$HOME/topdir",
            "top%nil",
            "/build%nil/topdir",
            "/build:~root/topdir",
        ] {
            let config = RpmConfig::new(topdir).unwrap();
            let error = rpmbuild_command(&config, &request()).unwrap_err();
            assert!(
                error.to_string().contains("expansion-safe"),
                "{topdir}: {error}"
            );
        }
        for buildroot in ["/build root", "/build%nil", "/build:~root"] {
            let mut config = RpmConfig::default();
            config
                .set_buildroot(Some(std::path::PathBuf::from(buildroot)))
                .unwrap();
            let error = rpmbuild_command(&config, &request()).unwrap_err();
            assert!(
                error.to_string().contains("expansion-safe"),
                "{buildroot}: {error}"
            );
        }
    }

    #[test]
    fn host_shaped_topdir_and_buildroot_refused() {
        // Topdir and buildroot are executor-namespace paths:
        // drive, UNC, and backslash-rooted spellings name host
        // locations, not in-root paths, and refuse on every
        // host instead of rendering into argv.
        for topdir in [
            r"C:\build\topdir",
            "C:/build/topdir",
            r"\build\topdir",
            r"\\server\share\topdir",
            "//server/share/topdir",
        ] {
            let config = RpmConfig::new(topdir).unwrap();
            assert!(rpmbuild_command(&config, &request()).is_err(), "{topdir}");
        }
        for buildroot in [
            r"C:\build\root",
            "C:/build/root",
            "C:root",
            r"\build\root",
            r"\\server\share\root",
            "//server/share/root",
        ] {
            let mut config = RpmConfig::default();
            config
                .set_buildroot(Some(std::path::PathBuf::from(buildroot)))
                .unwrap();
            assert!(
                rpmbuild_command(&config, &request()).is_err(),
                "{buildroot}"
            );
        }
        // Only the drive colon refuses: a colon later in an
        // absolute executor path is a plain name character.
        let config = RpmConfig::new("/build:topdir").unwrap();
        assert!(rpmbuild_command(&config, &request()).is_ok());
        let mut config = RpmConfig::default();
        config
            .set_buildroot(Some(std::path::PathBuf::from("/build:root")))
            .unwrap();
        assert!(rpmbuild_command(&config, &request()).is_ok());
    }

    #[test]
    fn executor_path_text_is_the_shared_layout_conversion() {
        // Absolute literal, dot is the root, relative
        // renders root-relative with empty components
        // collapsed: the one conversion every root
        // script receives. Host-shaped spellings refuse.
        for (path, text, absolute) in [
            ("/build/topdir", "/build/topdir", true),
            (".", "/", false),
            ("out/topdir", "/out/topdir", false),
            ("out//topdir", "/out/topdir", false),
        ] {
            assert_eq!(
                executor_path_text(Path::new(path)).unwrap(),
                (text.to_owned(), absolute),
                "{path}"
            );
        }
        for path in ["//server/share", "C:/build", r"\build"] {
            // The refusal names the construct, never the
            // caller path, like posix_path.
            let error = executor_path_text(Path::new(path)).unwrap_err();
            assert!(!error.to_string().contains(path), "{error}");
        }
    }

    #[test]
    fn relative_tilde_topdir_is_root_relative() {
        // A relative topdir is root-relative: it renders with
        // a leading slash under the executor prefix, so a
        // first component starting with `~` is a plain name
        // character, never tilde expansion. Checking the raw
        // relative text standalone would refuse it while
        // accepting the nested spelling.
        for (topdir, resolved) in [
            ("~top", "_topdir /buildroot/~top"),
            ("~/topdir", "_topdir /buildroot/~/topdir"),
            ("out/~top", "_topdir /buildroot/out/~top"),
        ] {
            let config = RpmConfig::new(topdir).unwrap();
            let command = rpmbuild_command(&config, &request()).unwrap().command;
            assert!(
                command
                    .resolved_args("/buildroot")
                    .unwrap()
                    .contains(&resolved.to_owned()),
                "{topdir}"
            );
        }
    }

    #[test]
    fn build_modes_map_to_rpmbuild_flags() {
        for (mode, flag) in [
            (BuildMode::All, "-ba"),
            (BuildMode::Binary, "-bb"),
            (BuildMode::Source, "-bs"),
        ] {
            let mut config = RpmConfig::default();
            config.set_mode(mode);
            let command = rpmbuild_command(&config, &request()).unwrap().command;
            assert_eq!(command.args()[0], flag);
        }
    }

    #[test]
    fn invalid_recipe_arch_and_distro_fail_loudly() {
        let config = RpmConfig::default();
        for recipe in [
            "demo.spec.in",
            ".spec",
            "-demo.spec",
            "-bp/demo.spec",
            "--define=evil/demo.spec",
            "PKGBUILD",
            "demo.SPEC",
        ] {
            let request = request().with_recipe(recipe).unwrap();
            assert!(rpmbuild_command(&config, &request).is_err(), "{recipe:?}");
        }
        for arch in [
            "",
            "-x86_64",
            "..",
            "x86_64 --define",
            "x86_64;rm",
            "x86/64",
        ] {
            // The contract rejects some tokens before the backend
            // sees them; either refusal is fail-closed.
            let refused = match request().with_arch(arch) {
                Ok(request) => rpmbuild_command(&config, &request).is_err(),
                Err(_) => true,
            };
            assert!(refused, "{arch:?}");
        }
        assert!(
            buildcrab_core::contract::DistroConfig::new("").is_err(),
            "empty distro id is refused by the contract"
        );
    }

    #[test]
    fn spec_recipe_names() {
        assert!(is_spec_recipe("demo.spec"));
        assert!(is_spec_recipe("demo+flavor.spec"));
        assert!(!is_spec_recipe(".spec"));
        assert!(!is_spec_recipe("demo.spec.in"));
        assert!(!is_spec_recipe("dir/demo.spec"));
        assert!(!is_spec_recipe("dir\\demo.spec"));
        // A leading-dash file name has no safe spelling: the
        // contract refuses the `./` form, and the bare form would
        // reach rpmbuild as an option.
        assert!(request().with_recipe("./-demo.spec").is_err());
        let request = request().with_recipe("-demo.spec").unwrap();
        assert!(rpmbuild_command(&RpmConfig::default(), &request).is_err());
        // The argv recipe is the staged in-root path; an absolute
        // host path is refused rather than rendered into the root.
        let absolute = request.clone().with_recipe("/elsewhere/demo.spec").unwrap();
        assert!(rpmbuild_command(&RpmConfig::default(), &absolute).is_err());
    }

    #[test]
    fn invocation_carries_the_staged_macro_file() {
        // The command alone loses configured definitions:
        // the invocation returns the ~/.rpmmacros file to
        // stage beside it, jobs included, and the argv
        // undefines come from the same final set.
        let mut config = RpmConfig::default();
        config.macros_mut().define("dist", ".example").unwrap();
        config
            .macros_mut()
            .verbatim_line("%undefine _enable_debug_packages")
            .unwrap();
        config.set_jobs(NonZeroU32::new(8));
        let invocation = rpmbuild_command(&config, &request()).unwrap();
        assert_eq!(invocation.config_files.len(), 1);
        let file = &invocation.config_files[0];
        assert_eq!(file.path, Path::new("home/abuild/.rpmmacros"));
        assert!(
            file.contents.contains("%dist .example"),
            "{}",
            file.contents
        );
        assert!(
            file.contents.contains("%_smp_mflags -j8"),
            "{}",
            file.contents
        );
        assert!(
            invocation
                .command
                .resolved_args("/buildroot")
                .unwrap()
                .contains(&"--undefine=_enable_debug_packages".to_owned())
        );
        // Jobs beside a final %undefine _smp_mflags refuses
        // instead of staging -jN and undefining it in argv.
        let mut config = RpmConfig::default();
        config
            .macros_mut()
            .verbatim_line("%undefine _smp_mflags")
            .unwrap();
        config.set_jobs(NonZeroU32::new(8));
        assert!(rpmbuild_command(&config, &request()).is_err());
    }

    #[test]
    fn stage_and_option_argv() {
        let mut config = RpmConfig::default();
        config.set_stage(Some(Stage::Prep));
        let command = rpmbuild_command(&config, &request()).unwrap().command;
        assert_eq!(command.args()[0], "-bp");
        // Explicit stage overrides the configured one.
        let command = rpmbuild_command_for_stage(&config, &request(), Stage::BuildRequires)
            .unwrap()
            .command;
        assert_eq!(command.args()[0], "-br");

        let mut config = RpmConfig::default();
        config.set_nodeps(true);
        config.set_nocheck(true);
        config.set_verbosity(crate::rpm::config::Verbosity::Quiet);
        config
            .set_buildroot(Some(std::path::PathBuf::from("/build/root")))
            .unwrap();
        let command = rpmbuild_command(&config, &request()).unwrap().command;
        assert_eq!(
            command.args(),
            [
                "-ba",
                "--target",
                "x86_64",
                "--buildroot",
                "/build/root",
                "--define",
                // Relative topdir is root-relative; the
                // executor resolves it against the root.
                "_topdir /topdir",
                "--nodeps",
                "--nocheck",
                "--quiet",
                "demo.spec",
            ]
        );
    }
}
