//! Typed models for macro families defined by macro
//! packages in the build root (systemd, ruby, and python
//! macros). Each family states what its expansion can
//! introduce: dependency text, scriptlet shell, a stored
//! definition, or subpackages derived from explicit flavor
//! inputs. An invocation outside the modelled argument
//! grammar is not modelled and fails closed at the caller;
//! no subpackage set is derived from a guessed flavor list.

/// Caller-supplied inputs for macro families whose
/// expansion depends on the build environment. `pythons`
/// is the `%pythons` build set and `primary_python` the
/// `%primary_python` flavor, as literal flavor names from
/// distro/caller macro definitions. Absent inputs leave
/// `%python_subpackages` unmodelled unless the spec itself
/// defines `%pythons` literally.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacroFamilyInputs {
    pub pythons: Option<Vec<String>>,
    pub primary_python: Option<String>,
}

impl MacroFamilyInputs {
    /// Inputs from literal macro values; a value that is
    /// not a literal flavor list is dropped, so the family
    /// that needs it refuses instead of guessing.
    pub fn from_macro_values(pythons: Option<&str>, primary_python: Option<&str>) -> Self {
        Self {
            pythons: pythons.and_then(parse_flavor_list),
            primary_python: primary_python
                .map(str::trim)
                .filter(|flavor| is_python_flavor(flavor))
                .map(str::to_owned),
        }
    }
}

/// A python flavor name: `python`, `python3`, a versioned
/// `python3<minor>`, or `pypy3`.
pub fn is_python_flavor(name: &str) -> bool {
    if name == "pypy3" {
        return true;
    }
    let Some(rest) = name.strip_prefix("python") else {
        return false;
    };
    rest.is_empty() || rest.bytes().all(|byte| byte.is_ascii_digit())
}

/// A literal flavor list (`python311 python312`), or
/// `None` for an empty, macro-bearing, duplicated, or
/// non-flavor value.
pub fn parse_flavor_list(value: &str) -> Option<Vec<String>> {
    let flavors: Vec<String> = value.split_ascii_whitespace().map(str::to_owned).collect();
    if flavors.is_empty()
        || !flavors.iter().all(|flavor| is_python_flavor(flavor))
        || flavors
            .iter()
            .enumerate()
            .any(|(index, flavor)| flavors[..index].contains(flavor))
    {
        return None;
    }
    Some(flavors)
}

/// Dependency macros: the expansion is dependency text
/// (names with optional version bounds), never a section.
const DEPENDENCY_MACROS: &[&str] = &[
    "ruby",
    "rubydevel",
    "rubygem",
    "python_module",
    "python_dist_name",
    "python2_dist",
    "python3_dist",
];

/// Scriptlet macros: the expansion is shell for the named
/// units, never a section.
const SCRIPTLET_MACROS: &[&str] = &[
    "systemd_pre",
    "systemd_post",
    "systemd_preun",
    "systemd_postun",
    "systemd_postun_with_restart",
    "systemd_user_pre",
    "systemd_user_post",
    "systemd_user_preun",
    "systemd_user_postun",
    "systemd_user_postun_with_restart",
    "service_add_pre",
    "service_add_post",
    "service_del_preun",
    "service_del_postun",
    "service_del_postun_without_restart",
    "service_del_postun_with_restart",
    "tmpfiles_create_package",
    "sysusers_create_package",
    "udev_hwdb_update",
    "ldconfig_scriptlets",
];

/// Bare statements whose expansion is a stored definition
/// (the python build set, the dependency generator), never
/// a section or a package.
pub const STORED_DEFINITION_MACROS: &[&str] = &[
    "sle15_python_module_pythons",
    "python_enable_dependency_generator",
];

/// Whether `%{name argument}` is a modelled family
/// invocation: a known family with an argument in its
/// grammar. The caller checks the name is not defined or
/// overridden in the spec or caller environment first; a
/// redefined family name keeps its own expansion.
pub fn modelled_parametric(name: &str, argument: &str) -> bool {
    if argument.contains('\n') {
        return false;
    }
    if DEPENDENCY_MACROS.contains(&name) {
        return modelled_dependency_argument(name, argument);
    }
    if SCRIPTLET_MACROS.contains(&name) {
        return modelled_scriptlet_argument(name, argument);
    }
    false
}

/// One token with only literal dependency/unit characters
/// and simple macro references (`%{name}`, `%{?name}`,
/// `%name`) embedded. Generation, shell, quoting, and
/// section text never validate.
fn modelled_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let mut rest = token;
    while let Some(index) = rest.find('%') {
        if !rest[..index]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._+~:@".contains(&byte))
        {
            return false;
        }
        rest = &rest[index + 1..];
        if let Some(inner) = rest.strip_prefix('{') {
            let inner = inner
                .strip_prefix("!?")
                .or_else(|| inner.strip_prefix("?!"))
                .or_else(|| inner.strip_prefix('?'))
                .unwrap_or(inner);
            let Some((name, after)) = inner.split_once('}') else {
                return false;
            };
            if !is_macro_ident(name) {
                return false;
            }
            rest = after;
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            if !is_macro_ident(&rest[..end]) {
                return false;
            }
            rest = &rest[end..];
        }
    }
    rest.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._+~:@".contains(&byte))
}

fn is_macro_ident(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_digit())
}

fn is_operator(token: &str) -> bool {
    matches!(token, "<" | ">" | "=" | "<=" | ">=" | "!=")
}

/// A version token: literal version characters or a simple
/// macro reference, as `modelled_token` judges.
fn modelled_version(token: &str) -> bool {
    modelled_token(token)
}

fn modelled_dependency_argument(name: &str, argument: &str) -> bool {
    let tokens: Vec<&str> = argument.split_ascii_whitespace().collect();
    match name {
        // `%{ruby >= 2.0}`: an optional bound on the
        // interpreter the family names itself.
        "ruby" | "rubydevel" => match tokens.as_slice() {
            [version] => modelled_version(version),
            [operator, version] => is_operator(operator) && modelled_version(version),
            _ => false,
        },
        // `%{python_dist_name foo}`: one module name.
        "python_dist_name" | "python2_dist" | "python3_dist" => {
            matches!(tokens.as_slice(), [module] if modelled_token(module))
        }
        // `%{rubygem foo >= 1}`, `%{python_module foo}`:
        // a module name with an optional bound. Boolean
        // dependency tails and other exotic shapes refuse.
        _ => match tokens.as_slice() {
            [module] => modelled_token(module),
            [module, operator, version] => {
                modelled_token(module) && is_operator(operator) && modelled_version(version)
            }
            _ => false,
        },
    }
}

fn modelled_scriptlet_argument(name: &str, argument: &str) -> bool {
    let tokens: Vec<&str> = argument.split_ascii_whitespace().collect();
    if name == "ldconfig_scriptlets" {
        // `%{ldconfig_scriptlets}` or with `-n <package>`.
        return match tokens.as_slice() {
            [] => true,
            ["-n", package] => modelled_token(package),
            _ => false,
        };
    }
    // Unit names with optional `--flag` options; at least
    // one unit, as the macros themselves require.
    let mut units = 0;
    for token in tokens {
        if let Some(flag) = token.strip_prefix("--") {
            if flag.is_empty()
                || !flag
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return false;
            }
        } else if modelled_token(token) {
            units += 1;
        } else {
            return false;
        }
    }
    units > 0
}

/// The subpackages `%python_subpackages` generates for a
/// main package name under an explicit flavor build set,
/// or `None` when the shape is outside the model: the main
/// name carries no python flavor prefix, the primary
/// flavor a `python3-` main name stands for is unknown or
/// outside the build set, or a generated name collides
/// with the main name. `python-<mod>` generates every
/// flavor; `<flavor>-<mod>` generates the others.
pub fn python_generated_packages(
    main_name: &str,
    pythons: &[String],
    primary_python: Option<&str>,
) -> Option<Vec<String>> {
    let (prefix, module) = main_name.split_once('-')?;
    if module.is_empty() || module.contains('%') || !is_python_flavor(prefix) {
        return None;
    }
    let skip = if prefix == "python" {
        None
    } else if prefix == "python3" {
        let primary = primary_python?;
        if !pythons.iter().any(|flavor| flavor == primary) {
            return None;
        }
        Some(primary)
    } else if pythons.iter().any(|flavor| flavor == prefix) {
        Some(prefix)
    } else {
        return None;
    };
    let generated: Vec<String> = pythons
        .iter()
        .filter(|flavor| Some(flavor.as_str()) != skip)
        .map(|flavor| format!("{flavor}-{module}"))
        .collect();
    if generated.iter().any(|name| name == main_name) {
        return None;
    }
    Some(generated)
}

/// Whether `name` is a dependency-text family macro.
pub(crate) fn is_dependency_family(name: &str) -> bool {
    DEPENDENCY_MACROS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_family_arguments() {
        for (name, argument) in [
            ("ruby", ">= 2.0"),
            ("rubydevel", ">= 3.2"),
            ("rubygem", "gem2rpm"),
            ("rubygem", "pry >= 0.14"),
            ("python_module", "foo"),
            ("python_module", "foo >= %{version}"),
            ("python_module", "python-foo < 2"),
            ("python_dist_name", "foo-bar"),
            ("python3_dist", "foo"),
        ] {
            assert!(modelled_parametric(name, argument), "{name} {argument}");
        }
        for (name, argument) in [
            ("ruby", "%package sub"),
            ("ruby", ">= $(echo 1)"),
            ("rubygem", "foo; rm -rf /"),
            ("python_module", "foo if %python-base < 3.7"),
            ("python_module", "%{expand:foo}"),
            ("python_module", "foo\n%package sub"),
            ("python_dist_name", "foo bar"),
            ("frobnicate", "foo"),
        ] {
            assert!(!modelled_parametric(name, argument), "{name} {argument}");
        }
    }

    #[test]
    fn scriptlet_family_arguments() {
        for (name, argument) in [
            ("systemd_user_preun", "plasma-kwin_wayland.service"),
            ("systemd_post", "--user demo.service other.socket"),
            ("service_del_preun", "%{name}.service"),
            ("ldconfig_scriptlets", ""),
            ("ldconfig_scriptlets", "-n libdemo%{?psuffix}4"),
        ] {
            assert!(modelled_parametric(name, argument), "{name} {argument}");
        }
        for (name, argument) in [
            ("systemd_user_preun", ""),
            ("systemd_post", "demo.service; %package sub"),
            ("systemd_post", "$(echo demo.service)"),
            ("ldconfig_scriptlets", "-n"),
            ("ldconfig_scriptlets", "libdemo4 extra"),
        ] {
            assert!(!modelled_parametric(name, argument), "{name} {argument}");
        }
    }

    #[test]
    fn flavor_inputs_and_generated_packages() {
        let inputs = MacroFamilyInputs::from_macro_values(
            Some("python311 python312 python313"),
            Some("python313"),
        );
        let pythons = inputs.pythons.as_deref().unwrap();
        assert_eq!(
            python_generated_packages("python-demo", pythons, inputs.primary_python.as_deref()),
            Some(vec![
                "python311-demo".into(),
                "python312-demo".into(),
                "python313-demo".into()
            ])
        );
        assert_eq!(
            python_generated_packages("python3-demo", pythons, inputs.primary_python.as_deref()),
            Some(vec!["python311-demo".into(), "python312-demo".into()])
        );
        assert_eq!(
            python_generated_packages("python311-demo", pythons, None),
            Some(vec!["python312-demo".into(), "python313-demo".into()])
        );
        // No primary flavor, no derivation for a python3-
        // main name; no flavor prefix, no derivation.
        assert_eq!(
            python_generated_packages("python3-demo", pythons, None),
            None
        );
        assert_eq!(python_generated_packages("demo", pythons, None), None);
        assert_eq!(parse_flavor_list("python311 %{pythons}"), None);
        assert_eq!(parse_flavor_list("python311 python311"), None);
        assert_eq!(parse_flavor_list(""), None);
    }
}
