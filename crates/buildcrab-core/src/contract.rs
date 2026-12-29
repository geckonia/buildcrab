//! Typed build contract shared by the engine, backends, and callers.
//!
//! Distro identifiers and release strings carry one canonical
//! form (see [`validate_canonical_distro`]): claimed entries and
//! request targets match by exact string, with no case folding,
//! aliasing, or normalization. Architecture names, version
//! constraints, and artifact kinds are opaque strings owned by the
//! backend or distro config, not enums in the core. Distro config is
//! data: keys and values the core does not model round-trip
//! unchanged, so config shapes outside the modelled set remain
//! representable. Unknown fields in the modelled types are rejected
//! on deserialize, except the verdict's top level, which stays
//! additive for newer engines; [`DistroConfig`] settings are the
//! request-side extension point.
//!
//! Every type validates on construction and on deserialize, so a
//! value read from the wire carries the same invariants as a value
//! built in code.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::metrics::{Metrics, stage_metric};

/// A contract value that cannot be represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    /// A required field is empty.
    EmptyField {
        /// Field name, as serialized.
        field: &'static str,
    },
    /// A field value breaks its format rule.
    InvalidField {
        /// Field name, as serialized.
        field: &'static str,
        /// The rule the value breaks.
        reason: &'static str,
    },
    /// A path breaks its layout rule.
    InvalidPath {
        /// Field name, as serialized.
        field: &'static str,
        /// The rejected path.
        path: PathBuf,
        /// The rule the path breaks.
        reason: &'static str,
    },
    /// Two layout directories name the same directory.
    DuplicateLayoutDirectory {
        /// The directory named twice.
        directory: PathBuf,
    },
    /// The serialized contract version is not supported.
    UnsupportedContractVersion {
        /// Version found on the wire.
        found: u32,
        /// Version this build supports.
        supported: u32,
    },
}

impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractError::EmptyField { field } => write!(f, "{field} must not be empty"),
            ContractError::InvalidField { field, reason } => write!(f, "{field} {reason}"),
            ContractError::InvalidPath { field, reason, .. } => {
                write!(f, "{field} path {reason}")
            }
            ContractError::DuplicateLayoutDirectory { .. } => {
                write!(f, "a layout directory is named more than once")
            }
            ContractError::UnsupportedContractVersion { found, supported } => write!(
                f,
                "unsupported contract_version {found}; supported version is {supported}"
            ),
        }
    }
}

impl std::error::Error for ContractError {}

/// Identifier form for info-output vocabulary (backend ids,
/// capabilities, formats, arches, evidence identifiers): bounded
/// ASCII alphanumeric segments joined by `.`, `_`, or `-`. No
/// URL, userinfo, query, or fragment shape can ride into
/// published info output.
pub(crate) fn validate_identifier(field: &'static str, value: &str) -> Result<(), ContractError> {
    if value.is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    let valid = value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && value
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && !value
            .as_bytes()
            .windows(2)
            .any(|pair| !pair[0].is_ascii_alphanumeric() && !pair[1].is_ascii_alphanumeric());
    if valid {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be a bounded identifier",
        })
    }
}

/// Package-name form: bounded, ASCII alphanumeric plus `.`,
/// `_`, `-`, `+` (`gcc-c++`, `libstdc++-devel`, `g++`). No URL,
/// userinfo, query, or fragment shape: `@` is not a package-name
/// character in any supported format, so `user@host` refuses.
pub(crate) fn validate_package_name(field: &'static str, value: &str) -> Result<(), ContractError> {
    if value.is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    let valid = value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
    if valid {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be a bounded package name",
        })
    }
}

/// Architecture qualifiers a dependency name may carry after a
/// single bare colon (`python3:any`, `libc6:amd64`). Anything
/// else after a bare colon is a label:secret shape, not a name.
const ARCH_QUALIFIERS: &[&str] = &[
    "any",
    "all",
    "native",
    "noarch",
    "src",
    "amd64",
    "arm64",
    "armel",
    "armhf",
    "i386",
    "i586",
    "i686",
    "x86_64",
    "aarch64",
    "armv6l",
    "armv7l",
    "ppc64",
    "ppc64le",
    "s390",
    "s390x",
    "riscv64",
    "loong64",
    "mips",
    "mipsel",
    "mips64",
    "mips64el",
    "powerpc",
    "sparc64",
    "alpha",
    "ppc64el",
    "hurd-amd64",
    "hurd-i386",
    "kfreebsd-amd64",
    "kfreebsd-i386",
    "hppa",
    "ia64",
    "m68k",
    "sh4",
    "x32",
];

/// Whether every colon in an opaque name is a legitimate name
/// colon: inside balanced parentheses (`perl(Net::FTP)`), an apk
/// provider prefix (`so:libssl.so.3`, `cmd:git`, `pc:openssl`),
/// a kiwi scheduler virtual (`kiwi-image:oem`,
/// `kiwi-filesystem:ext4`, `kiwi-packagemanager:zypper`), or a
/// single architecture qualifier (`python3:any`). A bare
/// label:secret colon refuses.
fn opaque_colons_valid(value: &str) -> bool {
    let mut depth = 0usize;
    let mut bare = Vec::new();
    for (index, c) in value.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            ':' if depth == 0 => bare.push(index),
            _ => {}
        }
    }
    if depth != 0 {
        return false;
    }
    match bare.as_slice() {
        [] => true,
        [at] => {
            let (prefix, suffix) = (&value[..*at], &value[at + 1..]);
            (matches!(prefix, "so" | "cmd" | "pc") && !suffix.is_empty())
                || (matches!(
                    prefix,
                    "kiwi-image" | "kiwi-filesystem" | "kiwi-packagemanager"
                ) && suffix
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                    && suffix
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')))
                || (ARCH_QUALIFIERS.contains(&suffix)
                    && prefix
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric())
                    && prefix
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')))
        }
        _ => false,
    }
}

/// Opaque dependency-name form (`pkgconfig(...)`, `/bin/sh`,
/// `perl(strict)`, sonames, `python3:any`): bounded, no
/// whitespace/control, and no URL/credential shape: no `@`
/// (userinfo), and colons only in the name forms
/// [`opaque_colons_valid`] admits.
pub(crate) fn validate_opaque_name(field: &'static str, value: &str) -> Result<(), ContractError> {
    if value.is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    let valid = value.len() <= 256
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        && !value.contains("://")
        && !value.contains('@')
        && opaque_colons_valid(value)
        && !value.contains(['?', '#', '=', '%']);
    if valid {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be a bounded opaque name without URL credentials",
        })
    }
}

/// Rich-dependency operators: boolean and comparison.
const RICH_OPERATORS: &[&str] = &[
    "and", "or", "with", "without", "if", "else", "unless", "not", ">=", "<=", ">", "<", "=", "!=",
];

const RICH_COMPARISONS: &[&str] = &[">=", "<=", ">", "<", "=", "!="];

/// Rich-dependency tokens: grouping parentheses separate,
/// capability parentheses stay attached to their name
/// (`(perl(Net::FTP) or foo)` names `perl(Net::FTP)`).
/// A `(` adjacent to a name character in the current
/// token (or after a capability `)`, as in
/// `libfoo.so.1()(64bit)`) opens a capability; every
/// other `(` groups — including a nested group after
/// whitespace, a grouping `)`, or an operator word, so
/// `(foo or (1:secret))` and `(foo or(1:secret))` cannot
/// hide a colon inside capability parentheses.
/// Unbalanced parentheses and empty groups refuse
/// (`None`): malformed rich expressions fail closed.
fn rich_tokens(text: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    // Stack of open parentheses: (capability, saw content).
    let mut stack: Vec<(bool, bool)> = Vec::new();
    let mut previous: Option<char> = None;
    for c in text.chars() {
        match c {
            '(' => {
                let capability = !current.is_empty()
                    && !RICH_OPERATORS.contains(&current.as_str())
                    && previous.is_some_and(|prev| {
                        prev.is_ascii_alphanumeric() || matches!(prev, '_' | '.' | '-' | '+' | ')')
                    });
                stack.push((capability, false));
                if capability {
                    current.push(c);
                } else if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            ')' => {
                let (capability, saw_content) = stack.pop()?;
                if capability {
                    current.push(c);
                } else {
                    if !saw_content && current.is_empty() {
                        return None;
                    }
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                if let Some(top) = stack.last_mut() {
                    top.1 = true;
                }
            }
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => {
                current.push(c);
                if let Some(top) = stack.last_mut() {
                    top.1 = true;
                }
            }
        }
        previous = Some(c);
    }
    if !stack.is_empty() {
        return None;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Some(tokens)
}

/// Whether a token sequence names a package: some token
/// that is neither an operator (attached comparison
/// spellings included — legitimate rich tokens never start
/// with `>` or `<`), nor a version (distinguished by
/// position after a comparison operator, not by a leading
/// digit: `(389-ds-base >= 1.0)` names a package,
/// `( > 1.0 )` names nothing), and passes the opaque-name
/// rule. One predicate for the rich check and for
/// conditional macro bodies, so the two cannot diverge.
fn has_name_token(field: &'static str, text: &str) -> bool {
    let Some(tokens) = rich_tokens(text) else {
        return false;
    };
    tokens.iter().enumerate().any(|(index, token)| {
        !RICH_OPERATORS.contains(&token.as_str())
            && !token.starts_with(['>', '<'])
            && !matches!(
                index.checked_sub(1).and_then(|prev| tokens.get(prev)),
                Some(prev) if RICH_COMPARISONS.contains(&prev.as_str())
            )
            && validate_opaque_name(field, token).is_ok()
    })
}

/// Strip supported macro references from a declaration
/// name, replacing each with a placeholder. Supported:
/// `%{name}`, `%{?name}`, `%{!?name}`, conditional
/// `%{?name:body}` / `%{!?name:body}` (the body is kept,
/// stripped recursively), `%name`, and `%%`. Anything else
/// keeps its `%` so the wire-name check refuses it.
fn strip_macro_references(value: &str) -> String {
    fn macro_name_len(text: &str) -> usize {
        text.char_indices()
            .take_while(|(index, c)| {
                if *index == 0 {
                    c.is_ascii_alphabetic() || *c == '_'
                } else {
                    c.is_ascii_alphanumeric() || *c == '_'
                }
            })
            .map(|(index, c)| index + c.len_utf8())
            .last()
            .unwrap_or(0)
    }
    let mut stripped = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('%') {
        stripped.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        // (replacement, remainder) for a supported reference.
        let reference: Option<(String, &str)> = if let Some(inner) = tail.strip_prefix('{') {
            let inner = inner.strip_prefix('!').unwrap_or(inner);
            let inner = inner.strip_prefix('?').unwrap_or(inner);
            let name_len = macro_name_len(inner);
            if name_len == 0 {
                None
            } else if let Some(after) = inner[name_len..].strip_prefix('}') {
                Some(("x".to_owned(), after))
            } else if let Some(body) = inner[name_len..].strip_prefix(':') {
                // Conditional body up to the matching brace;
                // nested references balance.
                let mut depth = 1usize;
                let mut end = None;
                for (index, c) in body.char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = Some(index);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                end.map(|index| {
                    let stripped_body = strip_macro_references(&body[..index]);
                    // A conditional whose literal body names
                    // nothing (empty, operators or a version
                    // only) must not manufacture a name token.
                    let names_something = has_name_token("name", &stripped_body);
                    let replacement = if names_something {
                        format!("x{stripped_body}")
                    } else {
                        stripped_body
                    };
                    (replacement, &body[index + 1..])
                })
            } else {
                None
            }
        } else if let Some(after) = tail.strip_prefix('%') {
            Some(("x".to_owned(), after))
        } else {
            let name_len = macro_name_len(tail);
            (name_len > 0).then(|| ("x".to_owned(), &tail[name_len..]))
        };
        match reference {
            Some((replacement, after)) => {
                stripped.push_str(&replacement);
                rest = after;
            }
            None => {
                stripped.push('%');
                rest = tail;
            }
        }
    }
    stripped.push_str(rest);
    stripped
}

/// Backend declaration dependency-name form: the opaque-name
/// rule, with supported macro references handled first. A
/// spec declaration preserves unexpanded macros
/// (`BuildRequires: %{name}-devel`,
/// `%{?with_foo:foo-devel}`), so references are stripped
/// before the wire-name check; a rich dependency
/// (`(gcc or clang)`) validates token by token. Every
/// other `%` (percent-encoding, shell or URL syntax) and
/// every credential shape (`@`, `://`, bare colons) still
/// refuses. Wire names keep the strict
/// [`validate_opaque_name`] rule.
pub(crate) fn validate_declaration_name(
    field: &'static str,
    value: &str,
) -> Result<(), ContractError> {
    if value.len() > 8192 {
        return Err(ContractError::InvalidField {
            field,
            reason: "must be a bounded opaque name without URL credentials",
        });
    }
    let stripped = strip_macro_references(value);
    // Ordinary single-token names route through the opaque
    // rule even when they end in `)` (`pkgconfig(foo)`,
    // `perl(Net::FTP)`, `foo(x86_64)`); only a leading `(`
    // opens a rich expression.
    if !stripped.chars().any(|c| c.is_whitespace()) && !stripped.starts_with('(') {
        return validate_opaque_name(field, &stripped);
    }
    // Rich dependency: parenthesised boolean tokens, each a
    // bounded opaque name or an operator. Credential shapes
    // refuse through the per-token check.
    let has_name = has_name_token(field, &stripped);
    let valid = has_name
        && stripped.starts_with('(')
        && stripped.ends_with(')')
        && rich_tokens(&stripped).is_some_and(|tokens| {
            tokens.iter().all(|token| {
                RICH_OPERATORS.contains(&token.as_str())
                || (!token.starts_with(['>', '<'])
                    && validate_opaque_name(field, token).is_ok())
                // Version token in a rich constraint, epoch
                // colon included (`>= 1:2.0-3`): a colon is
                // legitimate only between digits, the same
                // epoch rule as the constraint validator, so
                // `1:secret` refuses.
                || (token
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit())
                    && token.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '.' | '-' | '_' | '+' | '~' | '^' | ':')
                    })
                    && token.bytes().enumerate().all(|(index, byte)| {
                        byte != b':'
                            || (index > 0
                                && token.as_bytes()[index - 1].is_ascii_digit()
                                && token
                                    .as_bytes()
                                    .get(index + 1)
                                    .is_some_and(u8::is_ascii_digit))
                    }))
            })
        });
    if valid {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be a bounded opaque name without URL credentials",
        })
    }
}

fn trim_whitespace(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace())
}

fn validate_text(field: &'static str, value: &str) -> Result<(), ContractError> {
    if trim_whitespace(value).is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    if value != trim_whitespace(value) {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not have leading or trailing whitespace",
        });
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not contain control characters",
        });
    }
    Ok(())
}

/// Contract version-constraint form: non-blank, no
/// surrounding whitespace, bounded, and no URL/credential
/// shape. A colon is legitimate only as an epoch separator
/// between digits (`>= 1:2.0`); a bare label:secret colon
/// and percent-encoded text refuse, as in opaque names.
/// `=` stays: it is version syntax (`= 1.0`).
pub(crate) fn validate_constraint(constraint: &str) -> Result<(), ContractError> {
    validate_text("constraint", constraint)?;
    let bytes = constraint.as_bytes();
    let bare_colon = bytes.iter().enumerate().any(|(index, byte)| {
        *byte == b':'
            && !(index > 0
                && bytes[index - 1].is_ascii_digit()
                && bytes.get(index + 1).is_some_and(u8::is_ascii_digit))
    });
    if constraint.len() > 256
        || constraint.chars().any(|c| c.is_control())
        || constraint.contains("://")
        || constraint.contains('@')
        || constraint.contains('?')
        || constraint.contains('#')
        || constraint.contains('%')
        || bare_colon
    {
        return Err(ContractError::InvalidField {
            field: "constraint",
            reason: "must be a bounded constraint without URL credentials",
        });
    }
    Ok(())
}

/// Backend declaration constraint form: the entry verbatim
/// (a deb multiarch-qualified entry such as
/// `libc6:amd64 (>= 2.36)` is legitimate), so only the text
/// rule applies — non-blank, no surrounding whitespace,
/// bounded, no control characters other than internal
/// tab/newline separators. The credential/epoch
/// rule in [`validate_constraint`] is contract-only.
pub(crate) fn validate_declaration_constraint(constraint: &str) -> Result<(), ContractError> {
    if trim_whitespace(constraint).is_empty() {
        return Err(ContractError::EmptyField {
            field: "constraint",
        });
    }
    if constraint != trim_whitespace(constraint) {
        return Err(ContractError::InvalidField {
            field: "constraint",
            reason: "must not have leading or trailing whitespace",
        });
    }
    if constraint.len() > 8192
        || constraint
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
    {
        return Err(ContractError::InvalidField {
            field: "constraint",
            reason: "must be a bounded constraint without control characters",
        });
    }
    Ok(())
}

/// Canonical distro identifier form: ASCII alphanumeric
/// segments joined by single separators (`.`, `-`, `_`, `+`,
/// `:`), starting and ending alphanumeric, at most 128 bytes.
/// The preferred vocabulary is the OBS project name, with the
/// release carried separately when the project name embeds it:
/// `openSUSE:Factory` (no release), `openSUSE:Leap` with
/// release `16.0`, `Debian` with release `12`. A flatpak
/// runtime id (`org.freedesktop.Platform`, release `24.08`) and
/// a plain dist name (`tumbleweed`) are the same form. Matching
/// is exact-string: `opensuse:factory` is a different target
/// from `openSUSE:Factory`, never an alias, and a non-canonical
/// spelling refuses instead of being normalized.
pub fn validate_canonical_distro(value: &str) -> Result<(), ContractError> {
    validate_canonical_name("distro", value, true)
}

/// Canonical release form: [`validate_canonical_distro`]
/// without the `:` separator (`16.0`, `SP7`, `24.08`). A
/// buildconfig `Release:` macro template is not a distro
/// release; it travels as distro setting data, not here.
pub fn validate_canonical_release(value: &str) -> Result<(), ContractError> {
    validate_canonical_name("release", value, false)
}

fn validate_canonical_name(
    field: &'static str,
    value: &str,
    allow_colon: bool,
) -> Result<(), ContractError> {
    if value.is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    let separator = |c: char| matches!(c, '.' | '-' | '_' | '+') || (allow_colon && c == ':');
    let canonical = value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || separator(c))
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && value
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && !value
            .chars()
            .zip(value.chars().skip(1))
            .any(|(a, b)| separator(a) && separator(b));
    if canonical {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be in canonical form: ASCII alphanumeric segments \
                     joined by single separators, exact spelling, no normalization",
        })
    }
}

fn validate_setting_value(value: &str) -> Result<(), ContractError> {
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(ContractError::InvalidField {
            field: "settings",
            reason: "values must not contain control characters",
        });
    }
    Ok(())
}

fn validate_path_text<'a>(field: &'static str, path: &'a Path) -> Result<&'a str, ContractError> {
    if path.as_os_str().is_empty() {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must not be empty",
        });
    }
    let Some(text) = path.to_str() else {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must be valid UTF-8",
        });
    };
    if text.chars().any(|c| c.is_control()) {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must not contain control characters",
        });
    }
    Ok(text)
}

/// Whether a raw path segment is `.`. `components()` drops interior
/// and trailing `.` segments, so the check runs on the raw spelling
/// split by platform separators.
fn has_current_dir_segment(text: &str) -> bool {
    text.split(std::path::is_separator)
        .any(|segment| segment == ".")
}

/// A path inside the build root: relative, with normal components
/// only. Component-clean is a lexical property; filesystem
/// containment (symlinks) is the collector's check at use time.
fn validate_relative_path(field: &'static str, path: &Path) -> Result<(), ContractError> {
    let text = validate_path_text(field, path)?;
    if path.is_absolute() {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must be relative",
        });
    }
    if has_current_dir_segment(text)
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ContractError::InvalidPath {
            field,
            path: path.to_owned(),
            reason: "must not contain root, parent, or current-directory components",
        });
    }
    Ok(())
}

fn validate_root_path(path: &Path) -> Result<(), ContractError> {
    let text = validate_path_text("root", path)?;
    if !path.is_absolute() {
        return Err(ContractError::InvalidPath {
            field: "root",
            path: path.to_owned(),
            reason: "must be absolute",
        });
    }
    if has_current_dir_segment(text)
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(ContractError::InvalidPath {
            field: "root",
            path: path.to_owned(),
            reason: "must not contain parent or current-directory components",
        });
    }
    if path.parent().is_none()
        || !path
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ContractError::InvalidPath {
            field: "root",
            path: path.to_owned(),
            reason: "must not be the filesystem root",
        });
    }
    Ok(())
}

fn validate_recipe_path(path: &Path) -> Result<(), ContractError> {
    let text = validate_path_text("recipe", path)?;
    if has_current_dir_segment(text) {
        return Err(ContractError::InvalidPath {
            field: "recipe",
            path: path.to_owned(),
            reason: "must not contain current-directory components",
        });
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ContractError::InvalidPath {
            field: "recipe",
            path: path.to_owned(),
            reason: "must not contain parent-directory components",
        });
    }
    if !path
        .components()
        .any(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ContractError::InvalidPath {
            field: "recipe",
            path: path.to_owned(),
            reason: "must name a recipe file",
        });
    }
    Ok(())
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_default_root_preparation(value: &RootPreparation) -> bool {
    *value == RootPreparation::default()
}

fn is_default_staging_mode(value: &StagingMode) -> bool {
    *value == StagingMode::default()
}

fn is_default_retry_hint(value: &RetryHint) -> bool {
    *value == RetryHint::default()
}

/// Multiline text (changelog): non-empty, no control characters
/// other than tab and newline.
fn validate_multiline(field: &'static str, value: &str) -> Result<(), ContractError> {
    if trim_whitespace(value).is_empty() {
        return Err(ContractError::EmptyField { field });
    }
    if value
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
    {
        return Err(ContractError::InvalidField {
            field,
            reason: "must not contain control characters other than tab and newline",
        });
    }
    Ok(())
}

/// A build stage, reported structurally instead of scraped from logs.
/// Declaration order is execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Prepare the container root.
    Init,
    /// Install build dependencies into the root.
    Install,
    /// Run recipe scriptlets.
    Scriptlet,
    /// Run the recipe build tool.
    Build,
    /// Collect artifacts from the finished root.
    Artifacts,
}

impl Stage {
    /// Every stage, in execution order.
    pub const ALL: [Stage; 5] = [
        Stage::Init,
        Stage::Install,
        Stage::Scriptlet,
        Stage::Build,
        Stage::Artifacts,
    ];

    /// Stable lowercase name for machine-readable verdicts. The
    /// serialized form is the same string.
    pub fn name(self) -> &'static str {
        match self {
            Stage::Init => "init",
            Stage::Install => "install",
            Stage::Scriptlet => "scriptlet",
            Stage::Build => "build",
            Stage::Artifacts => "artifacts",
        }
    }
}

/// A stage name as it appears in a verdict. Known names map to
/// [`Stage`]; an unknown name from a newer engine is preserved
/// verbatim, never mapped to a default stage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StageName(String);

impl TryFrom<String> for StageName {
    type Error = ContractError;

    fn try_from(name: String) -> Result<Self, ContractError> {
        validate_identifier("stage", &name)?;
        Ok(StageName(name))
    }
}

impl From<StageName> for String {
    fn from(name: StageName) -> String {
        name.0
    }
}

impl From<Stage> for StageName {
    fn from(stage: Stage) -> Self {
        StageName(stage.name().to_owned())
    }
}

impl StageName {
    /// The name verbatim.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The known stage this name denotes, when this engine knows it.
    pub fn known(&self) -> Option<Stage> {
        Stage::ALL.into_iter().find(|stage| stage.name() == self.0)
    }
}

impl std::fmt::Display for StageName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a build failed, in caller-actionable terms. A recipe failure
/// is never reported as an engine failure or the reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorKind {
    /// The engine itself failed (root preparation, executor,
    /// artifact collection machinery).
    Engine,
    /// The requested format, distro, arch, capability, or mode is
    /// not supported or not claimed.
    Unsupported,
    /// No contract version is common to caller and engine.
    #[serde(rename = "contract")]
    ContractMismatch,
    /// The request is malformed or internally inconsistent.
    #[serde(rename = "invalid")]
    InvalidRequest,
    /// The recipe or its build tool failed.
    Recipe,
    /// The caller stopped the build (cancellation, resource-limit
    /// kill, timeout).
    Caller,
    /// The recipe generated build-requirements the prepared root
    /// does not satisfy; the caller re-resolves with the
    /// generated set and redispatches. Never a recipe failure:
    /// stock obs-build signals this with undocumented exit 9.
    #[serde(rename = "generated-build-requires")]
    GeneratedBuildRequires,
}

impl ErrorKind {
    /// Every error kind.
    pub const ALL: [ErrorKind; 7] = [
        ErrorKind::Engine,
        ErrorKind::Unsupported,
        ErrorKind::ContractMismatch,
        ErrorKind::InvalidRequest,
        ErrorKind::Recipe,
        ErrorKind::Caller,
        ErrorKind::GeneratedBuildRequires,
    ];

    /// Stable kebab-case name; the serialized form is the same.
    pub fn name(self) -> &'static str {
        match self {
            ErrorKind::Engine => "engine",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::ContractMismatch => "contract",
            ErrorKind::InvalidRequest => "invalid",
            ErrorKind::Recipe => "recipe",
            ErrorKind::Caller => "caller",
            ErrorKind::GeneratedBuildRequires => "generated-build-requires",
        }
    }
}

/// An error-kind name as it appears in a verdict. An unknown name
/// from a newer engine is preserved verbatim, never mapped to a
/// default kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ErrorKindName(String);

impl TryFrom<String> for ErrorKindName {
    type Error = ContractError;

    fn try_from(name: String) -> Result<Self, ContractError> {
        validate_identifier("error_kind", &name)?;
        Ok(ErrorKindName(name))
    }
}

impl From<ErrorKindName> for String {
    fn from(name: ErrorKindName) -> String {
        name.0
    }
}

impl From<ErrorKind> for ErrorKindName {
    fn from(kind: ErrorKind) -> Self {
        ErrorKindName(kind.name().to_owned())
    }
}

impl ErrorKindName {
    /// The name verbatim.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The known kind this name denotes, when this engine knows it.
    pub fn known(&self) -> Option<ErrorKind> {
        ErrorKind::ALL
            .into_iter()
            .find(|kind| kind.name() == self.0)
    }
}

impl std::fmt::Display for ErrorKindName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// How the build root is owned for one build.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionMode {
    /// The engine prepares the root, installs dependencies, and
    /// runs the recipe tool inside it.
    #[default]
    EngineRoot,
    /// The backend's own tool prepares and owns the root (clean-room
    /// wrappers); the engine runs the plan steps and collects
    /// artifacts without preparing a root itself.
    ProviderOwnsRoot,
    /// The recipe has no static declaration form, so the backend
    /// declares no inputs, dependencies, or exact outputs. The
    /// caller resolves the dependency closure, the engine
    /// prepares the root and installs the staged closure, and
    /// the recipe tool builds inside it; output names are
    /// placeholders matched by kind.
    DeclarationLess,
}

impl ExecutionMode {
    /// Stable kebab-case name; the serialized form is the same.
    pub fn name(self) -> &'static str {
        match self {
            ExecutionMode::EngineRoot => "engine-root",
            ExecutionMode::ProviderOwnsRoot => "provider-owns-root",
            ExecutionMode::DeclarationLess => "declaration-less",
        }
    }
}

/// Whether the engine prepares a fresh root, reuses the prepared
/// root as-is, or cleans it first.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum RootPreparation {
    /// Prepare the root idempotently, keeping existing content.
    #[default]
    Init,
    /// Remove the root content, then prepare a fresh root.
    Clean,
    /// Skip dependency installation; the root is already installed.
    Reuse,
    /// Skip dependency installation and root layout preparation;
    /// the root and its layout are already prepared.
    ReuseTopdir,
}

impl RootPreparation {
    /// Stable kebab-case name; the serialized form is the same.
    pub fn name(self) -> &'static str {
        match self {
            RootPreparation::Init => "init",
            RootPreparation::Clean => "clean",
            RootPreparation::Reuse => "reuse",
            RootPreparation::ReuseTopdir => "reuse-topdir",
        }
    }
}

/// The inclusive range of contract versions an engine speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawContractRange")]
pub struct ContractRange {
    min: u32,
    max: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContractRange {
    min: u32,
    max: u32,
}

impl TryFrom<RawContractRange> for ContractRange {
    type Error = ContractError;

    fn try_from(raw: RawContractRange) -> Result<Self, ContractError> {
        ContractRange::new(raw.min, raw.max)
    }
}

impl ContractRange {
    /// A range of positive versions with `min <= max`.
    pub fn new(min: u32, max: u32) -> Result<Self, ContractError> {
        if min == 0 || max < min {
            return Err(ContractError::InvalidField {
                field: "supported_contract_versions",
                reason: "must be a positive range with min <= max",
            });
        }
        Ok(ContractRange { min, max })
    }

    /// Lowest supported contract version.
    pub fn min(&self) -> u32 {
        self.min
    }

    /// Highest supported contract version.
    pub fn max(&self) -> u32 {
        self.max
    }

    /// Whether `version` is in the range.
    pub fn contains(&self, version: u32) -> bool {
        (self.min..=self.max).contains(&version)
    }
}

/// Validate a declared URL: absolute, with a host, no credentials,
/// and every `%` starting a full hex triplet. The value is never
/// named in the error: a refused URL may carry credentials.
pub fn validate_declared_url(value: &str) -> Result<(), ContractError> {
    validate_url_schemes(value, &["http", "https", "ftp"])
}

/// Validate a distribution URL stamp: a declared URL, plus the
/// OBS `obs://` stamp the worker passes as --disturl. The stamp
/// is metadata, never fetched.
pub fn validate_disturl(value: &str) -> Result<(), ContractError> {
    validate_url_schemes(value, &["http", "https", "ftp", "obs"])
}

/// The raw authority as the URL parser reads it: after the
/// scheme colon, with any leading slashes skipped. A special
/// scheme needs no `//` for the parser to read an authority,
/// so splitting on `://` would read a later authority than
/// the parser's and miss userinfo the parser consumed. A
/// backslash terminates the authority only for special
/// schemes; elsewhere it is userinfo content.
fn raw_url_authority(value: &str) -> &str {
    let Some((scheme, rest)) = value.split_once(':') else {
        return "";
    };
    if matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss" | "ftp" | "file"
    ) {
        rest.trim_start_matches(['/', '\\'])
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or_default()
    } else {
        rest.trim_start_matches('/')
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
    }
}

fn validate_url_schemes(value: &str, schemes: &[&str]) -> Result<(), ContractError> {
    let invalid = |reason: &'static str| ContractError::InvalidField {
        field: "url",
        reason,
    };
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("must be a non-empty URL without whitespace"));
    }
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = |byte: u8| byte.is_ascii_hexdigit();
            if index + 2 >= bytes.len() || !hex(bytes[index + 1]) || !hex(bytes[index + 2]) {
                return Err(invalid("every % must start a full hex triplet"));
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    let parsed = url::Url::parse(value).map_err(|_| invalid("must be an absolute URL"))?;
    if !schemes.contains(&parsed.scheme()) {
        return Err(invalid("scheme is not allowed for this URL"));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(invalid("must name a host"));
    }
    // Any userinfo, even empty, is credentials; the parser does not
    // surface empty userinfo, so the raw authority is checked.
    let authority = raw_url_authority(value);
    if authority.contains('@') || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid("must not carry credentials"));
    }
    Ok(())
}

/// How the source tree is staged into the root.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum StagingMode {
    /// Copy source files into the root.
    #[default]
    Copy,
    /// Copy sources as-is, preserving names verbatim.
    CopyAsIs,
    /// Hardlink sources into the root where the filesystem allows.
    Link,
}

impl StagingMode {
    /// Stable kebab-case name; the serialized form is the same.
    pub fn name(self) -> &'static str {
        match self {
            StagingMode::Copy => "copy",
            StagingMode::CopyAsIs => "copy-as-is",
            StagingMode::Link => "link",
        }
    }
}

/// Build user identity inside the root. Root is not representable:
/// builds run unprivileged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawBuildUserRef")]
pub struct BuildUserRef {
    uid: u32,
    gid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuildUserRef {
    uid: u32,
    gid: u32,
}

impl TryFrom<RawBuildUserRef> for BuildUserRef {
    type Error = ContractError;

    fn try_from(raw: RawBuildUserRef) -> Result<Self, ContractError> {
        BuildUserRef::new(raw.uid, raw.gid)
    }
}

impl BuildUserRef {
    /// A non-root uid/gid pair.
    pub fn new(uid: u32, gid: u32) -> Result<Self, ContractError> {
        if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
            return Err(ContractError::InvalidField {
                field: "build_user",
                reason: "uid and gid must not be root",
            });
        }
        Ok(BuildUserRef { uid, gid })
    }

    /// Build user uid.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Build user gid.
    pub fn gid(&self) -> u32 {
        self.gid
    }
}

/// Caller build metadata stamped into the build environment. All
/// values are opaque strings the backend renders; credentials are
/// never metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawBuildMetadata")]
pub struct BuildMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disturl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incarnation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buildtime: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vcs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_annotation: Option<ContainerAnnotation>,
}

/// The base-container annotation the worker stages beside
/// a docker base image (stock `containers/annotation`):
/// image repositories the base container carries, plus
/// the registry reference and digests it was pulled
/// from. Typed caller input, never recipe content: the
/// docker backend renders it into the containerinfo
/// sidecar (`repos`, `base_registry_*`) instead of
/// dropping it silently the way an unmodelled annotation
/// file would be. Validation is fail-closed at
/// construction and on deserialisation: repository URLs
/// are http(s) without credentials, query, or fragment
/// (a query token would render verbatim into the
/// published sidecar), digests are `sha256:` plus 64
/// hex digits, the registry reference matches
/// registry-reference grammar.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawContainerAnnotation")]
pub struct ContainerAnnotation {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    repos: Vec<AnnotationRepo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry_refname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry_fatdigest: Option<String>,
}

/// One image repository from the base-container
/// annotation. Stock renders its priority as a number,
/// unlike recipe repositories whose priority is a
/// string; the shapes are kept distinct.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawAnnotationRepo")]
pub struct AnnotationRepo {
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    priority: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContainerAnnotation {
    #[serde(default)]
    repos: Vec<AnnotationRepo>,
    #[serde(default)]
    registry_refname: Option<String>,
    #[serde(default)]
    registry_digest: Option<String>,
    #[serde(default)]
    registry_fatdigest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAnnotationRepo {
    url: String,
    #[serde(default)]
    priority: Option<u64>,
}

fn validate_annotation_digest(field: &'static str, value: &str) -> Result<(), ContractError> {
    let hex = value.strip_prefix("sha256:").unwrap_or_default();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ContractError::InvalidField {
            field,
            reason: "must be sha256: plus 64 hex digits",
        });
    }
    Ok(())
}

/// One repository component in docker reference grammar:
/// lowercase alphanumeric segments joined by `.`, `_`,
/// `__`, or one or more `-`. Every other separator shape
/// (`my___image`, `my..image`, `my.-image`) refuses.
fn valid_repository_component(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let bytes = name.as_bytes();
    let mut index = 0;
    loop {
        let start = index;
        while index < bytes.len()
            && (bytes[index].is_ascii_lowercase() || bytes[index].is_ascii_digit())
        {
            index += 1;
        }
        if index == start {
            return false;
        }
        if index == bytes.len() {
            return true;
        }
        match bytes[index] {
            b'.' => index += 1,
            b'_' => {
                index += 1;
                if index < bytes.len() && bytes[index] == b'_' {
                    index += 1;
                }
            }
            b'-' => {
                while index < bytes.len() && bytes[index] == b'-' {
                    index += 1;
                }
            }
            _ => return false,
        }
        if index >= bytes.len() {
            return false;
        }
    }
}

/// A registry port: decimal, in range. Port 0 and values
/// past 65535 name no registry and refuse instead of
/// rendering verbatim into the sidecar.
fn valid_registry_port(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 5
        && value.chars().all(|c| c.is_ascii_digit())
        && value
            .parse::<u32>()
            .is_ok_and(|port| (1..=65535).contains(&port))
}

/// A registry reference as stock records it
/// (`registry.example.invalid/base:1.2`): lowercase
/// repository components separated by `/`, an optional
/// registry port (or a bracketed IPv6 registry host) on
/// the first component, an optional `:tag`, and an
/// optional `@sha256:<digest>`. A scheme, userinfo, or
/// punctuation outside reference grammar refuses:
/// credentials are never metadata, and the value renders
/// verbatim into the published containerinfo sidecar.
fn valid_registry_refname(value: &str) -> bool {
    if value.is_empty() || value.len() > 512 || value.contains("://") {
        return false;
    }
    let (value, digest_ok) = match value.split_once('@') {
        Some((head, digest)) => (
            head,
            validate_annotation_digest("container_annotation.registry_refname", digest).is_ok(),
        ),
        None => (value, true),
    };
    if !digest_ok || value.contains('@') {
        return false;
    }
    // A bracketed IPv6 registry host, with an optional
    // port, must still name a repository after it; a
    // bare host refuses. Zone ids are not reference
    // grammar and refuse with the address parse.
    let (value, host_consumed) = match value.strip_prefix('[') {
        Some(bracketed) => {
            let Some((host, tail)) = bracketed.split_once(']') else {
                return false;
            };
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            let tail = match tail.strip_prefix('/') {
                Some(rest) => rest,
                None => match tail.strip_prefix(':').and_then(|port| port.split_once('/')) {
                    Some((port, rest)) if valid_registry_port(port) => rest,
                    _ => return false,
                },
            };
            (tail, true)
        }
        None => (value, false),
    };
    let mut components = value.split('/').peekable();
    let mut first = true;
    while let Some(component) = components.next() {
        let last = components.peek().is_none();
        let (name, suffix) = match component.split_once(':') {
            Some((name, suffix)) if (first && !host_consumed) || last => (name, Some(suffix)),
            Some(_) => return false,
            None => (component, None),
        };
        if let Some(suffix) = suffix {
            let suffix_ok = if first && !host_consumed && !last {
                valid_registry_port(suffix)
            } else {
                !suffix.is_empty()
                    && suffix.len() <= 128
                    && suffix
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    && suffix
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            };
            if !suffix_ok {
                return false;
            }
        }
        if !valid_repository_component(name) {
            return false;
        }
        first = false;
    }
    true
}

impl AnnotationRepo {
    /// One annotation repository, judged whole.
    pub fn new(url: impl Into<String>, priority: Option<u64>) -> Result<Self, ContractError> {
        let url = url.into();
        // Judged as the containerinfo renderer judges
        // it, at construction: lowercase http(s) scheme,
        // no quote/backslash/whitespace/control, bounded.
        // A query or fragment refuses too: stock renders
        // the URL verbatim into the published sidecar,
        // so a token carried in a query would leak there.
        if url.len() > 2048
            || url.contains(['?', '#'])
            || !(url.starts_with("http://") || url.starts_with("https://"))
            || url.split("://").nth(1).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with("/") || rest.starts_with("?")
            })
            || url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\'))
        {
            return Err(ContractError::InvalidField {
                field: "container_annotation.repos.url",
                reason: "must be a bounded lowercase http(s) URL without credentials, query, or fragment",
            });
        }
        validate_url_schemes(&url, &["http", "https"]).map_err(|_| {
            ContractError::InvalidField {
                field: "container_annotation.repos.url",
                reason: "must be an http(s) URL without credentials",
            }
        })?;
        Ok(Self { url, priority })
    }

    /// Repository URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Numeric priority, when the annotation carries one.
    pub fn priority(&self) -> Option<u64> {
        self.priority
    }
}

impl TryFrom<RawAnnotationRepo> for AnnotationRepo {
    type Error = ContractError;

    fn try_from(raw: RawAnnotationRepo) -> Result<Self, ContractError> {
        Self::new(raw.url, raw.priority)
    }
}

impl ContainerAnnotation {
    /// The annotation, judged whole. An annotation
    /// carrying nothing at all refuses: stock silently
    /// ignores an empty or malformed annotation file,
    /// losing the base-registry fields without a trace;
    /// a caller that staged one meant it to count.
    pub fn new(
        repos: Vec<AnnotationRepo>,
        registry_refname: Option<String>,
        registry_digest: Option<String>,
        registry_fatdigest: Option<String>,
    ) -> Result<Self, ContractError> {
        if repos.len() > 256 {
            return Err(ContractError::InvalidField {
                field: "container_annotation.repos",
                reason: "must carry at most 256 repositories",
            });
        }
        if let Some(refname) = &registry_refname
            && !valid_registry_refname(refname)
        {
            return Err(ContractError::InvalidField {
                field: "container_annotation.registry_refname",
                reason: "must be a registry reference (lowercase repository, optional port/tag/digest, no scheme or userinfo)",
            });
        }
        if let Some(digest) = &registry_digest {
            validate_annotation_digest("container_annotation.registry_digest", digest)?;
        }
        if let Some(digest) = &registry_fatdigest {
            validate_annotation_digest("container_annotation.registry_fatdigest", digest)?;
        }
        if repos.is_empty()
            && registry_refname.is_none()
            && registry_digest.is_none()
            && registry_fatdigest.is_none()
        {
            return Err(ContractError::InvalidField {
                field: "container_annotation",
                reason: "must carry repositories or registry fields; an empty annotation refuses instead of being dropped silently",
            });
        }
        Ok(Self {
            repos,
            registry_refname,
            registry_digest,
            registry_fatdigest,
        })
    }

    /// Annotation repositories in annotation order.
    pub fn repos(&self) -> &[AnnotationRepo] {
        &self.repos
    }

    /// Registry reference the base container came from.
    pub fn registry_refname(&self) -> Option<&str> {
        self.registry_refname.as_deref()
    }

    /// Registry digest of the base container.
    pub fn registry_digest(&self) -> Option<&str> {
        self.registry_digest.as_deref()
    }

    /// Registry fat (manifest-list) digest.
    pub fn registry_fatdigest(&self) -> Option<&str> {
        self.registry_fatdigest.as_deref()
    }

    /// Whether any registry field is set: those ride
    /// only with a base container, so a caller staging
    /// them beside a `FROM scratch` recipe is refused
    /// by the docker backend instead of stock's silent
    /// drop.
    pub fn has_registry_fields(&self) -> bool {
        self.registry_refname.is_some()
            || self.registry_digest.is_some()
            || self.registry_fatdigest.is_some()
    }
}

impl TryFrom<RawContainerAnnotation> for ContainerAnnotation {
    type Error = ContractError;

    fn try_from(raw: RawContainerAnnotation) -> Result<Self, ContractError> {
        Self::new(
            raw.repos,
            raw.registry_refname,
            raw.registry_digest,
            raw.registry_fatdigest,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuildMetadata {
    #[serde(default)]
    package: Option<String>,
    #[serde(default)]
    disturl: Option<String>,
    #[serde(default)]
    incarnation: Option<u64>,
    #[serde(default)]
    buildtime: Option<u64>,
    #[serde(default)]
    vcs: Option<String>,
    #[serde(default)]
    host_arch: Option<String>,
    #[serde(default)]
    container_annotation: Option<ContainerAnnotation>,
}

impl TryFrom<RawBuildMetadata> for BuildMetadata {
    type Error = ContractError;

    fn try_from(raw: RawBuildMetadata) -> Result<Self, ContractError> {
        let mut metadata = BuildMetadata::default();
        if let Some(package) = raw.package {
            metadata = metadata.with_package(package)?;
        }
        if let Some(disturl) = raw.disturl {
            metadata = metadata.with_disturl(disturl)?;
        }
        metadata.incarnation = raw.incarnation;
        metadata.buildtime = raw.buildtime;
        if let Some(vcs) = raw.vcs {
            metadata = metadata.with_vcs(vcs)?;
        }
        if let Some(host_arch) = raw.host_arch {
            metadata = metadata.with_host_arch(host_arch)?;
        }
        metadata.container_annotation = raw.container_annotation;
        Ok(metadata)
    }
}

impl BuildMetadata {
    /// Whether no metadata is set.
    pub fn is_empty(&self) -> bool {
        *self == BuildMetadata::default()
    }

    /// Set the caller package name.
    pub fn with_package(mut self, package: impl Into<String>) -> Result<Self, ContractError> {
        let package = package.into();
        validate_package_name("package", &package)?;
        self.package = Some(package);
        Ok(self)
    }

    /// Set the distribution URL stamp. Credential-bearing URLs are
    /// refused like declared URLs.
    pub fn with_disturl(mut self, disturl: impl Into<String>) -> Result<Self, ContractError> {
        let disturl = disturl.into();
        validate_disturl(&disturl)?;
        self.disturl = Some(disturl);
        Ok(self)
    }

    /// Set the build incarnation counter.
    pub fn with_incarnation(mut self, incarnation: u64) -> Self {
        self.incarnation = Some(incarnation);
        self
    }

    /// Set the build timestamp stamp, seconds since the epoch.
    pub fn with_buildtime(mut self, buildtime: u64) -> Self {
        self.buildtime = Some(buildtime);
        self
    }

    /// Set the VCS revision stamp.
    pub fn with_vcs(mut self, vcs: impl Into<String>) -> Result<Self, ContractError> {
        let vcs = vcs.into();
        // Any userinfo other than the bare `git` user is
        // credentials, empty userinfo included; the parser
        // does not surface empty userinfo, so the raw
        // authority is checked.
        let authority = raw_url_authority(&vcs);
        let userinfo = authority.rsplit_once('@').map(|(userinfo, _)| userinfo);
        let credential_url = vcs.contains("://")
            && (userinfo.is_some_and(|userinfo| userinfo != "git")
                || match url::Url::parse(&vcs) {
                    Ok(url) => {
                        url.password().is_some()
                            || (!url.username().is_empty() && url.username() != "git")
                    }
                    Err(_) => true,
                });
        if vcs.is_empty()
            || vcs.len() > 512
            || vcs.chars().any(|c| c.is_whitespace() || c.is_control())
            || vcs.starts_with("//")
            || vcs.contains(['?', '#', '=', '%'])
            || (!vcs.contains("://")
                && vcs
                    .find(':')
                    .is_some_and(|colon| vcs.find('@').is_none_or(|at| colon < at)))
            || credential_url
        {
            return Err(ContractError::InvalidField {
                field: "vcs",
                reason: "must be a bounded revision stamp without URL credentials",
            });
        }
        self.vcs = Some(vcs);
        Ok(self)
    }

    /// Set the host architecture, opaque.
    pub fn with_host_arch(mut self, host_arch: impl Into<String>) -> Result<Self, ContractError> {
        let host_arch = host_arch.into();
        validate_identifier("host_arch", &host_arch)?;
        self.host_arch = Some(host_arch);
        Ok(self)
    }

    /// Caller package name, when set.
    pub fn package(&self) -> Option<&str> {
        self.package.as_deref()
    }

    /// Distribution URL stamp, when set.
    pub fn disturl(&self) -> Option<&str> {
        self.disturl.as_deref()
    }

    /// Build incarnation counter, when set.
    pub fn incarnation(&self) -> Option<u64> {
        self.incarnation
    }

    /// Build timestamp stamp, when set.
    pub fn buildtime(&self) -> Option<u64> {
        self.buildtime
    }

    /// VCS revision stamp, when set.
    pub fn vcs(&self) -> Option<&str> {
        self.vcs.as_deref()
    }

    /// Host architecture, when set.
    pub fn host_arch(&self) -> Option<&str> {
        self.host_arch.as_deref()
    }

    /// Set the base-container annotation the worker
    /// staged beside the docker base image.
    pub fn with_container_annotation(mut self, annotation: ContainerAnnotation) -> Self {
        self.container_annotation = Some(annotation);
        self
    }

    /// Base-container annotation, when staged.
    pub fn container_annotation(&self) -> Option<&ContainerAnnotation> {
        self.container_annotation.as_ref()
    }

    /// Whether any stamp the stock `.buildenv` file carries
    /// is set (incarnation, disturl, or buildtime; the
    /// release stamp travels as a request field).
    pub fn has_buildenv_stamps(&self) -> bool {
        self.incarnation.is_some() || self.disturl.is_some() || self.buildtime.is_some()
    }
}

/// Stock SBOM generation inputs: the dist identity and
/// config directory the stock `generate_sbom` tool reads
/// its config-driven defaults from (`--dist`/`--configdir`
/// in `build-recipe-docker`). The dist is a bare config
/// name resolved under the config directory, or an
/// absolute buildconfig file path, the two shapes stock
/// `BUILD_DIST` carries; the config directory is an
/// absolute path. Both resolve where generation runs:
/// the docker backend generates in the prepared root, so
/// the tool and the named config must be present there.
/// A backend that does not model SBOM generation refuses
/// the request field naming it, never dropping it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawSbomConfig")]
pub struct SbomConfig {
    dist: String,
    configdir: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSbomConfig {
    dist: String,
    configdir: PathBuf,
}

impl TryFrom<RawSbomConfig> for SbomConfig {
    type Error = ContractError;

    fn try_from(raw: RawSbomConfig) -> Result<Self, ContractError> {
        SbomConfig::new(raw.dist, raw.configdir)
    }
}

/// One absolute POSIX path judged textually, so the
/// in-root spelling validates the same on every host:
/// absolute, normal segments only, no control, no
/// trailing slash, never the filesystem root itself.
fn validate_sbom_absolute_path(field: &'static str, text: &str) -> Result<(), ContractError> {
    let valid = text.len() > 1
        && text.len() <= 512
        && text.starts_with('/')
        && !text.ends_with('/')
        && !text.contains('\\')
        && text
            .split('/')
            .skip(1)
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && !text.chars().any(|c| c.is_control());
    if valid {
        Ok(())
    } else {
        Err(ContractError::InvalidField {
            field,
            reason: "must be an absolute path with normal segments only",
        })
    }
}

impl SbomConfig {
    /// SBOM generation inputs from a dist identity (bare
    /// config name or absolute buildconfig path) and the
    /// absolute config directory bare names resolve under.
    pub fn new(
        dist: impl Into<String>,
        configdir: impl Into<PathBuf>,
    ) -> Result<Self, ContractError> {
        // Stock accepts a trailing slash on the dist
        // path and config directory; normalize it away
        // (the root itself still refuses below).
        let dist = dist.into();
        let dist = if dist.starts_with('/') {
            dist.trim_end_matches('/').to_owned()
        } else {
            dist
        };
        if dist.starts_with('/') {
            validate_sbom_absolute_path("sbom.dist", &dist)?;
        } else {
            // A bare config name: one component of name
            // characters, never a separator, `.`/`..`, a
            // leading dash (an option shape), or a colon
            // (a distro id, which names no config file and
            // would fall back to the stock default config).
            let valid = !dist.is_empty()
                && dist.len() <= 128
                && dist != "."
                && dist != ".."
                && !dist.contains("..")
                && dist
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                && dist
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
            if !valid {
                return Err(ContractError::InvalidField {
                    field: "sbom.dist",
                    reason: "must be a bare config name or an absolute buildconfig path",
                });
            }
        }
        let configdir = configdir.into();
        let Some(text) = configdir.to_str() else {
            return Err(ContractError::InvalidPath {
                field: "sbom.configdir",
                path: configdir,
                reason: "must be valid UTF-8",
            });
        };
        let text = text.trim_end_matches('/');
        validate_sbom_absolute_path("sbom.configdir", text)?;
        Ok(SbomConfig {
            dist,
            configdir: PathBuf::from(text),
        })
    }

    /// Dist identity: bare config name or absolute
    /// buildconfig path, as stock `--dist` carries it.
    pub fn dist(&self) -> &str {
        &self.dist
    }

    /// Absolute config directory bare dist names resolve
    /// under, as stock `--configdir` carries it.
    pub fn configdir(&self) -> &Path {
        &self.configdir
    }
}

/// Render the stock `.buildenv` form: one `BUILD_*` line per
/// set stamp, in stock order, string values shell-quoted. An
/// incarnation is recorded only when the caller gave one; a
/// fabricated 0 is indistinguishable from an explicit 0. The
/// one renderer serves the rpm plan (config file in the root)
/// and the OBS adapter (layout rendering after the run), so
/// the two cannot drift.
pub fn render_buildenv(metadata: &BuildMetadata, release: Option<&str>) -> String {
    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
    let mut text = String::new();
    if let Some(incarnation) = metadata.incarnation {
        text.push_str(&format!("BUILD_INCARNATION={incarnation}\n"));
    }
    if let Some(disturl) = &metadata.disturl {
        text.push_str(&format!("BUILD_DISTURL={}\n", shell_quote(disturl)));
    }
    if let Some(release) = release {
        text.push_str(&format!("BUILD_RELEASE={}\n", shell_quote(release)));
    }
    if let Some(buildtime) = metadata.buildtime {
        text.push_str(&format!("BUILD_BUILDTIME={buildtime}\n"));
    }
    text
}

/// One declared URL input paired with the file the caller fetched
/// for it. The URL is identified by its exact string; the engine
/// never fetches, decodes, or rewrites it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawMaterializedInput")]
pub struct MaterializedInput {
    url: String,
    file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMaterializedInput {
    url: String,
    file: PathBuf,
}

impl TryFrom<RawMaterializedInput> for MaterializedInput {
    type Error = ContractError;

    fn try_from(raw: RawMaterializedInput) -> Result<Self, ContractError> {
        MaterializedInput::new(raw.url, raw.file)
    }
}

impl MaterializedInput {
    /// Pair a declared URL with its caller-fetched file.
    pub fn new(url: impl Into<String>, file: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let url = url.into();
        validate_declared_url(&url)?;
        let file = file.into();
        validate_path_text("file", &file)?;
        Ok(MaterializedInput { url, file })
    }

    /// Declared URL, verbatim.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Caller-side file fetched for the URL.
    pub fn file(&self) -> &Path {
        &self.file
    }
}

/// How a stage ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StageOutcome {
    /// The stage completed.
    Succeeded,
    /// The stage ran and failed.
    Failed,
    /// The stage did not run.
    Skipped,
}

impl StageOutcome {
    /// Stable lowercase name for machine-readable verdicts. The
    /// serialized form is the same string.
    pub fn name(self) -> &'static str {
        match self {
            StageOutcome::Succeeded => "succeeded",
            StageOutcome::Failed => "failed",
            StageOutcome::Skipped => "skipped",
        }
    }
}

/// The structured result of one stage.
///
/// Invariants hold for constructed and deserialized values alike: a
/// succeeded stage has no failure message and no nonzero exit code,
/// a failed stage carries a message and no zero exit code, and a
/// skipped stage has no exit code and zero duration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawStageResult")]
pub struct StageResult {
    stage: StageName,
    outcome: StageOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStageResult {
    stage: StageName,
    outcome: StageOutcome,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    message: Option<String>,
}

impl TryFrom<RawStageResult> for StageResult {
    type Error = ContractError;

    fn try_from(raw: RawStageResult) -> Result<Self, ContractError> {
        let result = StageResult {
            stage: raw.stage,
            outcome: raw.outcome,
            exit_code: raw.exit_code,
            duration_ms: raw.duration_ms,
            message: raw.message,
        };
        result.validate()?;
        Ok(result)
    }
}

impl StageResult {
    /// A stage that completed in `duration`.
    pub fn succeeded(stage: Stage, duration: Duration) -> Self {
        StageResult {
            stage: stage.into(),
            outcome: StageOutcome::Succeeded,
            exit_code: None,
            duration_ms: duration_ms(duration),
            message: None,
        }
    }

    /// A stage that ran for `duration` and failed. `exit_code` is
    /// `None` when no process exit code exists (signal, engine
    /// error before exec). The message is the structured failure
    /// reason and must be non-empty.
    pub fn failed(
        stage: Stage,
        duration: Duration,
        exit_code: Option<i32>,
        message: impl Into<String>,
    ) -> Result<Self, ContractError> {
        let result = StageResult {
            stage: stage.into(),
            outcome: StageOutcome::Failed,
            exit_code,
            duration_ms: duration_ms(duration),
            message: Some(message.into()),
        };
        result.validate()?;
        Ok(result)
    }

    /// A stage that did not run, with the reason it was skipped.
    pub fn skipped(stage: Stage, message: impl Into<String>) -> Result<Self, ContractError> {
        let result = StageResult {
            stage: stage.into(),
            outcome: StageOutcome::Skipped,
            exit_code: None,
            duration_ms: 0,
            message: Some(message.into()),
        };
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), ContractError> {
        if let Some(message) = &self.message {
            validate_text("message", message)?;
        }
        let invalid = |reason: &'static str| ContractError::InvalidField {
            field: "outcome",
            reason,
        };
        match self.outcome {
            StageOutcome::Succeeded => {
                if self.message.is_some() {
                    return Err(invalid("succeeded stage must not carry a failure message"));
                }
                if matches!(self.exit_code, Some(code) if code != 0) {
                    return Err(invalid(
                        "succeeded stage must not carry a nonzero exit code",
                    ));
                }
            }
            StageOutcome::Failed => {
                if self.message.is_none() {
                    return Err(invalid("failed stage must carry a failure message"));
                }
                if self.exit_code == Some(0) {
                    return Err(invalid("failed stage must not carry a zero exit code"));
                }
            }
            StageOutcome::Skipped => {
                if self.message.is_none() {
                    return Err(invalid("skipped stage must carry a skip reason"));
                }
                if self.exit_code.is_some() {
                    return Err(invalid("skipped stage must not carry an exit code"));
                }
                if self.duration_ms != 0 {
                    return Err(invalid("skipped stage must have zero duration"));
                }
            }
        }
        Ok(())
    }

    /// The stage this result reports, verbatim.
    pub fn stage(&self) -> &StageName {
        &self.stage
    }

    /// How the stage ended.
    pub fn outcome(&self) -> StageOutcome {
        self.outcome
    }

    /// Process exit code, when one exists.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Wall-clock duration of the stage, in milliseconds as
    /// serialized.
    pub fn duration_ms(&self) -> u64 {
        self.duration_ms
    }

    /// Wall-clock duration of the stage.
    pub fn duration(&self) -> Duration {
        Duration::from_millis(self.duration_ms)
    }

    /// Failure message or skip reason, when present.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Whether the stage succeeded.
    pub fn is_success(&self) -> bool {
        self.outcome == StageOutcome::Succeeded
    }

    /// Record this result in the metrics store: the stage duration
    /// aggregate (`stage.<stage>`) and one outcome counter
    /// (`stage.<stage>.<outcome>`). Metric names derive from the
    /// stage and outcome enums only.
    pub fn record_metrics(&self, metrics: &Metrics) {
        if let Some(stage) = self.stage.known() {
            metrics.record(&stage_metric(stage), self.duration());
        }
        metrics.increment(&format!(
            "stage.{}.{}",
            self.stage.as_str(),
            self.outcome.name()
        ));
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Record every stage result in the metrics store. See
/// [`StageResult::record_metrics`].
pub fn record_stage_metrics(metrics: &Metrics, results: &[StageResult]) {
    for result in results {
        result.record_metrics(metrics);
    }
}

/// One declared build dependency. The name and the version
/// constraint are opaque strings: constraint syntax is the distro's,
/// not the core's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawDependencyRef")]
pub struct DependencyRef {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    constraint: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    preinstall: bool,
    /// Install into the VM image rather than the build root.
    #[serde(skip_serializing_if = "is_false")]
    vminstall: bool,
    /// Run this dependency's scriptlets in the scriptlet pass.
    #[serde(skip_serializing_if = "is_false")]
    runscripts: bool,
    /// Resolve and stage, but do not install.
    #[serde(skip_serializing_if = "is_false")]
    noinstall: bool,
    /// Install only; never part of the build environment proper.
    #[serde(skip_serializing_if = "is_false")]
    installonly: bool,
    /// Install under a sysroot prefix.
    #[serde(skip_serializing_if = "is_false")]
    sysroot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<PathBuf>,
    /// Header digest recorded by the solver, opaque.
    #[serde(skip_serializing_if = "Option::is_none")]
    hdrmd5: Option<String>,
    /// Origin recorded by the solver, opaque.
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDependencyRef {
    name: String,
    #[serde(default)]
    constraint: Option<String>,
    #[serde(default)]
    preinstall: bool,
    #[serde(default)]
    vminstall: bool,
    #[serde(default)]
    runscripts: bool,
    #[serde(default)]
    noinstall: bool,
    #[serde(default)]
    installonly: bool,
    #[serde(default)]
    sysroot: bool,
    #[serde(default)]
    location: Option<PathBuf>,
    #[serde(default)]
    hdrmd5: Option<String>,
    #[serde(default)]
    origin: Option<String>,
}

impl TryFrom<RawDependencyRef> for DependencyRef {
    type Error = ContractError;

    fn try_from(raw: RawDependencyRef) -> Result<Self, ContractError> {
        let mut dependency = DependencyRef::new(raw.name)?;
        if let Some(constraint) = raw.constraint {
            dependency = dependency.with_constraint(constraint)?;
        }
        dependency.preinstall = raw.preinstall;
        dependency.vminstall = raw.vminstall;
        dependency.runscripts = raw.runscripts;
        dependency.noinstall = raw.noinstall;
        dependency.installonly = raw.installonly;
        dependency.sysroot = raw.sysroot;
        if let Some(location) = raw.location {
            dependency = dependency.with_location(location)?;
        }
        if let Some(hdrmd5) = raw.hdrmd5 {
            dependency = dependency.with_hdrmd5(hdrmd5)?;
        }
        if let Some(origin) = raw.origin {
            dependency = dependency.with_origin(origin)?;
        }
        Ok(dependency)
    }
}

impl DependencyRef {
    /// A dependency with no version constraint, installed in the
    /// main install pass.
    pub fn new(name: impl Into<String>) -> Result<Self, ContractError> {
        let name = name.into();
        validate_opaque_name("name", &name)?;
        Ok(DependencyRef {
            name,
            constraint: None,
            preinstall: false,
            vminstall: false,
            runscripts: false,
            noinstall: false,
            installonly: false,
            sysroot: false,
            location: None,
            hdrmd5: None,
            origin: None,
        })
    }

    /// Attach an opaque version constraint, verbatim.
    pub fn with_constraint(mut self, constraint: impl Into<String>) -> Result<Self, ContractError> {
        let constraint = constraint.into();
        validate_constraint(&constraint)?;
        self.constraint = Some(constraint);
        Ok(self)
    }

    /// Mark whether the dependency installs in the preinstall pass,
    /// before the main install pass.
    pub fn with_preinstall(mut self, preinstall: bool) -> Self {
        self.preinstall = preinstall;
        self
    }

    /// Mark whether the dependency installs into the VM image
    /// rather than the build root.
    pub fn with_vminstall(mut self, vminstall: bool) -> Self {
        self.vminstall = vminstall;
        self
    }

    /// Mark whether the dependency's scriptlets run in the
    /// scriptlet pass.
    pub fn with_runscripts(mut self, runscripts: bool) -> Self {
        self.runscripts = runscripts;
        self
    }

    /// Mark whether the dependency is staged but not installed.
    pub fn with_noinstall(mut self, noinstall: bool) -> Self {
        self.noinstall = noinstall;
        self
    }

    /// Mark whether the dependency is install-only.
    pub fn with_installonly(mut self, installonly: bool) -> Self {
        self.installonly = installonly;
        self
    }

    /// Mark whether the dependency installs under a sysroot prefix.
    pub fn with_sysroot(mut self, sysroot: bool) -> Self {
        self.sysroot = sysroot;
        self
    }

    /// Attach the solver-recorded header digest, verbatim.
    pub fn with_hdrmd5(mut self, hdrmd5: impl Into<String>) -> Result<Self, ContractError> {
        let hdrmd5 = hdrmd5.into();
        if hdrmd5.len() != 32 || !hdrmd5.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ContractError::InvalidField {
                field: "hdrmd5",
                reason: "must be 32 hex digits",
            });
        }
        self.hdrmd5 = Some(hdrmd5);
        Ok(self)
    }

    /// Attach the solver-recorded origin, verbatim.
    pub fn with_origin(mut self, origin: impl Into<String>) -> Result<Self, ContractError> {
        let origin = origin.into();
        validate_opaque_name("origin", &origin)?;
        self.origin = Some(origin);
        Ok(self)
    }

    /// Attach the caller-side location of the downloaded dependency
    /// package. The engine installs from this location; it does not
    /// solve or fetch dependencies.
    pub fn with_location(mut self, location: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let location = location.into();
        validate_path_text("location", &location)?;
        self.location = Some(location);
        Ok(self)
    }

    /// Dependency name, opaque to the core.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Opaque version constraint, when declared.
    pub fn constraint(&self) -> Option<&str> {
        self.constraint.as_deref()
    }

    /// Whether the dependency installs in the preinstall pass.
    pub fn is_preinstall(&self) -> bool {
        self.preinstall
    }

    /// Whether the dependency installs into the VM image.
    pub fn is_vminstall(&self) -> bool {
        self.vminstall
    }

    /// Whether the dependency's scriptlets run in the scriptlet pass.
    pub fn is_runscripts(&self) -> bool {
        self.runscripts
    }

    /// Whether the dependency is staged but not installed.
    pub fn is_noinstall(&self) -> bool {
        self.noinstall
    }

    /// Whether the dependency is install-only.
    pub fn is_installonly(&self) -> bool {
        self.installonly
    }

    /// Whether the dependency installs under a sysroot prefix.
    pub fn is_sysroot(&self) -> bool {
        self.sysroot
    }

    /// Caller-side location of the downloaded dependency package,
    /// when declared.
    pub fn location(&self) -> Option<&Path> {
        self.location.as_deref()
    }

    /// Solver-recorded header digest, when declared.
    pub fn hdrmd5(&self) -> Option<&str> {
        self.hdrmd5.as_deref()
    }

    /// Solver-recorded origin, when declared.
    pub fn origin(&self) -> Option<&str> {
        self.origin.as_deref()
    }
}

/// The dependencies declared for one build, in install order.
///
/// Exact duplicates (same name, constraint, preinstall flag, and
/// location) collapse to the first occurrence, in code and on
/// deserialize. The same name with a different constraint,
/// preinstall flag, or location is a distinct entry, so distinct
/// package files are retained. Order is significant and is
/// preserved by serialization as a list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<DependencyRef>", into = "Vec<DependencyRef>")]
pub struct DepSet {
    dependencies: Vec<DependencyRef>,
}

impl From<DepSet> for Vec<DependencyRef> {
    fn from(deps: DepSet) -> Self {
        deps.dependencies
    }
}

impl TryFrom<Vec<DependencyRef>> for DepSet {
    type Error = ContractError;

    fn try_from(dependencies: Vec<DependencyRef>) -> Result<Self, ContractError> {
        Ok(dependencies.into_iter().collect())
    }
}

impl FromIterator<DependencyRef> for DepSet {
    fn from_iter<I: IntoIterator<Item = DependencyRef>>(iter: I) -> Self {
        let mut deps = DepSet::new();
        deps.extend(iter);
        deps
    }
}

impl Extend<DependencyRef> for DepSet {
    fn extend<I: IntoIterator<Item = DependencyRef>>(&mut self, iter: I) {
        for dependency in iter {
            self.insert(dependency);
        }
    }
}

impl<'a> IntoIterator for &'a DepSet {
    type Item = &'a DependencyRef;
    type IntoIter = std::slice::Iter<'a, DependencyRef>;

    fn into_iter(self) -> Self::IntoIter {
        self.dependencies.iter()
    }
}

impl DepSet {
    /// An empty dependency set.
    pub fn new() -> Self {
        DepSet::default()
    }

    /// Insert a dependency at the end of the install order. Returns
    /// `false` when an exact duplicate is already present and the
    /// set is unchanged.
    pub fn insert(&mut self, dependency: DependencyRef) -> bool {
        if self.dependencies.contains(&dependency) {
            return false;
        }
        self.dependencies.push(dependency);
        true
    }

    /// Whether an exact duplicate of `dependency` is present.
    pub fn contains(&self, dependency: &DependencyRef) -> bool {
        self.dependencies.contains(dependency)
    }

    /// Dependencies in install order.
    pub fn iter(&self) -> impl Iterator<Item = &DependencyRef> {
        self.dependencies.iter()
    }

    /// Preinstall-pass dependencies, in install order.
    pub fn preinstall_dependencies(&self) -> impl Iterator<Item = &DependencyRef> {
        self.dependencies
            .iter()
            .filter(|dependency| dependency.is_preinstall())
    }

    /// Number of dependencies.
    pub fn len(&self) -> usize {
        self.dependencies.len()
    }

    /// Whether no dependencies are declared.
    pub fn is_empty(&self) -> bool {
        self.dependencies.is_empty()
    }
}

/// Distro configuration as data.
///
/// The identifier and release are in canonical form
/// ([`validate_canonical_distro`],
/// [`validate_canonical_release`]); the core parses neither as
/// a version and never normalizes a spelling. Settings are
/// unmodelled key/value data:
/// unknown keys, empty values, and value order within a key
/// round-trip unchanged. A config shape the core does not model
/// remains representable through settings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawDistroConfig")]
pub struct DistroConfig {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    settings: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDistroConfig {
    id: String,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    settings: BTreeMap<String, Vec<String>>,
}

impl TryFrom<RawDistroConfig> for DistroConfig {
    type Error = ContractError;

    fn try_from(raw: RawDistroConfig) -> Result<Self, ContractError> {
        let mut config = DistroConfig::new(raw.id)?;
        if let Some(release) = raw.release {
            config = config.with_release(release)?;
        }
        for (key, values) in raw.settings {
            config = config.with_setting(key, values)?;
        }
        Ok(config)
    }
}

impl DistroConfig {
    /// A distro config with no release and no settings.
    pub fn new(id: impl Into<String>) -> Result<Self, ContractError> {
        let id = id.into();
        validate_canonical_distro(&id)?;
        Ok(DistroConfig {
            id,
            release: None,
            settings: BTreeMap::new(),
        })
    }

    /// Attach the canonical release string, verbatim.
    pub fn with_release(mut self, release: impl Into<String>) -> Result<Self, ContractError> {
        let release = release.into();
        validate_canonical_release(&release)?;
        self.release = Some(release);
        Ok(self)
    }

    /// Set one unmodelled setting, replacing any previous values for
    /// the key. An empty value list is a flag-style setting.
    pub fn with_setting(
        mut self,
        key: impl Into<String>,
        values: Vec<String>,
    ) -> Result<Self, ContractError> {
        let key = key.into();
        if key.is_empty()
            || key.len() > 128
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            || !key
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            return Err(ContractError::InvalidField {
                field: "settings",
                reason: "must be a bounded setting key",
            });
        }
        for value in &values {
            validate_setting_value(value)?;
        }
        self.settings.insert(key, values);
        Ok(self)
    }

    /// Distro identifier, canonical form.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Canonical release string, when declared.
    pub fn release(&self) -> Option<&str> {
        self.release.as_deref()
    }

    /// Unmodelled settings, keyed by setting name.
    pub fn settings(&self) -> &BTreeMap<String, Vec<String>> {
        &self.settings
    }

    /// Values for one setting, in declared order.
    pub fn setting(&self, key: &str) -> Option<&[String]> {
        self.settings.get(key).map(Vec::as_slice)
    }
}

/// A reference to one build artifact.
///
/// The path is relative to the build root and component-clean (no
/// root, parent, or current-directory components). The kind is an
/// opaque backend-defined string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawArtifactRef")]
pub struct ArtifactRef {
    kind: String,
    path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifactRef {
    kind: String,
    path: PathBuf,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
}

impl TryFrom<RawArtifactRef> for ArtifactRef {
    type Error = ContractError;

    fn try_from(raw: RawArtifactRef) -> Result<Self, ContractError> {
        let mut artifact = ArtifactRef::new(raw.kind, raw.path)?;
        if let Some(size_bytes) = raw.size_bytes {
            artifact = artifact.with_size_bytes(size_bytes);
        }
        if let Some(sha256) = raw.sha256 {
            artifact = artifact.with_sha256(sha256)?;
        }
        Ok(artifact)
    }
}

impl ArtifactRef {
    /// An artifact of `kind` at a root-relative `path`, with no size
    /// or digest recorded.
    pub fn new(kind: impl Into<String>, path: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let kind = kind.into();
        validate_identifier("kind", &kind)?;
        let path = path.into();
        validate_relative_path("path", &path)?;
        Ok(ArtifactRef {
            kind,
            path,
            size_bytes: None,
            sha256: None,
        })
    }

    /// Record the artifact size in bytes.
    pub fn with_size_bytes(mut self, size_bytes: u64) -> Self {
        self.size_bytes = Some(size_bytes);
        self
    }

    /// Record the artifact SHA-256 digest as 64 hex characters;
    /// stored lowercase.
    pub fn with_sha256(mut self, sha256: impl Into<String>) -> Result<Self, ContractError> {
        let sha256 = sha256.into();
        if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ContractError::InvalidField {
                field: "sha256",
                reason: "must be 64 hex characters",
            });
        }
        self.sha256 = Some(sha256.to_ascii_lowercase());
        Ok(self)
    }

    /// Backend-defined artifact kind, opaque to the core.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Root-relative artifact path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Artifact size in bytes, when recorded.
    pub fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    /// Lowercase hex SHA-256 digest, when recorded.
    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }
}

/// Whether a root-relative directory names the root itself or a
/// system-tree ancestor of the prepared root: a directory the
/// build user must never own recursively, because handing it over
/// would chown the system tree under it (clearing setuid bits and
/// making system binaries build-user-owned), and the root itself
/// must never be build-user-writable. Layout directories, plan
/// directories, and executor hand-over trees all refuse these
/// shapes by name instead of failing later as an opaque
/// permission error or silently chowning a system tree.
///
/// The mount trees (`dev`, `proc`, `sys`) refuse at any depth:
/// they are prepared root-owned for the step mounts and no
/// build tree lives inside them. The system roots (`usr`,
/// `etc`, `var`, `home`, `opt`, `tmp`, and friends) and their
/// modelled system children (`usr/src`, `usr/lib`, `var/lib`,
/// `var/tmp`, ...) refuse exactly, while a dedicated directory
/// below them is ordinary: the OBS topdir `usr/src/packages`,
/// flatpak's `var/lib/flatpak`, and the build home
/// `home/abuild` are the proven shapes, and a caller naming a
/// dedicated leaf such as `etc/src` or `run/myshm/abuild` gets
/// exactly that leaf handed over, never its system parent.
/// A component that is not a plain name (root, parent, current-directory) is not a
/// system ancestor by this judgement; the component-clean
/// validation every caller already runs refuses those.
pub fn is_system_tree_ancestor(path: &Path) -> bool {
    let mut components = Vec::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return false;
        };
        let Some(name) = name.to_str() else {
            return false;
        };
        components.push(name);
    }
    match components.as_slice() {
        [] => true,
        [first, ..] if matches!(*first, "dev" | "proc" | "sys") => true,
        [only] => matches!(
            *only,
            "bin"
                | "boot"
                | "etc"
                | "home"
                | "lib"
                | "lib32"
                | "lib64"
                | "libx32"
                | "media"
                | "mnt"
                | "opt"
                | "root"
                | "run"
                | "sbin"
                | "srv"
                | "tmp"
                | "usr"
                | "var"
        ),
        ["usr", second] => matches!(
            *second,
            "bin"
                | "include"
                | "lib"
                | "lib32"
                | "lib64"
                | "libexec"
                | "libx32"
                | "local"
                | "sbin"
                | "share"
                | "src"
        ),
        ["var", second] => matches!(
            *second,
            "cache" | "lib" | "local" | "log" | "opt" | "run" | "spool" | "tmp"
        ),
        _ => false,
    }
}

/// Directory layout of one build root.
///
/// The root is absolute; every named directory is a component-clean
/// relative path under it, and no two named directories coincide.
/// Named directories may nest inside one another. No named
/// directory is a system-tree ancestor
/// ([`is_system_tree_ancestor`]): layout directories are created
/// by the engine and handed to the build user recursively, so a
/// layout naming `usr`, `etc`, or `home` refuses at
/// construction instead of chowning a system tree at build time.
/// Defaults are `SOURCES`, `BUILD`, `OTHER`, `RPMS`, `SRPMS`, and
/// `home/abuild`; each directory is data and can be set to another
/// relative path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawRootLayout")]
pub struct RootLayout {
    root: PathBuf,
    sources: PathBuf,
    build: PathBuf,
    other: PathBuf,
    rpms: PathBuf,
    srpms: PathBuf,
    home: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRootLayout {
    root: PathBuf,
    #[serde(default = "default_sources_dir")]
    sources: PathBuf,
    #[serde(default = "default_build_dir")]
    build: PathBuf,
    #[serde(default = "default_other_dir")]
    other: PathBuf,
    #[serde(default = "default_rpms_dir")]
    rpms: PathBuf,
    #[serde(default = "default_srpms_dir")]
    srpms: PathBuf,
    #[serde(default = "default_home_dir")]
    home: PathBuf,
}

fn default_sources_dir() -> PathBuf {
    PathBuf::from("SOURCES")
}

fn default_build_dir() -> PathBuf {
    PathBuf::from("BUILD")
}

fn default_other_dir() -> PathBuf {
    PathBuf::from("OTHER")
}

fn default_rpms_dir() -> PathBuf {
    PathBuf::from("RPMS")
}

fn default_srpms_dir() -> PathBuf {
    PathBuf::from("SRPMS")
}

fn default_home_dir() -> PathBuf {
    // The build user's home, never `home` itself: the layout
    // home is handed to the build user recursively, and `home`
    // is the system ancestor of every user's home in the root.
    PathBuf::from("home/abuild")
}

impl TryFrom<RawRootLayout> for RootLayout {
    type Error = ContractError;

    fn try_from(raw: RawRootLayout) -> Result<Self, ContractError> {
        let layout = RootLayout {
            root: raw.root,
            sources: raw.sources,
            build: raw.build,
            other: raw.other,
            rpms: raw.rpms,
            srpms: raw.srpms,
            home: raw.home,
        };
        layout.validate()?;
        Ok(layout)
    }
}

impl RootLayout {
    /// A layout with default directory names under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let layout = RootLayout {
            root: root.into(),
            sources: default_sources_dir(),
            build: default_build_dir(),
            other: default_other_dir(),
            rpms: default_rpms_dir(),
            srpms: default_srpms_dir(),
            home: default_home_dir(),
        };
        layout.validate()?;
        Ok(layout)
    }

    /// Set the sources directory, relative to the root.
    pub fn with_sources(mut self, sources: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.sources = sources.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the build directory, relative to the root.
    pub fn with_build(mut self, build: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.build = build.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the other-artifacts directory, relative to the root.
    pub fn with_other(mut self, other: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.other = other.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the binary-packages directory, relative to the root.
    pub fn with_rpms(mut self, rpms: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.rpms = rpms.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the source-packages directory, relative to the root.
    pub fn with_srpms(mut self, srpms: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.srpms = srpms.into();
        self.validate()?;
        Ok(self)
    }

    /// Set the build-user home directory, relative to the root.
    pub fn with_home(mut self, home: impl Into<PathBuf>) -> Result<Self, ContractError> {
        self.home = home.into();
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), ContractError> {
        validate_root_path(&self.root)?;
        let directories: [(&'static str, &PathBuf); 6] = [
            ("sources", &self.sources),
            ("build", &self.build),
            ("other", &self.other),
            ("rpms", &self.rpms),
            ("srpms", &self.srpms),
            ("home", &self.home),
        ];
        for (field, directory) in directories {
            validate_relative_path(field, directory)?;
            if is_system_tree_ancestor(directory) {
                return Err(ContractError::InvalidPath {
                    field,
                    path: directory.clone(),
                    reason: "must not be a system-tree ancestor handed \
                             recursively to the build user",
                });
            }
        }
        for (index, (_, directory)) in directories.iter().enumerate() {
            if directories[..index]
                .iter()
                .any(|(_, earlier)| earlier == directory)
            {
                return Err(ContractError::DuplicateLayoutDirectory {
                    directory: (*directory).clone(),
                });
            }
        }
        Ok(())
    }

    /// Absolute build root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Sources directory, relative to the root.
    pub fn sources(&self) -> &Path {
        &self.sources
    }

    /// Build directory, relative to the root.
    pub fn build(&self) -> &Path {
        &self.build
    }

    /// Other-artifacts directory, relative to the root.
    pub fn other(&self) -> &Path {
        &self.other
    }

    /// Binary-packages directory, relative to the root.
    pub fn rpms(&self) -> &Path {
        &self.rpms
    }

    /// Source-packages directory, relative to the root.
    pub fn srpms(&self) -> &Path {
        &self.srpms
    }

    /// Build-user home directory, relative to the root.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Absolute sources directory.
    pub fn sources_dir(&self) -> PathBuf {
        self.root.join(&self.sources)
    }

    /// Absolute build directory.
    pub fn build_dir(&self) -> PathBuf {
        self.root.join(&self.build)
    }

    /// Absolute other-artifacts directory.
    pub fn other_dir(&self) -> PathBuf {
        self.root.join(&self.other)
    }

    /// Absolute binary-packages directory.
    pub fn rpms_dir(&self) -> PathBuf {
        self.root.join(&self.rpms)
    }

    /// Absolute source-packages directory.
    pub fn srpms_dir(&self) -> PathBuf {
        self.root.join(&self.srpms)
    }

    /// Absolute build-user home directory.
    pub fn home_dir(&self) -> PathBuf {
        self.root.join(&self.home)
    }
}

/// One build request, in distro-neutral terms.
///
/// The backend id, architecture, and variant are opaque strings.
/// An absent backend id selects recipe detection, with ambiguity
/// surfaced for explicit selection. The recipe path names a file
/// without parent-directory components; the sources path is the
/// host source tree. Network access and credentials are not part
/// of the contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawBuildRequest")]
pub struct BuildRequest {
    contract_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    backend: Option<String>,
    recipe: PathBuf,
    sources: PathBuf,
    arch: String,
    distro: DistroConfig,
    #[serde(skip_serializing_if = "DepSet::is_empty")]
    dependencies: DepSet,
    root_layout: RootLayout,
    #[serde(skip_serializing_if = "Option::is_none")]
    variant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jobs: Option<NonZeroU32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_bytes: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_bytes: Option<NonZeroU64>,
    /// Capabilities the caller requires the backend to declare.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    required_capabilities: Vec<String>,
    /// Declared URL inputs paired with caller-fetched files.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    materialized_inputs: Vec<MaterializedInput>,
    /// Execution mode the caller requires; absent selects the
    /// backend default.
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_mode: Option<ExecutionMode>,
    #[serde(skip_serializing_if = "is_default_root_preparation")]
    root_preparation: RootPreparation,
    /// Release string the caller stamps on the build, opaque.
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<String>,
    /// Changelog text the caller stamps on the build.
    #[serde(skip_serializing_if = "Option::is_none")]
    changelog: Option<String>,
    /// Source date epoch the caller stamps on the build:
    /// the reproducible-build timestamp (the latest
    /// `.changes` entry on the OBS surface, as stock
    /// obs-build derives it).
    #[serde(skip_serializing_if = "Option::is_none")]
    source_date_epoch: Option<u64>,
    /// Internal baselibs generation requested: the backend
    /// honours it only where stock generation would produce
    /// nothing, and refuses where it would produce packages.
    #[serde(skip_serializing_if = "is_false")]
    baselibs_internal: bool,
    /// Package summaries requested: the scheduler
    /// enablement stock carries as the
    /// `SOURCES/repos/.pkgsummaries` marker, which the
    /// docker and kiwi recipes judge to write a
    /// `<stem>.pkgsummaries` sidecar. The marker is
    /// scheduler state, not package source, so the
    /// enablement travels in the request for dispatches
    /// whose staged sources do not carry it.
    #[serde(skip_serializing_if = "is_false")]
    package_summaries: bool,
    /// Compiler-cache store archive, caller-side file path. A
    /// network store is not representable: the engine never fetches.
    #[serde(skip_serializing_if = "Option::is_none")]
    sccache_store: Option<PathBuf>,
    /// Write the compiler-cache store back after the build.
    #[serde(skip_serializing_if = "is_false")]
    sccache_create_archive: bool,
    /// Caller-side directory of previous packages for unchanged
    /// detection.
    #[serde(skip_serializing_if = "Option::is_none")]
    oldpackages_dir: Option<PathBuf>,
    /// Why the caller dispatched this build, opaque text.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// Macro defines in caller order, verbatim `name value` lines
    /// for backends with a macro environment.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    defines: Vec<String>,
    /// Build-condition features to enable, backend vocabulary.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    with_features: Vec<String>,
    /// Build-condition features to disable, backend vocabulary.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    without_features: Vec<String>,
    /// Extra dependency names the caller placed files for.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extra_packages: Vec<String>,
    /// Post-build checks on or off; absent is the backend default.
    #[serde(skip_serializing_if = "Option::is_none")]
    checks: Option<bool>,
    #[serde(skip_serializing_if = "is_default_staging_mode")]
    staging_mode: StagingMode,
    /// Build user uid/gid inside the root.
    #[serde(skip_serializing_if = "Option::is_none")]
    build_user: Option<BuildUserRef>,
    /// Caller build metadata stamped into the build environment.
    #[serde(skip_serializing_if = "BuildMetadata::is_empty")]
    metadata: BuildMetadata,
    /// Caller-side preinstall image archive extracted into a fresh
    /// root before dependency installation.
    #[serde(skip_serializing_if = "Option::is_none")]
    preinstall_image: Option<PathBuf>,
    /// Caller-side location the engine writes the build log to.
    #[serde(skip_serializing_if = "Option::is_none")]
    log_path: Option<PathBuf>,
    /// Caller-side directory collected artifacts are copied to.
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_dir: Option<PathBuf>,
    /// Stock SBOM generation inputs (dist identity and
    /// config directory) for a backend modelling SBOM
    /// generation; refused by name elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    sbom: Option<SbomConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuildRequest {
    contract_version: u32,
    #[serde(default)]
    backend: Option<String>,
    recipe: PathBuf,
    sources: PathBuf,
    arch: String,
    distro: DistroConfig,
    #[serde(default)]
    dependencies: DepSet,
    root_layout: RootLayout,
    #[serde(default)]
    variant: Option<String>,
    #[serde(default)]
    jobs: Option<NonZeroU32>,
    #[serde(default)]
    timeout_secs: Option<NonZeroU64>,
    #[serde(default)]
    memory_bytes: Option<NonZeroU64>,
    #[serde(default)]
    disk_bytes: Option<NonZeroU64>,
    #[serde(default)]
    required_capabilities: Vec<String>,
    #[serde(default)]
    materialized_inputs: Vec<MaterializedInput>,
    #[serde(default)]
    execution_mode: Option<ExecutionMode>,
    #[serde(default)]
    root_preparation: RootPreparation,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    changelog: Option<String>,
    #[serde(default)]
    source_date_epoch: Option<u64>,
    #[serde(default)]
    baselibs_internal: bool,
    #[serde(default)]
    package_summaries: bool,
    #[serde(default)]
    sccache_store: Option<PathBuf>,
    #[serde(default)]
    sccache_create_archive: bool,
    #[serde(default)]
    oldpackages_dir: Option<PathBuf>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    defines: Vec<String>,
    #[serde(default)]
    with_features: Vec<String>,
    #[serde(default)]
    without_features: Vec<String>,
    #[serde(default)]
    extra_packages: Vec<String>,
    #[serde(default)]
    checks: Option<bool>,
    #[serde(default)]
    staging_mode: StagingMode,
    #[serde(default)]
    build_user: Option<BuildUserRef>,
    #[serde(default)]
    metadata: BuildMetadata,
    #[serde(default)]
    preinstall_image: Option<PathBuf>,
    #[serde(default)]
    log_path: Option<PathBuf>,
    #[serde(default)]
    artifact_dir: Option<PathBuf>,
    #[serde(default)]
    sbom: Option<SbomConfig>,
}

impl TryFrom<RawBuildRequest> for BuildRequest {
    type Error = ContractError;

    fn try_from(raw: RawBuildRequest) -> Result<Self, ContractError> {
        if !BuildRequest::SUPPORTED_CONTRACT_VERSIONS.contains(raw.contract_version) {
            return Err(ContractError::UnsupportedContractVersion {
                found: raw.contract_version,
                supported: BuildRequest::CONTRACT_VERSION,
            });
        }
        let mut request = BuildRequest::new(
            raw.backend,
            raw.recipe,
            raw.sources,
            raw.arch,
            raw.distro,
            raw.root_layout,
        )?;
        request.dependencies = raw.dependencies;
        if let Some(variant) = raw.variant {
            request = request.with_variant(variant)?;
        }
        request.jobs = raw.jobs;
        request.timeout_secs = raw.timeout_secs;
        request.memory_bytes = raw.memory_bytes;
        request.disk_bytes = raw.disk_bytes;
        request = request.with_required_capabilities(raw.required_capabilities)?;
        request = request.with_materialized_inputs(raw.materialized_inputs)?;
        request.execution_mode = raw.execution_mode;
        request.root_preparation = raw.root_preparation;
        if let Some(release) = raw.release {
            request = request.with_release(release)?;
        }
        if let Some(changelog) = raw.changelog {
            request = request.with_changelog(changelog)?;
        }
        if let Some(epoch) = raw.source_date_epoch {
            request = request.with_source_date_epoch(epoch)?;
        }
        request.baselibs_internal = raw.baselibs_internal;
        request.package_summaries = raw.package_summaries;
        if let Some(sccache_store) = raw.sccache_store {
            request = request.with_sccache_store(sccache_store)?;
        }
        request.sccache_create_archive = raw.sccache_create_archive;
        if let Some(oldpackages_dir) = raw.oldpackages_dir {
            request = request.with_oldpackages_dir(oldpackages_dir)?;
        }
        if let Some(reason) = raw.reason {
            request = request.with_reason(reason)?;
        }
        request = request.with_defines(raw.defines)?;
        request = request.with_with_features(raw.with_features)?;
        request = request.with_without_features(raw.without_features)?;
        request = request.with_extra_packages(raw.extra_packages)?;
        request.checks = raw.checks;
        request.staging_mode = raw.staging_mode;
        request.build_user = raw.build_user;
        request.metadata = raw.metadata;
        if let Some(preinstall_image) = raw.preinstall_image {
            request = request.with_preinstall_image(preinstall_image)?;
        }
        if let Some(log_path) = raw.log_path {
            request = request.with_log_path(log_path)?;
        }
        if let Some(artifact_dir) = raw.artifact_dir {
            request = request.with_artifact_dir(artifact_dir)?;
        }
        request.sbom = raw.sbom;
        Ok(request)
    }
}

impl BuildRequest {
    /// Serialized contract version this build writes.
    pub const CONTRACT_VERSION: u32 = 1;

    /// Contract versions this build reads.
    pub const SUPPORTED_CONTRACT_VERSIONS: ContractRange = ContractRange { min: 1, max: 1 };

    /// A request with no dependencies, variant, or resource
    /// limits. `backend` is the explicit backend id, or `None` for
    /// recipe detection.
    pub fn new(
        backend: Option<String>,
        recipe: impl Into<PathBuf>,
        sources: impl Into<PathBuf>,
        arch: impl Into<String>,
        distro: DistroConfig,
        root_layout: RootLayout,
    ) -> Result<Self, ContractError> {
        if let Some(backend) = &backend {
            validate_identifier("backend", backend)?;
        }
        let recipe = recipe.into();
        validate_recipe_path(&recipe)?;
        let sources = sources.into();
        validate_path_text("sources", &sources)?;
        let arch = arch.into();
        validate_identifier("arch", &arch)?;
        Ok(BuildRequest {
            contract_version: Self::CONTRACT_VERSION,
            backend,
            recipe,
            sources,
            arch,
            distro,
            dependencies: DepSet::new(),
            root_layout,
            variant: None,
            jobs: None,
            timeout_secs: None,
            memory_bytes: None,
            disk_bytes: None,
            required_capabilities: Vec::new(),
            materialized_inputs: Vec::new(),
            execution_mode: None,
            root_preparation: RootPreparation::default(),
            release: None,
            changelog: None,
            source_date_epoch: None,
            baselibs_internal: false,
            package_summaries: false,
            sccache_store: None,
            sccache_create_archive: false,
            oldpackages_dir: None,
            reason: None,
            defines: Vec::new(),
            with_features: Vec::new(),
            without_features: Vec::new(),
            extra_packages: Vec::new(),
            checks: None,
            staging_mode: StagingMode::default(),
            build_user: None,
            metadata: BuildMetadata::default(),
            preinstall_image: None,
            log_path: None,
            artifact_dir: None,
            sbom: None,
        })
    }

    /// Replace the recipe path.
    pub fn with_recipe(mut self, recipe: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let recipe = recipe.into();
        validate_recipe_path(&recipe)?;
        self.recipe = recipe;
        Ok(self)
    }

    /// Replace the host source tree path.
    pub fn with_sources(mut self, sources: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let sources = sources.into();
        validate_path_text("sources", &sources)?;
        self.sources = sources;
        Ok(self)
    }

    /// Replace the target architecture.
    pub fn with_arch(mut self, arch: impl Into<String>) -> Result<Self, ContractError> {
        let arch = arch.into();
        validate_identifier("arch", &arch)?;
        self.arch = arch;
        Ok(self)
    }

    /// Replace the distro configuration.
    pub fn with_distro(mut self, distro: DistroConfig) -> Self {
        self.distro = distro;
        self
    }

    /// Set the declared dependencies, in install order.
    pub fn with_dependencies(mut self, dependencies: DepSet) -> Self {
        self.dependencies = dependencies;
        self
    }

    /// Set the opaque build variant (flavor) name.
    pub fn with_variant(mut self, variant: impl Into<String>) -> Result<Self, ContractError> {
        let variant = variant.into();
        validate_identifier("variant", &variant)?;
        self.variant = Some(variant);
        Ok(self)
    }

    /// Set the parallel job limit.
    pub fn with_jobs(mut self, jobs: NonZeroU32) -> Self {
        self.jobs = Some(jobs);
        self
    }

    /// Set the build timeout in seconds.
    pub fn with_timeout_secs(mut self, timeout_secs: NonZeroU64) -> Self {
        self.timeout_secs = Some(timeout_secs);
        self
    }

    /// Set the memory limit in bytes.
    pub fn with_memory_bytes(mut self, memory_bytes: NonZeroU64) -> Self {
        self.memory_bytes = Some(memory_bytes);
        self
    }

    /// Set the disk limit in bytes.
    pub fn with_disk_bytes(mut self, disk_bytes: NonZeroU64) -> Self {
        self.disk_bytes = Some(disk_bytes);
        self
    }

    /// Set the capabilities the backend must declare. Names are
    /// unique tokens from the info output vocabulary.
    pub fn with_required_capabilities(
        mut self,
        capabilities: Vec<String>,
    ) -> Result<Self, ContractError> {
        let mut seen = std::collections::BTreeSet::new();
        for capability in &capabilities {
            validate_identifier("required_capabilities", capability)?;
            if !seen.insert(capability.clone()) {
                return Err(ContractError::InvalidField {
                    field: "required_capabilities",
                    reason: "must not repeat a capability",
                });
            }
        }
        self.required_capabilities = capabilities;
        Ok(self)
    }

    /// Set the materialized URL inputs. Each declared URL appears
    /// at most once, identified by its exact string.
    pub fn with_materialized_inputs(
        mut self,
        inputs: Vec<MaterializedInput>,
    ) -> Result<Self, ContractError> {
        let mut seen = std::collections::BTreeSet::new();
        for input in &inputs {
            if !seen.insert(input.url().to_owned()) {
                return Err(ContractError::InvalidField {
                    field: "materialized_inputs",
                    reason: "must not repeat a declared URL",
                });
            }
        }
        self.materialized_inputs = inputs;
        Ok(self)
    }

    /// Require one execution mode; absent selects the backend
    /// default.
    pub fn with_execution_mode(mut self, mode: ExecutionMode) -> Self {
        self.execution_mode = Some(mode);
        self
    }

    /// Set how the build root is prepared.
    pub fn with_root_preparation(mut self, preparation: RootPreparation) -> Self {
        self.root_preparation = preparation;
        self
    }

    /// Set the opaque release string stamped on the build.
    pub fn with_release(mut self, release: impl Into<String>) -> Result<Self, ContractError> {
        let release = release.into();
        validate_text("release", &release)?;
        self.release = Some(release);
        Ok(self)
    }

    /// Set the changelog text stamped on the build.
    pub fn with_changelog(mut self, changelog: impl Into<String>) -> Result<Self, ContractError> {
        let changelog = changelog.into();
        validate_multiline("changelog", &changelog)?;
        self.changelog = Some(changelog);
        Ok(self)
    }

    /// Set the source date epoch stamped on the build. The
    /// epoch is a real build timestamp: zero and far-future
    /// values are shaped input, not a reproducible-build
    /// epoch, and refuse.
    pub fn with_source_date_epoch(mut self, epoch: u64) -> Result<Self, ContractError> {
        // 2100-01-01 UTC, the plausible-evidence ceiling.
        if epoch == 0 || epoch > 4_102_444_800 {
            return Err(ContractError::InvalidField {
                field: "source_date_epoch",
                reason: "must be a plausible epoch timestamp",
            });
        }
        self.source_date_epoch = Some(epoch);
        Ok(self)
    }

    /// Request internal baselibs generation.
    pub fn with_baselibs_internal(mut self, baselibs_internal: bool) -> Self {
        self.baselibs_internal = baselibs_internal;
        self
    }

    /// Request the package-summaries sidecar.
    pub fn with_package_summaries(mut self, package_summaries: bool) -> Self {
        self.package_summaries = package_summaries;
        self
    }

    /// Set the compiler-cache store archive path.
    pub fn with_sccache_store(
        mut self,
        sccache_store: impl Into<PathBuf>,
    ) -> Result<Self, ContractError> {
        let sccache_store = sccache_store.into();
        validate_path_text("sccache_store", &sccache_store)?;
        self.sccache_store = Some(sccache_store);
        Ok(self)
    }

    /// Write the compiler-cache store back after the build.
    pub fn with_sccache_create_archive(mut self, create: bool) -> Self {
        self.sccache_create_archive = create;
        self
    }

    /// Set the previous-packages directory for unchanged detection.
    pub fn with_oldpackages_dir(
        mut self,
        oldpackages_dir: impl Into<PathBuf>,
    ) -> Result<Self, ContractError> {
        let oldpackages_dir = oldpackages_dir.into();
        validate_path_text("oldpackages_dir", &oldpackages_dir)?;
        self.oldpackages_dir = Some(oldpackages_dir);
        Ok(self)
    }

    /// Set the dispatch reason text.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Result<Self, ContractError> {
        let reason = reason.into();
        validate_multiline("reason", &reason)?;
        self.reason = Some(reason);
        Ok(self)
    }

    /// Set macro defines in caller order, verbatim.
    pub fn with_defines(mut self, defines: Vec<String>) -> Result<Self, ContractError> {
        for define in &defines {
            validate_multiline("defines", define)?;
        }
        self.defines = defines;
        Ok(self)
    }

    /// Set build-condition features to enable.
    pub fn with_with_features(mut self, features: Vec<String>) -> Result<Self, ContractError> {
        for feature in &features {
            validate_identifier("with_features", feature)?;
        }
        self.with_features = features;
        Ok(self)
    }

    /// Set build-condition features to disable.
    pub fn with_without_features(mut self, features: Vec<String>) -> Result<Self, ContractError> {
        for feature in &features {
            validate_identifier("without_features", feature)?;
        }
        self.without_features = features;
        Ok(self)
    }

    /// Set extra dependency names the caller placed files for.
    pub fn with_extra_packages(mut self, packages: Vec<String>) -> Result<Self, ContractError> {
        let mut seen = std::collections::BTreeSet::new();
        for package in &packages {
            validate_opaque_name("extra_packages", package)?;
            if !seen.insert(package.clone()) {
                return Err(ContractError::InvalidField {
                    field: "extra_packages",
                    reason: "must not repeat an extra package",
                });
            }
        }
        self.extra_packages = packages;
        Ok(self)
    }

    /// Set post-build checks on or off.
    pub fn with_checks(mut self, checks: bool) -> Self {
        self.checks = Some(checks);
        self
    }

    /// Set how sources are staged into the root.
    pub fn with_staging_mode(mut self, mode: StagingMode) -> Self {
        self.staging_mode = mode;
        self
    }

    /// Set the build user uid/gid inside the root.
    pub fn with_build_user(mut self, build_user: BuildUserRef) -> Self {
        self.build_user = Some(build_user);
        self
    }

    /// Set caller build metadata.
    pub fn with_metadata(mut self, metadata: BuildMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    /// Set the caller-side preinstall image archive.
    pub fn with_preinstall_image(
        mut self,
        preinstall_image: impl Into<PathBuf>,
    ) -> Result<Self, ContractError> {
        let preinstall_image = preinstall_image.into();
        validate_path_text("preinstall_image", &preinstall_image)?;
        self.preinstall_image = Some(preinstall_image);
        Ok(self)
    }

    /// Set the caller-side build log location.
    pub fn with_log_path(mut self, log_path: impl Into<PathBuf>) -> Result<Self, ContractError> {
        let log_path = log_path.into();
        validate_path_text("log_path", &log_path)?;
        self.log_path = Some(log_path);
        Ok(self)
    }

    /// Set the caller-side artifact directory.
    pub fn with_artifact_dir(
        mut self,
        artifact_dir: impl Into<PathBuf>,
    ) -> Result<Self, ContractError> {
        let artifact_dir = artifact_dir.into();
        validate_path_text("artifact_dir", &artifact_dir)?;
        self.artifact_dir = Some(artifact_dir);
        Ok(self)
    }

    /// Set the stock SBOM generation inputs.
    pub fn with_sbom(mut self, sbom: SbomConfig) -> Self {
        self.sbom = Some(sbom);
        self
    }

    /// Serialized contract version.
    pub fn contract_version(&self) -> u32 {
        self.contract_version
    }

    /// Explicit backend id, opaque to the core. `None` selects
    /// recipe detection.
    pub fn backend(&self) -> Option<&str> {
        self.backend.as_deref()
    }

    /// Recipe file path.
    pub fn recipe(&self) -> &Path {
        &self.recipe
    }

    /// Host source tree path.
    pub fn sources(&self) -> &Path {
        &self.sources
    }

    /// Target architecture, opaque to the core.
    pub fn arch(&self) -> &str {
        &self.arch
    }

    /// Distro configuration data.
    pub fn distro(&self) -> &DistroConfig {
        &self.distro
    }

    /// Declared dependencies, in install order.
    pub fn dependencies(&self) -> &DepSet {
        &self.dependencies
    }

    /// Build root layout.
    pub fn root_layout(&self) -> &RootLayout {
        &self.root_layout
    }

    /// Opaque build variant name, when declared.
    pub fn variant(&self) -> Option<&str> {
        self.variant.as_deref()
    }

    /// Parallel job limit, when declared.
    pub fn jobs(&self) -> Option<NonZeroU32> {
        self.jobs
    }

    /// Build timeout in seconds, when declared.
    pub fn timeout_secs(&self) -> Option<NonZeroU64> {
        self.timeout_secs
    }

    /// Memory limit in bytes, when declared.
    pub fn memory_bytes(&self) -> Option<NonZeroU64> {
        self.memory_bytes
    }

    /// Disk limit in bytes, when declared.
    pub fn disk_bytes(&self) -> Option<NonZeroU64> {
        self.disk_bytes
    }
    /// Capabilities the backend must declare.
    pub fn required_capabilities(&self) -> &[String] {
        &self.required_capabilities
    }

    /// Declared URL inputs paired with caller-fetched files.
    pub fn materialized_inputs(&self) -> &[MaterializedInput] {
        &self.materialized_inputs
    }

    /// Required execution mode, when declared.
    pub fn execution_mode(&self) -> Option<ExecutionMode> {
        self.execution_mode
    }

    /// How the build root is prepared.
    pub fn root_preparation(&self) -> RootPreparation {
        self.root_preparation
    }

    /// Release string stamped on the build, when declared.
    pub fn release(&self) -> Option<&str> {
        self.release.as_deref()
    }

    /// Changelog text stamped on the build, when declared.
    pub fn changelog(&self) -> Option<&str> {
        self.changelog.as_deref()
    }

    /// Source date epoch stamped on the build, when declared.
    pub fn source_date_epoch(&self) -> Option<u64> {
        self.source_date_epoch
    }

    /// Whether internal baselibs generation was requested.
    pub fn baselibs_internal(&self) -> bool {
        self.baselibs_internal
    }

    /// Whether the package-summaries sidecar was requested.
    pub fn package_summaries(&self) -> bool {
        self.package_summaries
    }

    /// Compiler-cache store archive, when declared.
    pub fn sccache_store(&self) -> Option<&Path> {
        self.sccache_store.as_deref()
    }

    /// Whether the compiler-cache store is written back.
    pub fn sccache_create_archive(&self) -> bool {
        self.sccache_create_archive
    }

    /// Previous-packages directory, when declared.
    pub fn oldpackages_dir(&self) -> Option<&Path> {
        self.oldpackages_dir.as_deref()
    }

    /// Dispatch reason, when declared.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Macro defines in caller order.
    pub fn defines(&self) -> &[String] {
        &self.defines
    }

    /// Build-condition features to enable.
    pub fn with_features(&self) -> &[String] {
        &self.with_features
    }

    /// Build-condition features to disable.
    pub fn without_features(&self) -> &[String] {
        &self.without_features
    }

    /// Extra dependency names.
    pub fn extra_packages(&self) -> &[String] {
        &self.extra_packages
    }

    /// Post-build checks setting, when declared.
    pub fn checks(&self) -> Option<bool> {
        self.checks
    }

    /// How sources are staged into the root.
    pub fn staging_mode(&self) -> StagingMode {
        self.staging_mode
    }

    /// Build user uid/gid, when declared.
    pub fn build_user(&self) -> Option<BuildUserRef> {
        self.build_user
    }

    /// Caller build metadata.
    pub fn metadata(&self) -> &BuildMetadata {
        &self.metadata
    }

    /// Caller-side preinstall image archive, when declared.
    pub fn preinstall_image(&self) -> Option<&Path> {
        self.preinstall_image.as_deref()
    }

    /// Caller-side build log location, when declared.
    pub fn log_path(&self) -> Option<&Path> {
        self.log_path.as_deref()
    }

    /// Caller-side artifact directory, when declared.
    pub fn artifact_dir(&self) -> Option<&Path> {
        self.artifact_dir.as_deref()
    }

    /// Stock SBOM generation inputs, when declared.
    pub fn sbom(&self) -> Option<&SbomConfig> {
        self.sbom.as_ref()
    }
}

/// Whether a build succeeded. Only the exact outcome `success` is
/// a success; anything else a caller reads is a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Failure,
}

impl Outcome {
    /// Stable lowercase name; the serialized form is the same.
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
        }
    }
}

/// The artifact manifest in a verdict: collected artifacts with a
/// completeness flag. On failure the partial set is reported,
/// marked incomplete.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawArtifactManifest")]
pub struct ArtifactManifest {
    #[serde(default)]
    artifacts: Vec<ArtifactRef>,
    complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifactManifest {
    #[serde(default)]
    artifacts: Vec<ArtifactRef>,
    #[serde(default)]
    complete: bool,
}

impl TryFrom<RawArtifactManifest> for ArtifactManifest {
    type Error = ContractError;

    fn try_from(raw: RawArtifactManifest) -> Result<Self, ContractError> {
        let manifest = ArtifactManifest {
            artifacts: raw.artifacts,
            complete: raw.complete,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

impl ArtifactManifest {
    /// A manifest over `artifacts`; `complete` only when collection
    /// finished and every declared output was found. Paths are
    /// unique.
    pub fn new(artifacts: Vec<ArtifactRef>, complete: bool) -> Result<Self, ContractError> {
        let manifest = ArtifactManifest {
            artifacts,
            complete,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// The empty, incomplete manifest of a build that collected
    /// nothing.
    pub fn empty_incomplete() -> Self {
        ArtifactManifest {
            artifacts: Vec::new(),
            complete: false,
        }
    }

    fn validate(&self) -> Result<(), ContractError> {
        let mut seen = std::collections::BTreeSet::new();
        for artifact in &self.artifacts {
            if !seen.insert(artifact.path().to_owned()) {
                return Err(ContractError::InvalidField {
                    field: "artifacts",
                    reason: "must not repeat an artifact path",
                });
            }
        }
        if self.complete && self.artifacts.is_empty() {
            return Err(ContractError::InvalidField {
                field: "artifacts",
                reason: "a complete manifest must name at least one artifact",
            });
        }
        if self.complete
            && self
                .artifacts
                .iter()
                .any(|artifact| artifact.sha256().is_none() || artifact.size_bytes().is_none())
        {
            return Err(ContractError::InvalidField {
                field: "artifacts",
                reason: "a complete manifest records size and sha256 for every artifact",
            });
        }
        Ok(())
    }

    /// Collected artifacts.
    pub fn artifacts(&self) -> &[ArtifactRef] {
        &self.artifacts
    }

    /// Whether collection completed with every declared output.
    pub fn is_complete(&self) -> bool {
        self.complete
    }
}

/// One metrics aggregate as reported in a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawMetricCounter")]
pub struct MetricCounter {
    name: String,
    count: u64,
    total_ms: u64,
    max_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetricCounter {
    name: String,
    #[serde(default)]
    count: u64,
    #[serde(default)]
    total_ms: u64,
    #[serde(default)]
    max_ms: u64,
}

impl TryFrom<RawMetricCounter> for MetricCounter {
    type Error = ContractError;

    fn try_from(raw: RawMetricCounter) -> Result<Self, ContractError> {
        MetricCounter::new(raw.name, raw.count, raw.total_ms, raw.max_ms)
    }
}

impl MetricCounter {
    /// One aggregate: observation count and duration sum/max in
    /// milliseconds (zero durations for pure event counters).
    pub fn new(
        name: impl Into<String>,
        count: u64,
        total_ms: u64,
        max_ms: u64,
    ) -> Result<Self, ContractError> {
        let name = name.into();
        validate_identifier("counters", &name)?;
        if max_ms > total_ms || (count == 0 && (total_ms != 0 || max_ms != 0)) {
            return Err(ContractError::InvalidField {
                field: "counters",
                reason: "max_ms must not exceed total_ms, and a zero count carries no duration",
            });
        }
        Ok(MetricCounter {
            name,
            count,
            total_ms,
            max_ms,
        })
    }

    /// Aggregate name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Observations recorded.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Sum of observed durations, milliseconds.
    pub fn total_ms(&self) -> u64 {
        self.total_ms
    }

    /// Slowest single observation, milliseconds.
    pub fn max_ms(&self) -> u64 {
        self.max_ms
    }
}

/// Whether retrying a failed build can help, for caller exit
/// mapping. Only engine and caller failures carry a retry hint.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
pub enum RetryHint {
    /// Retrying cannot help, or no hint applies.
    #[default]
    None,
    /// Transient host cause; retry may succeed.
    Retry,
    /// Fatal host cause; retry, but not on this host.
    RetryOtherHost,
}

impl RetryHint {
    /// Stable kebab-case name; the serialized form is the same.
    pub fn name(self) -> &'static str {
        match self {
            RetryHint::None => "none",
            RetryHint::Retry => "retry",
            RetryHint::RetryOtherHost => "retry-other-host",
        }
    }
}

/// The structured result of one build invocation. The outcome is
/// authoritative for whether the build succeeded; callers assert
/// on verdict fields, never on scraped log text. Unknown
/// top-level fields are ignored on deserialize (nested modelled
/// types reject unknown fields) and unknown stage/error-kind
/// names are preserved verbatim, so a newer engine's verdict
/// stays readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawVerdict")]
pub struct Verdict {
    contract_version: u32,
    supported_contract_versions: ContractRange,
    engine_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    backend: Option<String>,
    outcome: Outcome,
    /// Success produced the same artifacts as the previous build.
    #[serde(skip_serializing_if = "is_false")]
    unchanged: bool,
    #[serde(skip_serializing_if = "is_default_retry_hint")]
    retry: RetryHint,
    stage: StageName,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<ErrorKindName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic: Option<String>,
    manifest: ArtifactManifest,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    stages: Vec<StageResult>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    counters: Vec<MetricCounter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_path: Option<PathBuf>,
}

#[derive(Deserialize)]
struct RawVerdict {
    contract_version: u32,
    supported_contract_versions: ContractRange,
    engine_version: String,
    #[serde(default)]
    backend: Option<String>,
    outcome: Outcome,
    #[serde(default)]
    unchanged: bool,
    #[serde(default)]
    retry: RetryHint,
    stage: StageName,
    #[serde(default)]
    error_kind: Option<ErrorKindName>,
    #[serde(default)]
    diagnostic: Option<String>,
    #[serde(default = "ArtifactManifest::empty_incomplete")]
    manifest: ArtifactManifest,
    #[serde(default)]
    stages: Vec<StageResult>,
    #[serde(default)]
    counters: Vec<MetricCounter>,
    #[serde(default)]
    log_path: Option<PathBuf>,
}

impl TryFrom<RawVerdict> for Verdict {
    type Error = ContractError;

    fn try_from(raw: RawVerdict) -> Result<Self, ContractError> {
        let verdict = Verdict {
            contract_version: raw.contract_version,
            supported_contract_versions: raw.supported_contract_versions,
            engine_version: raw.engine_version,
            backend: raw.backend,
            outcome: raw.outcome,
            unchanged: raw.unchanged,
            retry: raw.retry,
            stage: raw.stage,
            error_kind: raw.error_kind,
            diagnostic: raw.diagnostic,
            manifest: raw.manifest,
            stages: raw.stages,
            counters: raw.counters,
            log_path: raw.log_path,
        };
        verdict.validate()?;
        Ok(verdict)
    }
}

impl Verdict {
    /// A success verdict: final stage `artifacts`, complete
    /// manifest, no error kind or diagnostic.
    pub fn success(
        engine_version: impl Into<String>,
        backend: Option<String>,
        manifest: ArtifactManifest,
        stages: Vec<StageResult>,
        counters: Vec<MetricCounter>,
        log_path: Option<PathBuf>,
    ) -> Result<Self, ContractError> {
        let verdict = Verdict {
            contract_version: BuildRequest::CONTRACT_VERSION,
            supported_contract_versions: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
            engine_version: engine_version.into(),
            backend,
            outcome: Outcome::Success,
            unchanged: false,
            retry: RetryHint::None,
            stage: Stage::Artifacts.into(),
            error_kind: None,
            diagnostic: None,
            manifest,
            stages,
            counters,
            log_path,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// A failure verdict at `stage` with an error kind and a
    /// diagnostic naming what the refusal or failure names. The
    /// manifest is the partial set, marked incomplete.
    #[allow(clippy::too_many_arguments)]
    pub fn failure(
        engine_version: impl Into<String>,
        backend: Option<String>,
        stage: Stage,
        error_kind: ErrorKind,
        diagnostic: impl Into<String>,
        manifest: ArtifactManifest,
        stages: Vec<StageResult>,
        counters: Vec<MetricCounter>,
        log_path: Option<PathBuf>,
    ) -> Result<Self, ContractError> {
        let verdict = Verdict {
            contract_version: BuildRequest::CONTRACT_VERSION,
            supported_contract_versions: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
            engine_version: engine_version.into(),
            backend,
            outcome: Outcome::Failure,
            unchanged: false,
            retry: RetryHint::None,
            stage: stage.into(),
            error_kind: Some(error_kind.into()),
            diagnostic: Some(diagnostic.into()),
            manifest,
            stages,
            counters,
            log_path,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// The stable-shape refusal for a request this engine cannot
    /// speak to: only the fields every contract version shares, so
    /// a caller that cannot speak this version can still parse it.
    /// The value goes through the same validation as every other
    /// verdict: an engine version that is not a token and a
    /// diagnostic that is empty or carries control characters are
    /// replaced with representable values rather than bypassing
    /// validation.
    pub fn stable_refusal(
        engine_version: impl Into<String>,
        error_kind: ErrorKind,
        diagnostic: impl Into<String>,
    ) -> Self {
        let engine_version = engine_version.into();
        let engine_version = if validate_package_name("engine_version", &engine_version).is_ok() {
            engine_version
        } else {
            "unknown".to_owned()
        };
        let diagnostic: String = diagnostic
            .into()
            .chars()
            .map(|c| {
                if c.is_control() && !matches!(c, '\t' | '\n') {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let diagnostic = diagnostic.trim();
        let diagnostic = if diagnostic.is_empty() {
            "build failed".to_owned()
        } else {
            diagnostic.to_owned()
        };
        let verdict = Verdict {
            contract_version: BuildRequest::CONTRACT_VERSION,
            supported_contract_versions: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
            engine_version,
            backend: None,
            outcome: Outcome::Failure,
            unchanged: false,
            retry: RetryHint::None,
            stage: Stage::Init.into(),
            error_kind: Some(error_kind.into()),
            diagnostic: Some(diagnostic),
            manifest: ArtifactManifest::empty_incomplete(),
            stages: Vec::new(),
            counters: Vec::new(),
            log_path: None,
        };
        verdict
            .validate()
            .expect("sanitized stable refusal is a valid verdict");
        verdict
    }

    /// Mark a success verdict unchanged against the previous
    /// build's artifacts.
    pub fn with_unchanged(mut self, unchanged: bool) -> Result<Self, ContractError> {
        self.unchanged = unchanged;
        self.validate()?;
        Ok(self)
    }

    /// Attach a retry hint to a failure verdict.
    pub fn with_retry(mut self, retry: RetryHint) -> Result<Self, ContractError> {
        self.retry = retry;
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), ContractError> {
        if self.contract_version == 0 {
            return Err(ContractError::InvalidField {
                field: "contract_version",
                reason: "must be positive",
            });
        }
        if !self
            .supported_contract_versions
            .contains(self.contract_version)
        {
            return Err(ContractError::InvalidField {
                field: "supported_contract_versions",
                reason: "must contain the verdict contract_version",
            });
        }
        validate_package_name("engine_version", &self.engine_version)?;
        if let Some(backend) = &self.backend {
            validate_identifier("backend", backend)?;
        }
        if let Some(diagnostic) = &self.diagnostic {
            validate_multiline("diagnostic", diagnostic)?;
        }
        if let Some(log_path) = &self.log_path {
            validate_path_text("log_path", log_path)?;
        }
        let mut counter_names = std::collections::BTreeSet::new();
        for counter in &self.counters {
            if !counter_names.insert(counter.name().to_owned()) {
                return Err(ContractError::InvalidField {
                    field: "counters",
                    reason: "must not repeat a counter name",
                });
            }
        }
        let mut stage_names = std::collections::BTreeSet::new();
        for result in &self.stages {
            if !stage_names.insert(result.stage().as_str().to_owned()) {
                return Err(ContractError::InvalidField {
                    field: "stages",
                    reason: "must not repeat a stage",
                });
            }
        }
        let known_stages: Vec<Stage> = self
            .stages
            .iter()
            .filter_map(|result| result.stage().known())
            .collect();
        if known_stages.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ContractError::InvalidField {
                field: "stages",
                reason: "known stages must be in execution order",
            });
        }
        let invalid = |reason: &'static str| ContractError::InvalidField {
            field: "outcome",
            reason,
        };
        match self.outcome {
            Outcome::Success => {
                if self.error_kind.is_some() || self.diagnostic.is_some() {
                    return Err(invalid(
                        "success verdict must not carry an error kind or diagnostic",
                    ));
                }
                if self.stage.known() != Some(Stage::Artifacts) {
                    return Err(invalid("success verdict final stage is artifacts"));
                }
                if !self.manifest.is_complete() {
                    return Err(invalid("success verdict manifest must be complete"));
                }
                if self.retry != RetryHint::None {
                    return Err(invalid("success verdict must not carry a retry hint"));
                }
                if self
                    .stages
                    .iter()
                    .any(|result| result.outcome() == StageOutcome::Failed)
                {
                    return Err(invalid("success verdict must not carry a failed stage"));
                }
                for required in [Stage::Init, Stage::Build, Stage::Artifacts] {
                    let succeeded = self.stages.iter().any(|result| {
                        result.stage().known() == Some(required)
                            && result.outcome() == StageOutcome::Succeeded
                    });
                    if !succeeded {
                        return Err(invalid(
                            "success verdict stages must record init, build, and artifacts succeeded",
                        ));
                    }
                }
            }
            Outcome::Failure => {
                if self.unchanged {
                    return Err(invalid("failure verdict is never unchanged"));
                }
                if self.error_kind.is_none() {
                    return Err(invalid("failure verdict must carry an error kind"));
                }
                if self.diagnostic.is_none() {
                    return Err(invalid("failure verdict must carry a diagnostic"));
                }
                if self.manifest.is_complete() {
                    return Err(invalid(
                        "failure verdict manifest is the partial set, marked incomplete",
                    ));
                }
                if self.retry != RetryHint::None
                    && !matches!(
                        self.error_kind.as_ref().and_then(|kind| kind.known()),
                        Some(ErrorKind::Engine | ErrorKind::Caller)
                    )
                {
                    return Err(invalid(
                        "only engine and caller failures carry a retry hint",
                    ));
                }
                if !self.stages.is_empty() {
                    let failed: Vec<&StageResult> = self
                        .stages
                        .iter()
                        .filter(|result| result.outcome() == StageOutcome::Failed)
                        .collect();
                    if failed.len() != 1 {
                        return Err(invalid(
                            "failure verdict stages must record exactly one failed stage",
                        ));
                    }
                    if failed[0].stage().as_str() != self.stage.as_str() {
                        return Err(invalid(
                            "failure verdict stage must name the failed stage result",
                        ));
                    }
                    if let Some(failed_stage) = self.stage.known() {
                        for result in &self.stages {
                            if let Some(stage) = result.stage().known() {
                                if stage > failed_stage && result.outcome() != StageOutcome::Skipped
                                {
                                    return Err(invalid(
                                        "stages after the failed stage must be skipped",
                                    ));
                                }
                                if stage < failed_stage && result.outcome() == StageOutcome::Failed
                                {
                                    return Err(invalid(
                                        "stages before the failed stage must not fail",
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Contract version used for this verdict.
    pub fn contract_version(&self) -> u32 {
        self.contract_version
    }

    /// Contract versions the engine supports.
    pub fn supported_contract_versions(&self) -> ContractRange {
        self.supported_contract_versions
    }

    /// Engine version that produced the verdict.
    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    /// Backend that ran, when one was selected.
    pub fn backend(&self) -> Option<&str> {
        self.backend.as_deref()
    }

    /// Build outcome, authoritative.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Whether success produced the same artifacts as the
    /// previous build.
    pub fn unchanged(&self) -> bool {
        self.unchanged
    }

    /// Retry hint for caller exit mapping.
    pub fn retry(&self) -> RetryHint {
        self.retry
    }

    /// Whether the build succeeded.
    pub fn is_success(&self) -> bool {
        self.outcome == Outcome::Success
    }

    /// Stage that failed, or the final stage on success, verbatim.
    pub fn stage(&self) -> &StageName {
        &self.stage
    }

    /// Error kind on failure, verbatim.
    pub fn error_kind(&self) -> Option<&ErrorKindName> {
        self.error_kind.as_ref()
    }

    /// Structured diagnostic detail on failure.
    pub fn diagnostic(&self) -> Option<&str> {
        self.diagnostic.as_deref()
    }

    /// Artifact manifest; partial and incomplete on failure.
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }

    /// Per-stage results with timings, in execution order.
    pub fn stages(&self) -> &[StageResult] {
        &self.stages
    }

    /// Metrics counters recorded during the build.
    pub fn counters(&self) -> &[MetricCounter] {
        &self.counters
    }

    /// Build log location, when the engine wrote one.
    pub fn log_path(&self) -> Option<&Path> {
        self.log_path.as_deref()
    }
}

/// Comparator verdict recorded in claim evidence; only
/// `Clean` claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimEvidenceVerdict {
    /// Dual-run corpus compared clean against stock, modulo
    /// any waived differences the record names.
    Clean,
    /// Corpus ran with differences; does not claim.
    Differences,
}

/// Dual-run evidence record carried by a claimed entry on the
/// wire, bound to the entry tuple it proves. An entry without
/// evidence, or whose evidence names another tuple, never
/// matches: discovery consumers can audit the claim.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClaimEvidenceRecord {
    corpus_run: String,
    verdict: ClaimEvidenceVerdict,
    packages: Vec<String>,
    date: String,
    contract_version: u32,
    format: String,
    distro: String,
    release: Option<String>,
    arches: Vec<String>,
    mode: ExecutionMode,
    /// Comparator normalizations the corpus run applied
    /// that are not engine behaviour (scheduler
    /// incarnation, worker timing and cache state), named
    /// in full so the `Clean` verdict is auditable triage,
    /// not a claim the arms compared verbatim. Empty only
    /// when the comparison needed no normalization.
    waived_differences: Vec<String>,
}

/// Why an evidence date refuses, when it does: not a real
/// calendar date in `YYYY-MM-DD` form, or future beyond one
/// day of timezone slack (evidence records a corpus run that
/// already ran). The two refusals name different operator
/// errors, so they are not collapsed.
pub(crate) fn calendar_date_refusal(date: &str) -> Option<&'static str> {
    const NOT_CALENDAR: &str = "evidence date is not a calendar date";
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Some(NOT_CALENDAR);
    }
    if !date
        .bytes()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Some(NOT_CALENDAR);
    }
    let year: i32 = date[0..4].parse().unwrap_or(0);
    let month: u8 = date[5..7].parse().unwrap_or(0);
    let day: u8 = date[8..10].parse().unwrap_or(0);
    if year < 1 {
        return Some(NOT_CALENDAR);
    }
    let Ok(month) = time::Month::try_from(month) else {
        return Some(NOT_CALENDAR);
    };
    match time::Date::from_calendar_date(year, month, day) {
        // One day of slack: a corpus completing on a UTC-ahead
        // local date is not future evidence.
        Ok(date) if date <= time::OffsetDateTime::now_utc().date() + time::Duration::days(1) => {
            None
        }
        Ok(_) => Some("evidence date is in the future"),
        Err(_) => Some(NOT_CALENDAR),
    }
}

impl Serialize for ClaimEvidenceRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::{Error, SerializeStruct};
        if let Some(reason) = self.intrinsic_refusal() {
            return Err(S::Error::custom(reason));
        }
        let mut state = serializer.serialize_struct(
            "ClaimEvidenceRecord",
            8 + usize::from(self.release.is_some())
                + usize::from(!self.arches.is_empty())
                + usize::from(!self.waived_differences.is_empty()),
        )?;
        state.serialize_field("corpus_run", &self.corpus_run)?;
        state.serialize_field("verdict", &self.verdict)?;
        state.serialize_field("packages", &self.packages)?;
        state.serialize_field("date", &self.date)?;
        state.serialize_field("contract_version", &self.contract_version)?;
        state.serialize_field("format", &self.format)?;
        state.serialize_field("distro", &self.distro)?;
        if self.release.is_some() {
            state.serialize_field("release", &self.release)?;
        }
        if !self.arches.is_empty() {
            state.serialize_field("arches", &self.arches)?;
        }
        state.serialize_field("mode", &self.mode)?;
        if !self.waived_differences.is_empty() {
            state.serialize_field("waived_differences", &self.waived_differences)?;
        }
        state.end()
    }
}

impl ClaimEvidenceRecord {
    /// A validated evidence record. Every field is checked:
    /// clean verdict, identifier corpus run and packages, real
    /// non-future date, current contract version, and a
    /// well-formed entry tuple.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        corpus_run: impl Into<String>,
        verdict: ClaimEvidenceVerdict,
        packages: Vec<String>,
        date: impl Into<String>,
        contract_version: u32,
        format: impl Into<String>,
        distro: impl Into<String>,
        release: Option<String>,
        arches: Vec<String>,
        mode: ExecutionMode,
    ) -> Result<Self, ContractError> {
        let record = ClaimEvidenceRecord {
            corpus_run: corpus_run.into(),
            verdict,
            packages,
            date: date.into(),
            contract_version,
            format: format.into(),
            distro: distro.into(),
            release,
            arches,
            mode,
            waived_differences: Vec::new(),
        };
        match record.intrinsic_refusal() {
            Some(reason) => Err(ContractError::InvalidField {
                field: "evidence",
                reason,
            }),
            None => Ok(record),
        }
    }

    /// Corpus run identifier.
    pub fn corpus_run(&self) -> &str {
        &self.corpus_run
    }

    /// Comparator verdict; only `Clean` claims.
    pub fn verdict(&self) -> ClaimEvidenceVerdict {
        self.verdict
    }

    /// Packages the corpus covered for this entry.
    pub fn packages(&self) -> &[String] {
        &self.packages
    }

    /// Date the corpus run completed, `YYYY-MM-DD`.
    pub fn date(&self) -> &str {
        &self.date
    }

    /// Contract version the evidence was proven under.
    pub fn contract_version(&self) -> u32 {
        self.contract_version
    }

    /// Entry format this evidence proves.
    pub fn format(&self) -> &str {
        &self.format
    }

    /// Entry distro this evidence proves.
    pub fn distro(&self) -> &str {
        &self.distro
    }

    /// Entry release this evidence proves, when narrowed.
    pub fn release(&self) -> Option<&str> {
        self.release.as_deref()
    }

    /// Entry arches this evidence proves; empty is any arch.
    pub fn arches(&self) -> &[String] {
        &self.arches
    }

    /// Entry execution mode this evidence proves.
    pub fn mode(&self) -> ExecutionMode {
        self.mode
    }

    /// Comparator normalizations waived as not engine
    /// behaviour; see the field.
    pub fn waived_differences(&self) -> &[String] {
        &self.waived_differences
    }

    /// Record waived comparator differences, validated the
    /// same way as construction.
    pub fn with_waived_differences(
        mut self,
        waived_differences: Vec<String>,
    ) -> Result<Self, ContractError> {
        self.waived_differences = waived_differences;
        match self.intrinsic_refusal() {
            Some(reason) => Err(ContractError::InvalidField {
                field: "evidence",
                reason,
            }),
            None => Ok(self),
        }
    }

    /// Why this record is not valid evidence at all, when it is
    /// not: verdict, tokens, date, contract version, and the
    /// entry tuple's own well-formedness. The one intrinsic
    /// validator, shared by construction, wire deserialize,
    /// entry binding, and the backend-side evidence type.
    pub(crate) fn intrinsic_refusal(&self) -> Option<&'static str> {
        if self.verdict != ClaimEvidenceVerdict::Clean {
            return Some("dual-run comparator verdict is not clean");
        }
        if validate_identifier("format", &self.format).is_err() {
            return Some("evidence format is not an identifier");
        }
        if validate_canonical_distro(&self.distro).is_err() {
            return Some("evidence distro is not canonical");
        }
        if self
            .release
            .as_deref()
            .is_some_and(|release| validate_canonical_release(release).is_err())
        {
            return Some("evidence release is not canonical");
        }
        let mut seen_arches = std::collections::BTreeSet::new();
        if self.arches.iter().any(|arch| {
            validate_identifier("arches", arch).is_err()
                || arch.chars().any(|c| c.is_ascii_uppercase())
                || matches!(arch.as_str(), "any" | "all" | "noarch")
                || !seen_arches.insert(arch)
        }) {
            return Some("evidence arches are repeated or not identifiers");
        }
        // Waived differences are descriptive text in
        // published info output, so they carry the same
        // credential invariant as every other evidence
        // field: bounded count and length, trimmed
        // non-blank, and no URL/userinfo/query/fragment or
        // label:secret shape can ride into info output.
        let mut seen_waived = std::collections::BTreeSet::new();
        if self.waived_differences.len() > 16
            || self.waived_differences.iter().any(|waived| {
                waived.len() > 128
                    || waived.trim() != waived
                    || waived.is_empty()
                    || waived
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '@' | '?' | '#' | ':' | '/' | '\\'))
                    || !seen_waived.insert(waived)
            })
        {
            return Some(
                "evidence waived differences are blank, repeated, unbounded, or credential-shaped",
            );
        }
        if validate_identifier("corpus_run", &self.corpus_run).is_err() {
            return Some("evidence corpus run is not an identifier");
        }
        let mut seen = std::collections::BTreeSet::new();
        if self.packages.is_empty()
            || self.packages.iter().any(|package| {
                // A corpus package is an OBS build identity:
                // a package name, or one multibuild flavor
                // of it (package:flavor), each segment a
                // package name.
                let identity_ok = package.split(':').count() <= 2
                    && package
                        .split(':')
                        .all(|segment| validate_package_name("packages", segment).is_ok());
                !identity_ok || !seen.insert(package)
            })
        {
            return Some("evidence packages are empty, repeated, or not package names");
        }
        if let Some(reason) = calendar_date_refusal(&self.date) {
            return Some(reason);
        }
        if self.contract_version != BuildRequest::CONTRACT_VERSION {
            return Some("proven under another contract version");
        }
        None
    }

    /// Why this record does not claim `entry`, when it does not.
    fn refusal_for(&self, entry: &ClaimedEntry) -> Option<String> {
        let mut evidence_arches = self.arches.clone();
        evidence_arches.sort();
        let mut entry_arches = entry.arches.clone();
        entry_arches.sort();
        if self.format != entry.format
            || self.distro != entry.distro
            || self.release != entry.release
            || evidence_arches != entry_arches
            || self.mode != entry.mode
        {
            return Some("claim evidence names another entry".into());
        }
        self.intrinsic_refusal().map(str::to_owned)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClaimEvidenceRecord {
    corpus_run: String,
    verdict: ClaimEvidenceVerdict,
    packages: Vec<String>,
    date: String,
    contract_version: u32,
    format: String,
    distro: String,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    arches: Vec<String>,
    mode: ExecutionMode,
    #[serde(default)]
    waived_differences: Vec<String>,
}

impl<'de> Deserialize<'de> for ClaimEvidenceRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawClaimEvidenceRecord::deserialize(deserializer)?;
        ClaimEvidenceRecord::new(
            raw.corpus_run,
            raw.verdict,
            raw.packages,
            raw.date,
            raw.contract_version,
            raw.format,
            raw.distro,
            raw.release,
            raw.arches,
            raw.mode,
        )
        .and_then(|record| record.with_waived_differences(raw.waived_differences))
        .map_err(serde::de::Error::custom)
    }
}

/// One claimed backend entry: a distro/release/arch/mode
/// combination proven by the dual-run corpus. Distro and
/// release are canonical ([`validate_canonical_distro`]) and
/// match the request target by exact string. A declared but
/// unclaimed entry is refused as a build target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "RawClaimedEntry")]
pub struct ClaimedEntry {
    format: String,
    distro: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    arches: Vec<String>,
    mode: ExecutionMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<ClaimEvidenceRecord>,
}

impl Serialize for ClaimedEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::{Error, SerializeStruct};
        let Some(evidence) = &self.evidence else {
            return Err(S::Error::custom(
                "claimed entry without evidence does not serialize",
            ));
        };
        if let Some(reason) = evidence.refusal_for(self) {
            return Err(S::Error::custom(reason));
        }
        let mut state = serializer.serialize_struct(
            "ClaimedEntry",
            4 + usize::from(self.release.is_some()) + usize::from(!self.arches.is_empty()),
        )?;
        state.serialize_field("format", &self.format)?;
        state.serialize_field("distro", &self.distro)?;
        if self.release.is_some() {
            state.serialize_field("release", &self.release)?;
        }
        if !self.arches.is_empty() {
            state.serialize_field("arches", &self.arches)?;
        }
        state.serialize_field("mode", &self.mode)?;
        state.serialize_field("evidence", evidence)?;
        state.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClaimedEntry {
    format: String,
    distro: String,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    arches: Vec<String>,
    // No default: omitting the mode must not widen the claim to
    // the default execution mode.
    mode: ExecutionMode,
    // No default: an entry without evidence does not claim and
    // must not deserialize as a claimed entry.
    evidence: ClaimEvidenceRecord,
}

impl TryFrom<RawClaimedEntry> for ClaimedEntry {
    type Error = ContractError;

    fn try_from(raw: RawClaimedEntry) -> Result<Self, ContractError> {
        let mut entry = ClaimedEntry::new(raw.format, raw.distro, raw.mode)?;
        if let Some(release) = raw.release {
            entry = entry.with_release(release)?;
        }
        entry = entry.with_arches(raw.arches)?;
        entry.with_evidence(raw.evidence)
    }
}

impl ClaimedEntry {
    /// A claimed entry for `format` on `distro` in `mode`, any
    /// release, any arch, until narrowed.
    pub fn new(
        format: impl Into<String>,
        distro: impl Into<String>,
        mode: ExecutionMode,
    ) -> Result<Self, ContractError> {
        let format = format.into();
        validate_identifier("format", &format)?;
        let distro = distro.into();
        validate_canonical_distro(&distro)?;
        Ok(ClaimedEntry {
            format,
            distro,
            release: None,
            arches: Vec::new(),
            mode,
            evidence: None,
        })
    }

    /// Narrow the claim to one canonical release string.
    pub fn with_release(mut self, release: impl Into<String>) -> Result<Self, ContractError> {
        let release = release.into();
        validate_canonical_release(&release)?;
        self.release = Some(release);
        self.revalidate_evidence()
    }

    fn revalidate_evidence(self) -> Result<Self, ContractError> {
        if self
            .evidence
            .as_ref()
            .is_some_and(|evidence| evidence.refusal_for(&self).is_some())
        {
            return Err(ContractError::InvalidField {
                field: "evidence",
                reason: "must be clean, well-formed, current-contract evidence naming this entry",
            });
        }
        Ok(self)
    }

    /// Narrow the claim to these architectures; empty claims any.
    pub fn with_arches(mut self, arches: Vec<String>) -> Result<Self, ContractError> {
        let mut seen = std::collections::BTreeSet::new();
        for arch in &arches {
            validate_identifier("arches", arch)?;
            if arch.chars().any(|c| c.is_ascii_uppercase())
                || matches!(arch.as_str(), "any" | "all" | "noarch")
            {
                return Err(ContractError::InvalidField {
                    field: "arches",
                    reason: "must be concrete lowercase architectures",
                });
            }
            if !seen.insert(arch.clone()) {
                return Err(ContractError::InvalidField {
                    field: "arches",
                    reason: "must not repeat an architecture",
                });
            }
        }
        self.arches = arches;
        self.revalidate_evidence()
    }

    /// Attach the evidence record proving this entry. Evidence
    /// naming another tuple, not clean, malformed, or proven
    /// under another contract version refuses.
    pub fn with_evidence(mut self, evidence: ClaimEvidenceRecord) -> Result<Self, ContractError> {
        if evidence.refusal_for(&self).is_some() {
            return Err(ContractError::InvalidField {
                field: "evidence",
                reason: "must be clean, well-formed, current-contract evidence naming this entry",
            });
        }
        self.evidence = Some(evidence);
        Ok(self)
    }

    /// Evidence record proving this entry, when attached.
    pub fn evidence(&self) -> Option<&ClaimEvidenceRecord> {
        self.evidence.as_ref()
    }

    /// Whether this entry claims the given target. `format` is
    /// the claiming backend's id; an entry for another format
    /// never matches.
    pub fn matches(
        &self,
        format: &str,
        distro: &str,
        release: Option<&str>,
        arch: &str,
        mode: ExecutionMode,
    ) -> bool {
        validate_identifier("arch", arch).is_ok()
            && !arch.chars().any(|c| c.is_ascii_uppercase())
            && !matches!(arch, "any" | "all" | "noarch")
            && self
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.refusal_for(self).is_none())
            && self.format == format
            && self.distro == distro
            && self.mode == mode
            && self
                .release
                .as_deref()
                .is_none_or(|claimed| Some(claimed) == release)
            && (self.arches.is_empty() || self.arches.iter().any(|claimed| claimed == arch))
    }

    /// Claimed recipe format, opaque.
    pub fn format(&self) -> &str {
        &self.format
    }

    /// Claimed distro identifier, canonical form.
    pub fn distro(&self) -> &str {
        &self.distro
    }

    /// Claimed release, when narrowed.
    pub fn release(&self) -> Option<&str> {
        self.release.as_deref()
    }

    /// Claimed architectures; empty claims any.
    pub fn arches(&self) -> &[String] {
        &self.arches
    }

    /// Claimed execution mode.
    pub fn mode(&self) -> ExecutionMode {
        self.mode
    }
}

/// One backend as reported in engine info: identity, capabilities,
/// execution modes, and claimed entries. Discovery never claims
/// support beyond the claimed entries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawBackendInfo")]
pub struct BackendInfo {
    id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    execution_modes: Vec<ExecutionMode>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    claimed: Vec<ClaimedEntry>,
}

impl Serialize for BackendInfo {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::{Error, SerializeStruct};
        self.validate().map_err(S::Error::custom)?;
        let mut state = serializer.serialize_struct(
            "BackendInfo",
            2 + usize::from(!self.capabilities.is_empty()) + usize::from(!self.claimed.is_empty()),
        )?;
        state.serialize_field("id", &self.id)?;
        if !self.capabilities.is_empty() {
            state.serialize_field("capabilities", &self.capabilities)?;
        }
        state.serialize_field("execution_modes", &self.execution_modes)?;
        if !self.claimed.is_empty() {
            state.serialize_field("claimed", &self.claimed)?;
        }
        state.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBackendInfo {
    id: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    execution_modes: Vec<ExecutionMode>,
    #[serde(default)]
    claimed: Vec<ClaimedEntry>,
}

impl TryFrom<RawBackendInfo> for BackendInfo {
    type Error = ContractError;

    fn try_from(raw: RawBackendInfo) -> Result<Self, ContractError> {
        BackendInfo::new(raw.id)?
            .with_capabilities(raw.capabilities)?
            .with_execution_modes(raw.execution_modes)?
            .with_claimed(raw.claimed)
    }
}

impl BackendInfo {
    /// A backend with no capabilities, modes, or claimed entries.
    pub fn new(id: impl Into<String>) -> Result<Self, ContractError> {
        let id = id.into();
        validate_identifier("id", &id)?;
        Ok(BackendInfo {
            id,
            capabilities: Vec::new(),
            execution_modes: Vec::new(),
            claimed: Vec::new(),
        })
    }

    /// Set the declared capability names.
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Result<Self, ContractError> {
        let mut seen = std::collections::BTreeSet::new();
        for capability in &capabilities {
            validate_identifier("capabilities", capability)?;
            if !seen.insert(capability.clone()) {
                return Err(ContractError::InvalidField {
                    field: "capabilities",
                    reason: "must not repeat a capability",
                });
            }
        }
        self.capabilities = capabilities;
        Ok(self)
    }

    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier("id", &self.id)?;
        let mut capabilities = std::collections::BTreeSet::new();
        for capability in &self.capabilities {
            validate_identifier("capabilities", capability)?;
            if !capabilities.insert(capability) {
                return Err(ContractError::InvalidField {
                    field: "capabilities",
                    reason: "must not repeat a capability",
                });
            }
        }
        if self.execution_modes.is_empty() {
            return Err(ContractError::InvalidField {
                field: "execution_modes",
                reason: "a backend must declare at least one execution mode",
            });
        }
        let mut modes = std::collections::BTreeSet::new();
        for mode in &self.execution_modes {
            if !modes.insert(*mode) {
                return Err(ContractError::InvalidField {
                    field: "execution_modes",
                    reason: "must not repeat an execution mode",
                });
            }
        }
        let mut claimed = std::collections::BTreeSet::new();
        for entry in &self.claimed {
            if entry.format() != self.id {
                return Err(ContractError::InvalidField {
                    field: "claimed",
                    reason: "claimed entry format must name this backend",
                });
            }
            if !self.execution_modes.contains(&entry.mode()) {
                return Err(ContractError::InvalidField {
                    field: "claimed",
                    reason: "claimed entry mode is not a declared execution mode",
                });
            }
            if entry
                .evidence()
                .is_none_or(|evidence| evidence.refusal_for(entry).is_some())
            {
                return Err(ContractError::InvalidField {
                    field: "claimed",
                    reason: "claimed entry must carry bound clean evidence",
                });
            }
            let mut arches = entry.arches().to_vec();
            arches.sort();
            let key = (
                entry.format().to_owned(),
                entry.distro().to_owned(),
                entry.release().map(str::to_owned),
                arches,
                entry.mode(),
            );
            if !claimed.insert(key) {
                return Err(ContractError::InvalidField {
                    field: "claimed",
                    reason: "must not repeat a claimed entry",
                });
            }
        }
        Ok(())
    }

    /// Set the supported execution modes: non-empty and
    /// duplicate-free, and still covering every claimed entry
    /// already set.
    pub fn with_execution_modes(
        mut self,
        modes: Vec<ExecutionMode>,
    ) -> Result<Self, ContractError> {
        self.execution_modes = modes;
        self.validate()?;
        Ok(self)
    }

    /// Set the claimed entries: each entry's format must name
    /// this backend, its mode must be a declared execution mode
    /// (set modes first), and entries must not repeat.
    pub fn with_claimed(mut self, claimed: Vec<ClaimedEntry>) -> Result<Self, ContractError> {
        self.claimed = claimed;
        self.validate()?;
        Ok(self)
    }

    /// Backend id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Declared capability names.
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// Supported execution modes.
    pub fn execution_modes(&self) -> &[ExecutionMode] {
        &self.execution_modes
    }

    /// Claimed entries proven by the dual-run corpus.
    pub fn claimed(&self) -> &[ClaimedEntry] {
        &self.claimed
    }
}

/// Engine discovery output: engine version, supported contract
/// range, and per-backend capabilities and claimed entries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawInfo")]
pub struct Info {
    engine_version: String,
    contract_range: ContractRange,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    backends: Vec<BackendInfo>,
}

impl Serialize for Info {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::{Error, SerializeStruct};
        self.validate().map_err(S::Error::custom)?;
        let mut state =
            serializer.serialize_struct("Info", 2 + usize::from(!self.backends.is_empty()))?;
        state.serialize_field("engine_version", &self.engine_version)?;
        state.serialize_field("contract_range", &self.contract_range)?;
        if !self.backends.is_empty() {
            state.serialize_field("backends", &self.backends)?;
        }
        state.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInfo {
    engine_version: String,
    contract_range: ContractRange,
    #[serde(default)]
    backends: Vec<BackendInfo>,
}

impl TryFrom<RawInfo> for Info {
    type Error = ContractError;

    fn try_from(raw: RawInfo) -> Result<Self, ContractError> {
        let info = Info {
            engine_version: raw.engine_version,
            contract_range: raw.contract_range,
            backends: raw.backends,
        };
        info.validate()?;
        Ok(info)
    }
}

impl Info {
    /// Info for this engine build over `backends`.
    pub fn new(
        engine_version: impl Into<String>,
        backends: Vec<BackendInfo>,
    ) -> Result<Self, ContractError> {
        let info = Info {
            engine_version: engine_version.into(),
            contract_range: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
            backends,
        };
        info.validate()?;
        Ok(info)
    }

    fn validate(&self) -> Result<(), ContractError> {
        validate_package_name("engine_version", &self.engine_version)?;
        let mut seen = std::collections::BTreeSet::new();
        for backend in &self.backends {
            backend.validate()?;
            for entry in backend.claimed() {
                if entry.evidence().is_some_and(|evidence| {
                    !self.contract_range.contains(evidence.contract_version())
                }) {
                    return Err(ContractError::InvalidField {
                        field: "contract_range",
                        reason: "must cover claimed evidence contract versions",
                    });
                }
            }
            if !seen.insert(backend.id().to_owned()) {
                return Err(ContractError::InvalidField {
                    field: "backends",
                    reason: "must not repeat a backend id",
                });
            }
        }
        Ok(())
    }

    /// Engine version.
    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    /// Contract versions the engine supports.
    pub fn contract_range(&self) -> ContractRange {
        self.contract_range
    }

    /// Registered backends.
    pub fn backends(&self) -> &[BackendInfo] {
        &self.backends
    }
}

/// Parse a request JSON document with version negotiation: the
/// `contract_version` field is read before the rest of the schema,
/// and a version outside the supported range — or a malformed
/// request — is refused with the stable-shape verdict instead of a
/// deserialize error, before any root preparation.
pub fn parse_request(json: &str, engine_version: &str) -> Result<BuildRequest, Box<Verdict>> {
    #[derive(Deserialize)]
    struct VersionProbe {
        contract_version: Option<serde_json::Value>,
    }
    let refuse = |kind: ErrorKind, diagnostic: String| {
        Box::new(Verdict::stable_refusal(
            engine_version.to_owned(),
            kind,
            diagnostic,
        ))
    };
    let probe: VersionProbe = serde_json::from_str(json).map_err(|error| {
        refuse(
            ErrorKind::InvalidRequest,
            format!(
                "request is not a JSON object (line {} column {})",
                error.line(),
                error.column()
            ),
        )
    })?;
    let Some(version) = probe.contract_version else {
        return Err(refuse(
            ErrorKind::InvalidRequest,
            "request has no contract_version".into(),
        ));
    };
    let Some(version) = version.as_u64().and_then(|v| u32::try_from(v).ok()) else {
        return Err(refuse(
            ErrorKind::InvalidRequest,
            "contract_version must be a positive integer".into(),
        ));
    };
    if version == 0 {
        return Err(refuse(
            ErrorKind::InvalidRequest,
            "contract_version must be a positive integer".into(),
        ));
    }
    let supported = BuildRequest::SUPPORTED_CONTRACT_VERSIONS;
    if !supported.contains(version) {
        return Err(refuse(
            ErrorKind::ContractMismatch,
            format!(
                "unsupported contract_version {version}; supported versions are {}..={}",
                supported.min(),
                supported.max()
            ),
        ));
    }
    serde_json::from_str(json).map_err(|error| {
        // Position only: the raw serde error echoes refused
        // values, which may carry credentials.
        refuse(
            ErrorKind::InvalidRequest,
            format!(
                "request does not match contract version {version} (line {} column {})",
                error.line(),
                error.column()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct StructLenError;
    impl std::fmt::Display for StructLenError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("struct length recorder")
        }
    }
    impl std::error::Error for StructLenError {}
    impl serde::ser::Error for StructLenError {
        fn custom<T: std::fmt::Display>(_msg: T) -> Self {
            StructLenError
        }
    }
    struct StructLen;
    struct StructLenState {
        declared: usize,
        written: usize,
    }
    impl serde::ser::SerializeStruct for StructLenState {
        type Ok = (usize, usize);
        type Error = StructLenError;

        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            _key: &'static str,
            _value: &T,
        ) -> Result<(), Self::Error> {
            self.written += 1;
            Ok(())
        }

        fn end(self) -> Result<Self::Ok, Self::Error> {
            Ok((self.declared, self.written))
        }
    }
    macro_rules! unsupported {
        ($($name:ident($($arg:ty),*) -> $ret:ty;)*) => {
            $(
                fn $name(self, $(_: $arg),*) -> Result<$ret, Self::Error> {
                    Err(StructLenError)
                }
            )*
        };
    }
    impl serde::Serializer for StructLen {
        type Ok = (usize, usize);
        type Error = StructLenError;
        type SerializeSeq = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeTuple = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeTupleStruct = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeTupleVariant = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeMap = serde::ser::Impossible<Self::Ok, Self::Error>;
        type SerializeStruct = StructLenState;
        type SerializeStructVariant = serde::ser::Impossible<Self::Ok, Self::Error>;

        fn serialize_struct(
            self,
            _name: &'static str,
            len: usize,
        ) -> Result<Self::SerializeStruct, Self::Error> {
            Ok(StructLenState {
                declared: len,
                written: 0,
            })
        }

        // Only struct framing is recorded; every other
        // shape is unsupported by this recorder.
        unsupported! {
            serialize_bool(bool) -> Self::Ok;
            serialize_i8(i8) -> Self::Ok;
            serialize_i16(i16) -> Self::Ok;
            serialize_i32(i32) -> Self::Ok;
            serialize_i64(i64) -> Self::Ok;
            serialize_u8(u8) -> Self::Ok;
            serialize_u16(u16) -> Self::Ok;
            serialize_u32(u32) -> Self::Ok;
            serialize_u64(u64) -> Self::Ok;
            serialize_f32(f32) -> Self::Ok;
            serialize_f64(f64) -> Self::Ok;
            serialize_char(char) -> Self::Ok;
            serialize_str(&str) -> Self::Ok;
            serialize_bytes(&[u8]) -> Self::Ok;
            serialize_none() -> Self::Ok;
            serialize_unit() -> Self::Ok;
            serialize_unit_struct(&'static str) -> Self::Ok;
            serialize_unit_variant(&'static str, u32, &'static str) -> Self::Ok;
            serialize_seq(Option<usize>) -> Self::SerializeSeq;
            serialize_tuple(usize) -> Self::SerializeTuple;
            serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct;
            serialize_tuple_variant(&'static str, u32, &'static str, usize)
                -> Self::SerializeTupleVariant;
            serialize_map(Option<usize>) -> Self::SerializeMap;
            serialize_struct_variant(&'static str, u32, &'static str, usize)
                -> Self::SerializeStructVariant;
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<Self::Ok, Self::Error> {
            Err(StructLenError)
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(StructLenError)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<Self::Ok, Self::Error> {
            Err(StructLenError)
        }
    }

    fn test_root() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\build\root")
        } else {
            PathBuf::from("/build/root")
        }
    }

    fn legacy_distro() -> DistroConfig {
        DistroConfig::new("legacy")
            .unwrap()
            .with_release("legacy-release.1+build")
            .unwrap()
            .with_setting("LegacyFlag", vec![])
            .unwrap()
            .with_setting("Macros", vec!["%_legacy 1".into(), "%_empty".into()])
            .unwrap()
            .with_setting("Prefer", vec!["legacy-compiler".into(), "".into()])
            .unwrap()
            .with_setting("UnmodelledKey", vec!["first".into(), "second".into()])
            .unwrap()
    }

    fn layout() -> RootLayout {
        RootLayout::new(test_root()).unwrap()
    }

    fn request() -> BuildRequest {
        let dependencies: DepSet = [
            DependencyRef::new("legacy-base")
                .unwrap()
                .with_preinstall(true),
            DependencyRef::new("compiler")
                .unwrap()
                .with_constraint(">= 1.0")
                .unwrap()
                .with_location("packages/compiler.pkg")
                .unwrap(),
        ]
        .into_iter()
        .collect();
        BuildRequest::new(
            Some("example".into()),
            "pkg.example",
            "sources",
            "x86_64",
            legacy_distro(),
            layout(),
        )
        .unwrap()
        .with_dependencies(dependencies)
        .with_variant("legacy-variant")
        .unwrap()
        .with_jobs(NonZeroU32::new(4).unwrap())
        .with_timeout_secs(NonZeroU64::new(3600).unwrap())
        .with_memory_bytes(NonZeroU64::new(1 << 30).unwrap())
        .with_disk_bytes(NonZeroU64::new(1 << 31).unwrap())
    }

    #[test]
    fn stage_names_and_serialized_forms_are_stable() {
        assert_eq!(
            Stage::ALL.map(Stage::name),
            ["init", "install", "scriptlet", "build", "artifacts"]
        );
        for stage in Stage::ALL {
            let json = serde_json::to_string(&stage).unwrap();
            assert_eq!(json, format!("{:?}", stage.name()));
            assert_eq!(serde_json::from_str::<Stage>(&json).unwrap(), stage);
        }
        assert_eq!(StageOutcome::Succeeded.name(), "succeeded");
        assert_eq!(
            serde_json::to_string(&StageOutcome::Failed).unwrap(),
            "\"failed\""
        );
        assert!(serde_json::from_str::<Stage>("\"collect\"").is_err());
    }

    #[test]
    fn build_request_round_trips_through_json() {
        let request = request();
        let json = serde_json::to_string(&request).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["contract_version"], BuildRequest::CONTRACT_VERSION);
        assert_eq!(value["backend"], "example");
        assert_eq!(value["distro"]["id"], "legacy");
        assert_eq!(value["dependencies"][0]["preinstall"], true);
        assert_eq!(value["dependencies"][1]["constraint"], ">= 1.0");
        assert_eq!(
            value["dependencies"][1]["location"],
            serde_json::to_value(Path::new("packages/compiler.pkg")).unwrap()
        );
        assert_eq!(value["root_layout"]["sources"], "SOURCES");
        assert_eq!(
            serde_json::from_str::<BuildRequest>(&json).unwrap(),
            request
        );
    }

    #[test]
    fn build_request_defaults_apply_to_absent_optional_fields() {
        let json = serde_json::json!({
            "contract_version": BuildRequest::CONTRACT_VERSION,
            "recipe": "pkg.example",
            "sources": ".",
            "arch": "x86_64",
            "distro": { "id": "legacy" },
            "root_layout": { "root": test_root() },
        });
        let request: BuildRequest = serde_json::from_value(json).unwrap();
        assert_eq!(request.contract_version(), BuildRequest::CONTRACT_VERSION);
        assert_eq!(request.backend(), None);
        assert!(request.dependencies().is_empty());
        assert_eq!(request.variant(), None);
        assert_eq!(request.jobs(), None);
        assert_eq!(request.timeout_secs(), None);
        assert_eq!(request.memory_bytes(), None);
        assert_eq!(request.disk_bytes(), None);
        assert_eq!(request.distro().release(), None);
        assert!(request.distro().settings().is_empty());
        assert_eq!(request.root_layout().rpms(), Path::new("RPMS"));
    }

    #[test]
    fn build_request_rejects_unknown_fields_and_contract_versions() {
        let mut value = serde_json::to_value(request()).unwrap();
        value["job"] = serde_json::json!(4);
        assert!(serde_json::from_value::<BuildRequest>(value).is_err());

        let mut value = serde_json::to_value(request()).unwrap();
        value["contract_version"] = serde_json::json!(BuildRequest::CONTRACT_VERSION + 1);
        let error = serde_json::from_value::<BuildRequest>(value).unwrap_err();
        assert!(error.to_string().contains("unsupported contract_version"));

        let mut value = serde_json::to_value(request()).unwrap();
        value["jobs"] = serde_json::json!(0);
        assert!(serde_json::from_value::<BuildRequest>(value).is_err());
    }

    #[test]
    fn build_request_rejects_empty_tokens_and_escaping_recipe() {
        let make = |backend: Option<String>, recipe: &str, arch: &str| {
            BuildRequest::new(backend, recipe, "sources", arch, legacy_distro(), layout())
        };
        assert!(matches!(
            make(Some(String::new()), "pkg.example", "x86_64"),
            Err(ContractError::EmptyField { field: "backend" })
        ));
        assert!(make(None, "pkg.example", "x86_64").is_ok());
        assert!(make(Some("example".into()), "pkg.example", "x86 64").is_err());
        assert!(make(Some("example".into()), "../pkg.example", "x86_64").is_err());
        assert!(make(Some("example".into()), "debian/control", "x86_64").is_ok());
        assert!(request().with_variant("").is_err());
    }

    #[test]
    fn legacy_distro_config_round_trips_unmodelled_settings() {
        let config = legacy_distro();
        assert_eq!(config.release(), Some("legacy-release.1+build"));
        assert_eq!(config.setting("LegacyFlag"), Some(&[][..]));
        assert_eq!(
            config.setting("UnmodelledKey"),
            Some(&["first".to_owned(), "second".to_owned()][..])
        );
        let json = serde_json::to_string(&config).unwrap();
        assert_eq!(serde_json::from_str::<DistroConfig>(&json).unwrap(), config);
        // A release string is data, not a parsed version.
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_release("1.2.3.4.5-legacy")
                .is_ok()
        );
    }

    #[test]
    fn distro_config_rejects_empty_and_control_values() {
        assert!(DistroConfig::new("").is_err());
        assert!(DistroConfig::new("legacy\nenterprise").is_err());
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_release(" 1.0")
                .is_err()
        );
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_setting("Key", vec!["value\ninjected".into()])
                .is_err()
        );
        // Setting keys are identifiers: a label:secret or
        // path-shaped key is a credential shape, not a name.
        for key in ["token:SECRET", "ns/key", "", "-key", "key name"] {
            assert!(
                DistroConfig::new("legacy")
                    .unwrap()
                    .with_setting(key, vec![])
                    .is_err(),
                "{key:?}"
            );
        }
        // The key bound is exact: 128 bytes is a setting
        // name, 129 refuses even when every byte is valid.
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_setting("k".repeat(128), vec![])
                .is_ok()
        );
        assert!(
            DistroConfig::new("legacy")
                .unwrap()
                .with_setting("k".repeat(129), vec![])
                .is_err()
        );
        let json = r#"{"id":"legacy","settings":{"Key":["a"],"Unknown":1}}"#;
        assert!(serde_json::from_str::<DistroConfig>(json).is_err());
        let json = r#"{"id":"legacy","surprise":true}"#;
        assert!(serde_json::from_str::<DistroConfig>(json).is_err());
    }

    #[test]
    fn distro_and_release_names_are_canonical() {
        // Canonical spellings: OBS project vocabulary, the
        // flatpak runtime id, and plain dist names.
        for (distro, release) in [
            ("openSUSE:Factory", None),
            ("openSUSE:Leap", Some("16.0")),
            ("SUSE:SLE-15", Some("SP7")),
            ("Debian", Some("12")),
            ("Ubuntu", Some("24.04")),
            ("Alpine", Some("3.22")),
            ("org.freedesktop.Platform", Some("24.08")),
            ("tumbleweed", None),
        ] {
            let mut config = DistroConfig::new(distro).unwrap();
            if let Some(release) = release {
                config = config.with_release(release).unwrap();
            }
            let json = serde_json::to_string(&config).unwrap();
            assert_eq!(serde_json::from_str::<DistroConfig>(&json).unwrap(), config);
            let mut entry = ClaimedEntry::new("rpm", distro, ExecutionMode::EngineRoot).unwrap();
            if let Some(release) = release {
                entry = entry.with_release(release).unwrap();
            }
            // No evidence attached: the entry does not claim.
            assert!(!entry.matches("rpm", distro, release, "x86_64", ExecutionMode::EngineRoot));
            let entry = entry
                .with_evidence(
                    ClaimEvidenceRecord::new(
                        "run-1",
                        ClaimEvidenceVerdict::Clean,
                        vec!["hello".into()],
                        "2026-12-21",
                        BuildRequest::CONTRACT_VERSION,
                        "rpm",
                        distro,
                        release.map(str::to_owned),
                        Vec::new(),
                        ExecutionMode::EngineRoot,
                    )
                    .unwrap(),
                )
                .unwrap();
            assert!(entry.matches("rpm", distro, release, "x86_64", ExecutionMode::EngineRoot));
        }
        // Non-canonical forms refuse on construction and on the
        // wire; nothing is normalized into a canonical spelling.
        for distro in [
            "openSUSE::Factory",
            "openSUSE: Factory",
            ":Factory",
            "Factory:",
            "openSUSE/Factory",
            "-openSUSE",
            "openSUSE-",
            "openSUSE..Factory",
            "openSUSE.-Factory",
            "open SUSE",
            "openSUSE\nFactory",
            "süße",
        ] {
            assert!(DistroConfig::new(distro).is_err(), "{distro:?}");
            assert!(
                ClaimedEntry::new("rpm", distro, ExecutionMode::EngineRoot).is_err(),
                "{distro:?}"
            );
            let json = format!(r#"{{"id":{distro:?}}}"#);
            assert!(
                serde_json::from_str::<DistroConfig>(&json).is_err(),
                "{json}"
            );
        }
        for release in [
            "16.0 ",
            " 16.0",
            "Leap 16.0",
            "16..0",
            "16.",
            ".16",
            "1.<CI_CNT>",
        ] {
            assert!(
                DistroConfig::new("openSUSE:Leap")
                    .unwrap()
                    .with_release(release)
                    .is_err(),
                "{release:?}"
            );
            assert!(
                ClaimedEntry::new("rpm", "openSUSE:Leap", ExecutionMode::EngineRoot)
                    .unwrap()
                    .with_release(release)
                    .is_err(),
                "{release:?}"
            );
        }
        // Exact-string match: a different spelling of the same
        // distro is a different target, never an alias. The
        // entry carries valid evidence, so the negative cases
        // exercise the spelling distinction, not the missing
        // evidence short-circuit.
        let entry = ClaimedEntry::new("rpm", "openSUSE:Factory", ExecutionMode::EngineRoot)
            .unwrap()
            .with_evidence(
                ClaimEvidenceRecord::new(
                    "run-1",
                    ClaimEvidenceVerdict::Clean,
                    vec!["hello".into()],
                    "2026-12-21",
                    BuildRequest::CONTRACT_VERSION,
                    "rpm",
                    "openSUSE:Factory",
                    None,
                    Vec::new(),
                    ExecutionMode::EngineRoot,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(entry.matches(
            "rpm",
            "openSUSE:Factory",
            None,
            "x86_64",
            ExecutionMode::EngineRoot
        ));
        for distro in ["opensuse:factory", "openSUSE:factory", "opensuse-factory"] {
            assert!(
                !entry.matches("rpm", distro, None, "x86_64", ExecutionMode::EngineRoot),
                "{distro}"
            );
        }
    }

    #[test]
    fn dep_set_preserves_install_order_and_collapses_exact_duplicates() {
        let mut deps = DepSet::new();
        let compiler = DependencyRef::new("compiler").unwrap();
        assert!(deps.insert(DependencyRef::new("zlib").unwrap()));
        assert!(deps.insert(compiler.clone()));
        assert!(!deps.insert(compiler));
        // Same name, different constraint or preinstall flag: distinct.
        assert!(
            deps.insert(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_constraint(">= 1.0")
                    .unwrap()
            )
        );
        assert!(
            deps.insert(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_preinstall(true)
            )
        );
        let names: Vec<&str> = deps.iter().map(DependencyRef::name).collect();
        assert_eq!(names, ["zlib", "compiler", "compiler", "compiler"]);
        assert_eq!(deps.len(), 4);
        assert_eq!(deps.preinstall_dependencies().count(), 1);

        let json = serde_json::to_string(&deps).unwrap();
        assert_eq!(serde_json::from_str::<DepSet>(&json).unwrap(), deps);
        // Duplicates on the wire collapse to the first occurrence.
        let wire = r#"[{"name":"a"},{"name":"b"},{"name":"a"}]"#;
        let parsed: DepSet = serde_json::from_str(wire).unwrap();
        let names: Vec<&str> = parsed.iter().map(DependencyRef::name).collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn dependency_ref_rejects_empty_name_and_constraint() {
        assert!(DependencyRef::new("").is_err());
        assert!(DependencyRef::new("two words").is_err());
        assert!(
            DependencyRef::new("compiler")
                .unwrap()
                .with_constraint("")
                .is_err()
        );
        for constraint in [
            "   ",
            "\u{a0}",
            "\u{2007}",
            "  >= 1.0 ",
            "\u{a0}>= 1.0",
            "\u{2007}>= 1.0",
            ">= 1.0\t",
        ] {
            assert!(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_constraint(constraint)
                    .is_err(),
                "accepted constraint {constraint:?}"
            );
            assert!(
                serde_json::from_str::<DependencyRef>(&format!(
                    r#"{{"name":"compiler","constraint":{constraint:?}}}"#
                ))
                .is_err(),
                "accepted wire constraint {constraint:?}"
            );
        }
        assert!(
            DependencyRef::new("compiler")
                .unwrap()
                .with_location("")
                .is_err()
        );
        assert!(serde_json::from_str::<DependencyRef>(r#"{"name":""}"#).is_err());
        assert!(serde_json::from_str::<DependencyRef>(r#"{"name":"a","surprise":1}"#).is_err());
    }

    #[test]
    fn credential_shapes_refuse_in_package_opaque_and_constraint() {
        // Package names: no userinfo shape, legitimate `+` kept.
        assert!(BuildMetadata::default().with_package("gcc-c++").is_ok());
        for package in ["user@host", "a@b", "pkg@1.0"] {
            assert!(
                BuildMetadata::default().with_package(package).is_err(),
                "accepted package {package:?}"
            );
        }
        // Opaque dependency names: multiarch qualifier, apk
        // provider prefixes, and parenthesised module names are
        // legitimate; bare label:secret and user@host are not.
        for name in [
            "python3:any",
            "libc6:amd64",
            "libc6:ppc64el",
            "libc6:hurd-amd64",
            "perl(Net::FTP)",
            "pkgconfig(foo)",
            "/bin/sh",
            "so:libssl.so.3",
            "cmd:git",
            "pc:openssl",
            "kiwi-image:oem",
            "kiwi-filesystem:ext4",
            "kiwi-packagemanager:zypper",
            "libfoo.so.1()(64bit)",
        ] {
            assert!(DependencyRef::new(name).is_ok(), "refused name {name:?}");
        }
        for name in [
            "token:SECRET",
            "token:secret",
            "user@host",
            "user:pass@host",
            "foo:bar:baz",
            "kiwi-image:",
            "kiwi-image:..",
            "kiwi-image:-oem",
            "kiwi-image:oem:evil",
            ":any",
            "python3:",
            "x(token:SECRET",
        ] {
            assert!(DependencyRef::new(name).is_err(), "accepted name {name:?}");
            assert!(
                serde_json::from_str::<DependencyRef>(&format!(r#"{{"name":{name:?}}}"#)).is_err(),
                "accepted wire name {name:?}"
            );
        }
        // Constraints: epoch colon between digits is legitimate;
        // percent-encoding and bare label:secret are not.
        for constraint in [">= 1.0", ">= 1:2.0", "= 1:2.0-1"] {
            assert!(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_constraint(constraint)
                    .is_ok(),
                "refused constraint {constraint:?}"
            );
        }
        for constraint in [
            ">= 1%2",
            "%3Asecret",
            "token:SECRET",
            ">= a:b",
            ">= 1:x",
            ">= a:2",
            ":2.0",
            ">= 1:",
            ">= 1.0#fragment",
            ">= 1.0@host",
            ">= 1.0?x",
            ">= \t1.0",
        ] {
            assert!(
                DependencyRef::new("compiler")
                    .unwrap()
                    .with_constraint(constraint)
                    .is_err(),
                "accepted constraint {constraint:?}"
            );
        }
        // The constraint length bound is inclusive.
        assert!(
            DependencyRef::new("compiler")
                .unwrap()
                .with_constraint("a".repeat(256))
                .is_ok()
        );
        assert!(
            DependencyRef::new("compiler")
                .unwrap()
                .with_constraint("a".repeat(257))
                .is_err()
        );
        // VCS stamps: plain revisions, scp-like and git-user
        // URLs are legitimate; any other userinfo, empty
        // included, and query/fragment are credentials/shapes.
        for vcs in [
            "abc123",
            "v1.2.3",
            "git@example.org:repo.git",
            "https://git@example.org/repo.git",
            "https://example.org/repo.git",
            "ssh://git@example.org/repo.git",
        ] {
            assert!(
                BuildMetadata::default().with_vcs(vcs).is_ok(),
                "refused vcs {vcs:?}"
            );
        }
        for vcs in [
            "https://@example.org/repo.git",
            "https://token@example.org/repo.git",
            "https://user:pass@example.org/repo.git",
            "https://git:pass@example.org/repo.git",
            "user:pass@example.org/repo.git",
            "https://example.org/repo.git?token=secret",
            "https://example.org/repo.git#fragment",
            "//example.org/repo.git",
            "a b",
            "",
        ] {
            assert!(
                BuildMetadata::default().with_vcs(vcs).is_err(),
                "accepted vcs {vcs:?}"
            );
        }
    }

    #[test]
    fn vcs_length_bound_is_exact() {
        assert!(BuildMetadata::default().with_vcs("a".repeat(512)).is_ok());
        assert!(BuildMetadata::default().with_vcs("a".repeat(513)).is_err());
    }

    #[test]
    fn artifact_ref_validates_path_kind_and_digest() {
        let artifact = ArtifactRef::new("example-package", "pkg.example")
            .unwrap()
            .with_size_bytes(42)
            .with_sha256("A".repeat(64))
            .unwrap();
        assert_eq!(artifact.sha256(), Some("a".repeat(64).as_str()));
        let json = serde_json::to_string(&artifact).unwrap();
        assert_eq!(
            serde_json::from_str::<ArtifactRef>(&json).unwrap(),
            artifact
        );

        assert!(ArtifactRef::new("", "pkg.example").is_err());
        assert!(ArtifactRef::new("kind", "../pkg.example").is_err());
        assert!(ArtifactRef::new("kind", "./pkg.example").is_err());
        assert!(ArtifactRef::new("kind", test_root().join("pkg.example")).is_err());
        assert!(
            ArtifactRef::new("kind", "pkg.example")
                .unwrap()
                .with_sha256("abc")
                .is_err()
        );
        assert!(
            ArtifactRef::new("kind", "pkg.example")
                .unwrap()
                .with_sha256("g".repeat(64))
                .is_err()
        );
        // Validation applies on deserialize, not only in constructors.
        let wire = r#"{"kind":"kind","path":"../pkg.example"}"#;
        assert!(serde_json::from_str::<ArtifactRef>(wire).is_err());
    }

    #[test]
    fn component_clean_paths_reject_current_dir_segments() {
        for path in ["dir/./a", "dir/.", "./a", ".", "dir/./"] {
            assert!(ArtifactRef::new("pkg", path).is_err(), "accepted {path}");
            let wire = serde_json::json!({ "kind": "pkg", "path": path });
            assert!(
                serde_json::from_value::<ArtifactRef>(wire).is_err(),
                "accepted wire {path}"
            );
        }
        let wire = r#"{"kind":"pkg","path":"dir/./a"}"#;
        assert!(serde_json::from_str::<ArtifactRef>(wire).is_err());
        assert!(ArtifactRef::new("pkg", "dir/.hidden/a").is_ok());
        #[cfg(windows)]
        assert!(ArtifactRef::new("pkg", r"dir\.\a").is_err());

        let layout = layout();
        assert!(layout.clone().with_sources("dir/./a").is_err());
        assert!(layout.clone().with_build("dir/./a").is_err());
        assert!(layout.clone().with_other("dir/./a").is_err());
        assert!(layout.clone().with_rpms("dir/./a").is_err());
        assert!(layout.clone().with_srpms("dir/./a").is_err());
        assert!(layout.clone().with_home("dir/./a").is_err());
        assert!(layout.with_build("dir/.").is_err());

        let dotted_root = if cfg!(windows) {
            r"C:\root\.\test"
        } else {
            "/root/./test"
        };
        assert!(RootLayout::new(dotted_root).is_err());
        let trailing_dotted_root = if cfg!(windows) {
            r"C:\root\."
        } else {
            "/root/."
        };
        assert!(RootLayout::new(trailing_dotted_root).is_err());
        let wire = serde_json::json!({ "root": dotted_root });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
        let wire = serde_json::json!({ "root": test_root(), "build": "dir/./a" });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
    }

    #[test]
    fn root_layout_defaults_custom_dirs_and_duplicates() {
        let layout = layout();
        assert_eq!(layout.sources_dir(), test_root().join("SOURCES"));
        assert_eq!(layout.build_dir(), test_root().join("BUILD"));
        assert_eq!(layout.other_dir(), test_root().join("OTHER"));
        assert_eq!(layout.rpms_dir(), test_root().join("RPMS"));
        assert_eq!(layout.srpms_dir(), test_root().join("SRPMS"));
        assert_eq!(layout.home_dir(), test_root().join("home/abuild"));

        let custom = layout
            .clone()
            .with_sources("legacy-sources")
            .unwrap()
            .with_home("home/builder")
            .unwrap();
        assert_eq!(custom.sources(), Path::new("legacy-sources"));
        let json = serde_json::to_string(&custom).unwrap();
        assert_eq!(serde_json::from_str::<RootLayout>(&json).unwrap(), custom);

        assert!(RootLayout::new("relative/root").is_err());
        assert!(layout.clone().with_sources("../sources").is_err());
        assert!(layout.clone().with_sources(test_root()).is_err());
        assert!(matches!(
            layout.clone().with_build("SOURCES"),
            Err(ContractError::DuplicateLayoutDirectory { .. })
        ));
        // Lexical variants of the same directory are duplicates.
        assert!(matches!(
            layout.clone().with_build("SOURCES/"),
            Err(ContractError::DuplicateLayoutDirectory { .. })
        ));
        // Nesting one named directory inside another is allowed.
        assert!(layout.with_build("home/build").is_ok());
        let wire = serde_json::json!({
            "root": test_root(),
            "sources": "same",
            "build": "same",
        });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
    }

    #[test]
    fn root_layout_refuses_system_tree_ancestors() {
        // Layout directories are handed to the build user
        // recursively: a system-tree ancestor would chown the
        // whole system tree under it, so every field refuses
        // those shapes at construction, on the wire too.
        let layout = layout();
        for ancestor in [
            "usr", "etc", "usr/src", "var", "var/lib", "var/tmp", "home", "opt", "tmp", "dev",
            "proc", "sys", "bin", "lib64", "run", "root",
        ] {
            assert!(is_system_tree_ancestor(Path::new(ancestor)), "{ancestor}");
            assert!(
                layout.clone().with_sources(ancestor).is_err(),
                "sources {ancestor}"
            );
            assert!(
                layout.clone().with_build(ancestor).is_err(),
                "build {ancestor}"
            );
            assert!(
                layout.clone().with_other(ancestor).is_err(),
                "other {ancestor}"
            );
            assert!(
                layout.clone().with_home(ancestor).is_err(),
                "home {ancestor}"
            );
            let wire = serde_json::json!({
                "root": test_root(),
                "sources": ancestor,
            });
            assert!(
                serde_json::from_value::<RootLayout>(wire).is_err(),
                "wire {ancestor}"
            );
        }
        assert!(is_system_tree_ancestor(Path::new("")));
        // The default home is the dedicated build home, not
        // the `home` ancestor.
        assert_eq!(layout.home(), Path::new("home/abuild"));
        assert!(!is_system_tree_ancestor(layout.home()));
        assert!(!is_system_tree_ancestor(Path::new("etc/src")));
        // Dedicated directories below a system root are the
        // proven shapes and stay ordinary.
        for dedicated in [
            "SOURCES",
            "usr/src/packages",
            "usr/src/packages/SOURCES",
            "usr/lib/buildcrab",
            "var/lib/flatpak",
            "home/build",
            "opt/buildcrab",
            "tmp/build",
        ] {
            assert!(
                !is_system_tree_ancestor(Path::new(dedicated)),
                "{dedicated}"
            );
            assert!(
                layout.clone().with_sources(dedicated).is_ok(),
                "sources {dedicated}"
            );
        }
    }

    #[test]
    fn stage_result_constructors_enforce_outcome_invariants() {
        let ok = StageResult::succeeded(Stage::Build, Duration::from_millis(7));
        assert!(ok.is_success());
        assert_eq!(ok.duration_ms(), 7);
        assert_eq!(ok.message(), None);

        let failed = StageResult::failed(
            Stage::Install,
            Duration::from_millis(3),
            Some(1),
            "dependency install failed",
        )
        .unwrap();
        assert!(!failed.is_success());
        assert_eq!(failed.exit_code(), Some(1));

        assert!(StageResult::failed(Stage::Install, Duration::ZERO, Some(0), "failed").is_err());
        assert!(StageResult::failed(Stage::Install, Duration::ZERO, None, "").is_err());
        assert!(StageResult::failed(Stage::Install, Duration::ZERO, None, "line\nbreak").is_err());
        let skipped = StageResult::skipped(Stage::Scriptlet, "no scriptlets declared").unwrap();
        assert_eq!(skipped.duration(), Duration::ZERO);
        assert!(StageResult::skipped(Stage::Scriptlet, "").is_err());

        let saturated = StageResult::succeeded(Stage::Init, Duration::MAX);
        assert_eq!(saturated.duration_ms(), u64::MAX);
    }

    #[test]
    fn stage_result_wire_values_enforce_outcome_invariants() {
        let ok = StageResult::succeeded(Stage::Build, Duration::from_millis(7));
        let json = serde_json::to_string(&ok).unwrap();
        assert_eq!(serde_json::from_str::<StageResult>(&json).unwrap(), ok);

        for wire in [
            r#"{"stage":"build","outcome":"succeeded","exit_code":1}"#,
            r#"{"stage":"build","outcome":"succeeded","message":"failed"}"#,
            r#"{"stage":"build","outcome":"failed","exit_code":0,"message":"failed"}"#,
            r#"{"stage":"build","outcome":"failed","exit_code":1}"#,
            r#"{"stage":"build","outcome":"skipped","message":"skip","duration_ms":1}"#,
            r#"{"stage":"build","outcome":"skipped","message":"skip","exit_code":1}"#,
            r#"{"stage":"build","outcome":"skipped"}"#,
        ] {
            assert!(
                serde_json::from_str::<StageResult>(wire).is_err(),
                "accepted invalid stage result: {wire}"
            );
        }
    }

    #[test]
    fn stage_metrics_record_duration_and_outcome_counters_per_stage() {
        let metrics = Metrics::new();
        let results = [
            StageResult::succeeded(Stage::Init, Duration::from_millis(1)),
            StageResult::succeeded(Stage::Install, Duration::from_millis(2)),
            StageResult::skipped(Stage::Scriptlet, "no scriptlets declared").unwrap(),
            StageResult::failed(
                Stage::Build,
                Duration::from_millis(4),
                Some(1),
                "build failed",
            )
            .unwrap(),
            StageResult::skipped(Stage::Artifacts, "build failed").unwrap(),
        ];
        record_stage_metrics(&metrics, &results);
        let snapshot = metrics.snapshot();
        let by_name = |name: &str| {
            snapshot
                .iter()
                .find(|entry| entry.name == name)
                .unwrap_or_else(|| panic!("missing metric {name}"))
                .counter
        };
        for stage in Stage::ALL {
            let duration = by_name(&format!("stage.{}", stage.name()));
            assert_eq!(duration.count, 1);
        }
        assert_eq!(by_name("stage.build").total, Duration::from_millis(4));
        assert_eq!(by_name("stage.init.succeeded").count, 1);
        assert_eq!(by_name("stage.install.succeeded").count, 1);
        assert_eq!(by_name("stage.scriptlet.skipped").count, 1);
        assert_eq!(by_name("stage.build.failed").count, 1);
        assert_eq!(snapshot.len(), 10);
    }

    #[test]
    fn contract_error_display_omits_rejected_paths() {
        let error = ArtifactRef::new("kind", "a\nsecret-segment").unwrap_err();
        let rendered = error.to_string();
        assert_eq!(rendered.lines().count(), 1);
        assert!(!rendered.contains("secret-segment"), "{rendered}");
    }
    #[test]
    fn verdict_round_trips_and_preserves_unknown_names() {
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", "RPMS/x86_64/demo-1-1.x86_64.rpm")
                    .unwrap()
                    .with_size_bytes(3)
                    .with_sha256("a".repeat(64))
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        let verdict = Verdict::success(
            "0.1.0",
            Some("rpm".into()),
            manifest,
            Stage::ALL
                .into_iter()
                .map(|stage| StageResult::succeeded(stage, Duration::from_millis(1)))
                .collect(),
            vec![MetricCounter::new("builds.rpm.ok", 1, 0, 0).unwrap()],
            Some(PathBuf::from("build.log")),
        )
        .unwrap();
        let json = serde_json::to_string(&verdict).unwrap();
        assert_eq!(serde_json::from_str::<Verdict>(&json).unwrap(), verdict);

        // Unknown fields ignored; unknown stage/error-kind verbatim.
        let wire = serde_json::json!({
            "contract_version": 1,
            "supported_contract_versions": {"min": 1, "max": 2},
            "engine_version": "9.9.9",
            "outcome": "failure",
            "stage": "signing",
            "error_kind": "quota-exceeded",
            "diagnostic": "quota",
            "future_field": {"nested": true},
        });
        let verdict: Verdict = serde_json::from_value(wire).unwrap();
        assert_eq!(verdict.stage().as_str(), "signing");
        assert_eq!(verdict.stage().known(), None);
        assert_eq!(verdict.error_kind().unwrap().as_str(), "quota-exceeded");
        assert!(!verdict.is_success());
        assert!(!verdict.manifest().is_complete());
    }

    #[test]
    fn verdict_invariants_reject_contradictions() {
        // A complete manifest is never empty and always digested.
        assert!(ArtifactManifest::new(vec![], true).is_err());
        assert!(
            ArtifactManifest::new(
                vec![ArtifactRef::new("rpm", "RPMS/demo.rpm").unwrap()],
                true,
            )
            .is_err()
        );
        let complete = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", "RPMS/demo.rpm")
                    .unwrap()
                    .with_size_bytes(1)
                    .with_sha256("a".repeat(64))
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        assert!(
            Verdict::failure(
                "0.1.0",
                None,
                Stage::Build,
                ErrorKind::Recipe,
                "failed",
                complete,
                vec![],
                vec![],
                None,
            )
            .is_err()
        );
        assert!(
            Verdict::success(
                "0.1.0",
                None,
                ArtifactManifest::empty_incomplete(),
                vec![],
                vec![],
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn parse_request_negotiates_version_with_stable_refusal() {
        let good = serde_json::to_string(&request()).unwrap();
        assert_eq!(parse_request(&good, "0.1.0").unwrap(), request());

        let mut value = serde_json::to_value(request()).unwrap();
        value["contract_version"] = serde_json::json!(99);
        // Even with the rest of the schema unrecognisable, the
        // version refusal comes first and parses as a verdict.
        value["nonsense"] = serde_json::json!(true);
        let refusal = parse_request(&value.to_string(), "0.1.0").unwrap_err();
        assert_eq!(
            refusal.error_kind().unwrap().known(),
            Some(ErrorKind::ContractMismatch)
        );
        assert_eq!(refusal.stage().known(), Some(Stage::Init));
        let reparsed: Verdict =
            serde_json::from_str(&serde_json::to_string(&*refusal).unwrap()).unwrap();
        assert_eq!(reparsed, *refusal);

        for bad in ["{}", "{\"contract_version\": 0}", "not json"] {
            let refusal = parse_request(bad, "0.1.0").unwrap_err();
            assert_eq!(
                refusal.error_kind().unwrap().known(),
                Some(ErrorKind::InvalidRequest),
                "{bad}"
            );
        }
    }

    #[test]
    fn declared_urls_refuse_credentials_and_stray_percent() {
        for url in [
            "https://example.invalid/demo-1.tar.gz",
            "https://example.invalid/demo%20name.tar.gz",
            "ftp://example.invalid/demo.tar.gz",
        ] {
            assert!(validate_declared_url(url).is_ok(), "{url}");
        }
        for url in [
            "https://user:secret@example.invalid/demo.tar.gz",
            "https://@example.invalid/demo.tar.gz",
            "https://example.invalid/demo%2.tar.gz",
            "https://example.invalid/demo%.tar.gz",
            "https://example.invalid/demo%zz.tar.gz",
            "file:///etc/passwd",
            "demo.tar.gz",
        ] {
            let error = validate_declared_url(url).unwrap_err();
            assert!(error.to_string().contains("url"), "{url}");
            assert!(!error.to_string().contains("secret"), "{url}");
        }
        // The OBS disturl stamp is metadata, never fetched:
        // obs:// is a valid stamp and an invalid declared URL.
        assert!(validate_disturl("obs://build.some.where/buildcrab:stage2/abc-pkg").is_ok());
        assert!(validate_declared_url("obs://build.some.where/pkg").is_err());
        assert!(validate_disturl("obs://user:secret@build.some.where/pkg").is_err());
    }

    #[test]
    fn request_fields_round_trip() {
        let request = request()
            .with_required_capabilities(vec!["rpm-spec".into()])
            .unwrap()
            .with_materialized_inputs(vec![
                MaterializedInput::new(
                    "https://example.invalid/demo-1.tar.gz",
                    "inputs/demo-1.tar.gz",
                )
                .unwrap(),
            ])
            .unwrap()
            .with_execution_mode(ExecutionMode::EngineRoot)
            .with_root_preparation(RootPreparation::Clean)
            .with_release("1.1")
            .unwrap()
            .with_changelog("* change\n- fix")
            .unwrap()
            .with_source_date_epoch(1_765_972_800)
            .unwrap()
            .with_baselibs_internal(true)
            .with_package_summaries(true)
            .with_sccache_store("cache/sccache.tar")
            .unwrap()
            .with_preinstall_image("images/preinstall.tar")
            .unwrap()
            .with_log_path("logs/build.log")
            .unwrap()
            .with_artifact_dir("artifacts")
            .unwrap();
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            serde_json::from_str::<BuildRequest>(&json).unwrap(),
            request
        );
        assert!(
            request
                .clone()
                .with_required_capabilities(vec!["a".into(), "a".into()])
                .is_err()
        );
        let dep = DependencyRef::new("compiler")
            .unwrap()
            .with_vminstall(true)
            .with_runscripts(true)
            .with_noinstall(true)
            .with_installonly(true)
            .with_sysroot(true)
            .with_hdrmd5("0123456789abcdef0123456789abcdef")
            .unwrap()
            .with_origin("repo")
            .unwrap();
        let json = serde_json::to_string(&dep).unwrap();
        assert_eq!(serde_json::from_str::<DependencyRef>(&json).unwrap(), dep);
    }

    #[test]
    fn info_and_claimed_entries_round_trip() {
        let info = Info::new(
            "0.1.0",
            vec![
                BackendInfo::new("rpm")
                    .unwrap()
                    .with_capabilities(vec!["rpm-spec".into()])
                    .unwrap()
                    .with_execution_modes(vec![ExecutionMode::EngineRoot])
                    .unwrap()
                    .with_claimed(vec![
                        ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot)
                            .unwrap()
                            .with_release("1")
                            .unwrap()
                            .with_arches(vec!["x86_64".into()])
                            .unwrap()
                            .with_evidence(
                                ClaimEvidenceRecord::new(
                                    "run-1",
                                    ClaimEvidenceVerdict::Clean,
                                    vec!["hello".into()],
                                    "2026-12-21",
                                    BuildRequest::CONTRACT_VERSION,
                                    "rpm",
                                    "example",
                                    Some("1".into()),
                                    vec!["x86_64".into()],
                                    ExecutionMode::EngineRoot,
                                )
                                .unwrap(),
                            )
                            .unwrap(),
                    ])
                    .unwrap(),
            ],
        )
        .unwrap();
        let json = serde_json::to_string(&info).unwrap();
        assert_eq!(serde_json::from_str::<Info>(&json).unwrap(), info);
        let claimed = &info.backends()[0].claimed()[0];
        assert!(claimed.matches(
            "rpm",
            "example",
            Some("1"),
            "x86_64",
            ExecutionMode::EngineRoot
        ));
        assert!(!claimed.matches(
            "deb",
            "example",
            Some("1"),
            "x86_64",
            ExecutionMode::EngineRoot
        ));
        assert!(!claimed.matches(
            "rpm",
            "example",
            Some("2"),
            "x86_64",
            ExecutionMode::EngineRoot
        ));
        assert!(!claimed.matches(
            "rpm",
            "example",
            Some("1"),
            "x86_64",
            ExecutionMode::ProviderOwnsRoot
        ));
        // Omitting mode on the wire must not widen the claim.
        let wire = r#"{"format":"rpm","distro":"example"}"#;
        assert!(serde_json::from_str::<ClaimedEntry>(wire).is_err());
        // Stale-contract and differences evidence refuse on the
        // wire; unknown fields refuse instead of being ignored.
        let evidence = |verdict: &str, version: u32| {
            format!(
                r#"{{"corpus_run":"run-1","verdict":"{verdict}","packages":["hello"],"date":"2026-12-21","contract_version":{version},"format":"rpm","distro":"example","arches":["x86_64"],"mode":"engine-root"}}"#
            )
        };
        let entry = |evidence: String| {
            format!(
                r#"{{"format":"rpm","distro":"example","arches":["x86_64"],"mode":"engine-root","evidence":{evidence}}}"#
            )
        };
        // Waived differences round-trip when named, and
        // blank, duplicate, or credential-shaped values
        // refuse on construction and on the wire alike.
        let record = ClaimEvidenceRecord::new(
            "run-1",
            ClaimEvidenceVerdict::Clean,
            vec!["hello".into()],
            "2026-12-21",
            BuildRequest::CONTRACT_VERSION,
            "rpm",
            "example",
            None,
            vec!["x86_64".into()],
            ExecutionMode::EngineRoot,
        )
        .unwrap()
        .with_waived_differences(vec!["scheduler incarnation".into()])
        .unwrap();
        assert_eq!(record.arches(), ["x86_64"]);
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("waived_differences"), "{json}");
        assert_eq!(
            serde_json::from_str::<ClaimEvidenceRecord>(&json).unwrap(),
            record
        );
        for waived in [
            vec![" ".to_owned()],
            vec!["a".to_owned(), "a".to_owned()],
            vec!["https://user:secret@example.invalid/x".to_owned()],
            vec!["label:secret".to_owned()],
            vec!["x".repeat(129)],
        ] {
            assert!(
                record.clone().with_waived_differences(waived).is_err(),
                "waived difference must refuse"
            );
        }
        let current = BuildRequest::CONTRACT_VERSION;
        assert!(serde_json::from_str::<ClaimedEntry>(&entry(evidence("clean", current))).is_ok());
        assert!(
            serde_json::from_str::<ClaimedEntry>(&entry(evidence("clean", current + 1))).is_err()
        );
        assert!(
            serde_json::from_str::<ClaimedEntry>(&entry(evidence("differences", current))).is_err()
        );
        // A future date and a non-calendar date refuse with
        // distinct reasons.
        let dated = |date: &str| entry(evidence("clean", current).replace("2026-12-21", date));
        let future = serde_json::from_str::<ClaimedEntry>(&dated("2999-01-01")).unwrap_err();
        assert!(future.to_string().contains("in the future"), "{future}");
        // Year 1 is a real calendar date; year 0 is not.
        assert_eq!(calendar_date_refusal("0001-01-01"), None);
        assert_eq!(
            calendar_date_refusal("0000-01-01"),
            Some("evidence date is not a calendar date")
        );
        for date in [
            "2026-12-2",
            "2026/12-21",
            "2026-12/21",
            "2026-+1-21",
            "2026-00-21",
            "2026-12-00",
        ] {
            assert_eq!(
                calendar_date_refusal(date),
                Some("evidence date is not a calendar date"),
                "{date}"
            );
        }
        // One day of future slack, not two.
        let stamp = |days: i64| {
            let date = time::OffsetDateTime::now_utc().date() + time::Duration::days(days);
            format!(
                "{:04}-{:02}-{:02}",
                date.year(),
                u8::from(date.month()),
                date.day()
            )
        };
        assert_eq!(calendar_date_refusal(&stamp(1)), None);
        assert_eq!(
            calendar_date_refusal(&stamp(2)),
            Some("evidence date is in the future")
        );
        let invalid = serde_json::from_str::<ClaimedEntry>(&dated("2026-02-30")).unwrap_err();
        assert!(
            invalid.to_string().contains("not a calendar date"),
            "{invalid}"
        );
        // Evidence binds the exact tuple: every field mismatch
        // refuses on the wire.
        let clean = evidence("clean", current);
        for mutated in [
            clean.replace(r#""format":"rpm""#, r#""format":"deb""#),
            clean.replace(r#""distro":"example""#, r#""distro":"other""#),
            clean.replace(r#""arches":["x86_64"]"#, r#""arches":["aarch64"]"#),
            clean.replace(r#""mode":"engine-root""#, r#""mode":"provider-owns-root""#),
        ] {
            assert!(
                serde_json::from_str::<ClaimedEntry>(&entry(mutated)).is_err(),
                "accepted tuple mismatch"
            );
        }
        // Release mismatch: evidence without release on an
        // entry narrowed to a release, and the reverse.
        let released = entry(clean.clone()).replacen(r#""arches""#, r#""release":"1","arches""#, 1);
        assert!(serde_json::from_str::<ClaimedEntry>(&released).is_err());
        // Builder binding and post-evidence narrowing refuse
        // the same mismatches.
        assert!(claimed.clone().with_release("2").is_err());
        assert!(claimed.clone().with_arches(vec!["aarch64".into()]).is_err());
        let mismatched = ClaimEvidenceRecord::new(
            "run-1",
            ClaimEvidenceVerdict::Clean,
            vec!["hello".into()],
            "2026-12-21",
            current,
            "deb",
            "example",
            Some("1".into()),
            vec!["x86_64".into()],
            ExecutionMode::EngineRoot,
        )
        .unwrap();
        assert!(
            ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot)
                .unwrap()
                .with_release("1")
                .unwrap()
                .with_arches(vec!["x86_64".into()])
                .unwrap()
                .with_evidence(mismatched)
                .is_err()
        );
        let unknown_entry =
            entry(evidence("clean", current)).replacen("{", r#"{"surprise":true,"#, 1);
        assert!(serde_json::from_str::<ClaimedEntry>(&unknown_entry).is_err());
        let unknown_evidence = evidence("clean", current).replacen("{", r#"{"surprise":true,"#, 1);
        assert!(serde_json::from_str::<ClaimedEntry>(&entry(unknown_evidence)).is_err());
        // Evidence is required on the wire, and a record
        // validates intrinsically on deserialize.
        let no_evidence =
            r#"{"format":"rpm","distro":"example","arches":["x86_64"],"mode":"engine-root"}"#;
        assert!(serde_json::from_str::<ClaimedEntry>(no_evidence).is_err());
        let null_evidence = r#"{"format":"rpm","distro":"example","arches":["x86_64"],"mode":"engine-root","evidence":null}"#;
        assert!(serde_json::from_str::<ClaimedEntry>(null_evidence).is_err());
        assert!(serde_json::from_str::<ClaimEvidenceRecord>(&evidence("clean", current)).is_ok());
        assert!(
            serde_json::from_str::<ClaimEvidenceRecord>(&evidence("differences", current)).is_err()
        );
        assert!(
            serde_json::from_str::<ClaimEvidenceRecord>(&evidence("clean", current + 1)).is_err()
        );
        // Tuple fields validate intrinsically too: a record
        // naming a non-canonical distro or repeated arches is
        // not valid evidence standalone.
        let bad_tuple = evidence("clean", current)
            .replace(r#""distro":"example""#, r#""distro":"not canonical!!""#);
        assert!(serde_json::from_str::<ClaimEvidenceRecord>(&bad_tuple).is_err());
        let credential_url = evidence("clean", current).replace(
            r#""corpus_run":"run-1""#,
            r#""corpus_run":"https://user:secret@example.org/run/1""#,
        );
        assert!(serde_json::from_str::<ClaimEvidenceRecord>(&credential_url).is_err());
        for bad in [
            "https://@example.org/run/1",
            "https://example.org/run/1?token=secret",
            "//user:secret@example.org/run/1",
        ] {
            let wire = evidence("clean", current).replace(
                r#""corpus_run":"run-1""#,
                &format!(r#""corpus_run":"{bad}""#),
            );
            assert!(
                serde_json::from_str::<ClaimEvidenceRecord>(&wire).is_err(),
                "{bad}"
            );
        }
        let bad_package = evidence("clean", current).replace(
            r#""packages":["hello"]"#,
            r#""packages":["https://user:secret@example.org/pkg"]"#,
        );
        assert!(serde_json::from_str::<ClaimEvidenceRecord>(&bad_package).is_err());
        let dup_arches = evidence("clean", current)
            .replace(r#""arches":["x86_64"]"#, r#""arches":["x86_64","x86_64"]"#);
        assert!(serde_json::from_str::<ClaimEvidenceRecord>(&dup_arches).is_err());
        // Unknown fields refuse in the claimed containers too.
        assert!(
            serde_json::from_str::<ContractRange>(r#"{"min":1,"max":1,"surprise":true}"#).is_err()
        );
        assert!(serde_json::from_str::<BackendInfo>(r#"{"id":"rpm","surprise":true}"#).is_err());
        assert!(
            serde_json::from_str::<Info>(
                r#"{"engine_version":"0.1.0","contract_range":{"min":1,"max":1},"surprise":true}"#
            )
            .is_err()
        );
        // Arch order does not distinguish evidence binding.
        let permuted = entry(evidence("clean", current))
            .replace(
                r#""arches":["x86_64"],"mode":"engine-root","evidence""#,
                r#""arches":["x86_64","aarch64"],"mode":"engine-root","evidence""#,
            )
            .replace(
                r#""arches":["x86_64"],"mode":"engine-root"}"#,
                r#""arches":["aarch64","x86_64"],"mode":"engine-root"}"#,
            );
        assert!(serde_json::from_str::<ClaimedEntry>(&permuted).is_ok());
        // Unknown fields refuse in verdict-nested modelled types.
        assert!(
            serde_json::from_str::<ArtifactManifest>(
                r#"{"artifacts":[],"complete":false,"surprise":true}"#
            )
            .is_err()
        );
        assert!(serde_json::from_str::<MetricCounter>(r#"{"name":"x","surprise":true}"#).is_err());
        // Builder intermediates do not serialize to invalid wire.
        assert!(
            serde_json::to_string(
                &ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot).unwrap()
            )
            .is_err()
        );
        assert!(serde_json::to_string(&BackendInfo::new("rpm").unwrap()).is_err());
        // Info range must cover claimed evidence versions.
        let info_json = serde_json::to_string(&info).unwrap();
        let bad_range = info_json.replace(
            &format!(r#""contract_range":{{"min":{current},"max":{current}}}"#),
            &format!(
                r#""contract_range":{{"min":{},"max":{}}}"#,
                current + 1,
                current + 1
            ),
        );
        assert_ne!(bad_range, info_json);
        assert!(serde_json::from_str::<Info>(&bad_range).is_err());
        // An evidence-less entry refuses in BackendInfo.
        assert!(
            BackendInfo::new("rpm")
                .unwrap()
                .with_execution_modes(vec![ExecutionMode::EngineRoot])
                .unwrap()
                .with_claimed(vec![
                    ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot).unwrap()
                ])
                .is_err()
        );
    }

    #[test]
    fn backend_info_builders_validate_modes_and_claimed() {
        // Empty and duplicate modes refuse.
        assert!(
            BackendInfo::new("rpm")
                .unwrap()
                .with_execution_modes(Vec::new())
                .is_err()
        );
        assert!(
            BackendInfo::new("rpm")
                .unwrap()
                .with_execution_modes(vec![ExecutionMode::EngineRoot, ExecutionMode::EngineRoot])
                .is_err()
        );
        let entry = |format: &str, mode: ExecutionMode| {
            ClaimedEntry::new(format, "example", mode)
                .unwrap()
                .with_evidence(
                    ClaimEvidenceRecord::new(
                        "run-1",
                        ClaimEvidenceVerdict::Clean,
                        vec!["hello".into()],
                        "2026-12-21",
                        BuildRequest::CONTRACT_VERSION,
                        format,
                        "example",
                        None,
                        Vec::new(),
                        mode,
                    )
                    .unwrap(),
                )
                .unwrap()
        };
        // Claimed before modes, a foreign format, an undeclared
        // mode, and a repeated entry all refuse in the builder.
        assert!(
            BackendInfo::new("rpm")
                .unwrap()
                .with_claimed(vec![entry("rpm", ExecutionMode::EngineRoot)])
                .is_err()
        );
        let info = || {
            BackendInfo::new("rpm")
                .unwrap()
                .with_execution_modes(vec![ExecutionMode::EngineRoot])
                .unwrap()
        };
        assert!(
            info()
                .with_claimed(vec![entry("deb", ExecutionMode::EngineRoot)])
                .is_err()
        );
        assert!(
            info()
                .with_claimed(vec![entry("rpm", ExecutionMode::ProviderOwnsRoot)])
                .is_err()
        );
        assert!(
            info()
                .with_claimed(vec![
                    entry("rpm", ExecutionMode::EngineRoot),
                    entry("rpm", ExecutionMode::EngineRoot),
                ])
                .is_err()
        );
        // Arch order does not distinguish a repeated claim.
        let permuted = |arches: Vec<String>| {
            ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot)
                .unwrap()
                .with_arches(arches.clone())
                .unwrap()
                .with_evidence(
                    ClaimEvidenceRecord::new(
                        "run-1",
                        ClaimEvidenceVerdict::Clean,
                        vec!["hello".into()],
                        "2026-12-21",
                        BuildRequest::CONTRACT_VERSION,
                        "rpm",
                        "example",
                        None,
                        arches,
                        ExecutionMode::EngineRoot,
                    )
                    .unwrap(),
                )
                .unwrap()
        };
        assert!(
            info()
                .with_claimed(vec![
                    permuted(vec!["x86_64".into(), "aarch64".into()]),
                    permuted(vec!["aarch64".into(), "x86_64".into()]),
                ])
                .is_err()
        );
        // Narrowing modes below a claimed entry refuses too.
        assert!(
            info()
                .with_claimed(vec![entry("rpm", ExecutionMode::EngineRoot)])
                .unwrap()
                .with_execution_modes(vec![ExecutionMode::ProviderOwnsRoot])
                .is_err()
        );
    }

    #[test]
    fn verdict_stages_and_retry_hint_are_validated() {
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", "RPMS/demo.rpm")
                    .unwrap()
                    .with_size_bytes(1)
                    .with_sha256("a".repeat(64))
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        let all_succeeded: Vec<StageResult> = Stage::ALL
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, Duration::ZERO))
            .collect();
        // Success with no stages, a failed stage, or a duplicate
        // stage is refused.
        for stages in [
            Vec::new(),
            vec![
                StageResult::succeeded(Stage::Init, Duration::ZERO),
                StageResult::failed(Stage::Build, Duration::ZERO, Some(1), "boom").unwrap(),
                StageResult::succeeded(Stage::Artifacts, Duration::ZERO),
            ],
            vec![
                StageResult::succeeded(Stage::Init, Duration::ZERO),
                StageResult::succeeded(Stage::Init, Duration::ZERO),
                StageResult::succeeded(Stage::Build, Duration::ZERO),
                StageResult::succeeded(Stage::Artifacts, Duration::ZERO),
            ],
        ] {
            assert!(
                Verdict::success("0.1.0", None, manifest.clone(), stages, vec![], None).is_err()
            );
        }
        assert!(
            Verdict::success("0.1.0", None, manifest.clone(), all_succeeded, vec![], None).is_ok()
        );
        // A retry hint on a recipe or unsupported failure is refused;
        // engine and caller failures may carry one.
        for kind in [ErrorKind::Recipe, ErrorKind::Unsupported] {
            let failure = Verdict::failure(
                "0.1.0",
                None,
                Stage::Build,
                kind,
                "failed",
                ArtifactManifest::empty_incomplete(),
                vec![],
                vec![],
                None,
            )
            .unwrap();
            assert!(failure.with_retry(RetryHint::Retry).is_err());
        }
        let failure = Verdict::failure(
            "0.1.0",
            None,
            Stage::Build,
            ErrorKind::Engine,
            "failed",
            ArtifactManifest::empty_incomplete(),
            vec![],
            vec![],
            None,
        )
        .unwrap();
        assert!(failure.with_retry(RetryHint::Retry).is_ok());
        // Failure stages must name exactly the failed stage.
        assert!(
            Verdict::failure(
                "0.1.0",
                None,
                Stage::Build,
                ErrorKind::Recipe,
                "failed",
                ArtifactManifest::empty_incomplete(),
                vec![StageResult::succeeded(Stage::Build, Duration::ZERO)],
                vec![],
                None,
            )
            .is_err()
        );
        // The stable refusal is validated like every verdict.
        let refusal = Verdict::stable_refusal("not a token", ErrorKind::Engine, "");
        assert_eq!(refusal.engine_version(), "unknown");
        assert_eq!(refusal.diagnostic(), Some("build failed"));
        let reparsed: Verdict =
            serde_json::from_str(&serde_json::to_string(&refusal).unwrap()).unwrap();
        assert_eq!(reparsed, refusal);
    }

    #[test]
    fn root_layout_refuses_filesystem_root() {
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        assert!(RootLayout::new(root).is_err());
        let wire = serde_json::json!({ "root": root });
        assert!(serde_json::from_value::<RootLayout>(wire).is_err());
    }

    #[test]
    fn mutants_names_and_display_are_exact() {
        assert_eq!(ExecutionMode::EngineRoot.name(), "engine-root");
        assert_eq!(ExecutionMode::ProviderOwnsRoot.name(), "provider-owns-root");
        assert_eq!(ExecutionMode::DeclarationLess.name(), "declaration-less");
        assert_eq!(RootPreparation::Init.name(), "init");
        assert_eq!(RootPreparation::Clean.name(), "clean");
        assert_eq!(RootPreparation::Reuse.name(), "reuse");
        assert_eq!(RootPreparation::ReuseTopdir.name(), "reuse-topdir");
        assert_eq!(StagingMode::Copy.name(), "copy");
        assert_eq!(StagingMode::CopyAsIs.name(), "copy-as-is");
        assert_eq!(StagingMode::Link.name(), "link");
        assert_eq!(Outcome::Success.name(), "success");
        assert_eq!(Outcome::Failure.name(), "failure");
        assert_eq!(RetryHint::None.name(), "none");
        assert_eq!(RetryHint::Retry.name(), "retry");
        assert_eq!(RetryHint::RetryOtherHost.name(), "retry-other-host");
        assert_eq!(ErrorKindName::from(ErrorKind::Recipe).to_string(), "recipe");
        assert_eq!(
            ErrorKindName::try_from("future-kind".to_owned())
                .unwrap()
                .to_string(),
            "future-kind"
        );
        assert_eq!(StageName::from(Stage::Build).to_string(), "build");
    }

    #[test]
    fn mutants_serde_default_predicates() {
        assert!(is_false(&false));
        assert!(!is_false(&true));
        assert!(is_default_root_preparation(&RootPreparation::Init));
        assert!(!is_default_root_preparation(&RootPreparation::Clean));
        assert!(!is_default_root_preparation(&RootPreparation::Reuse));
        assert!(is_default_staging_mode(&StagingMode::Copy));
        assert!(!is_default_staging_mode(&StagingMode::CopyAsIs));
        assert!(!is_default_staging_mode(&StagingMode::Link));
        assert!(is_default_retry_hint(&RetryHint::None));
        assert!(!is_default_retry_hint(&RetryHint::Retry));
        assert!(!is_default_retry_hint(&RetryHint::RetryOtherHost));
        // Wire form: defaults are omitted, non-defaults are present.
        let plain = serde_json::to_value(request()).unwrap();
        assert!(plain.get("root_preparation").is_none(), "{plain}");
        assert!(plain.get("staging_mode").is_none(), "{plain}");
        let staged = request()
            .with_root_preparation(RootPreparation::Reuse)
            .with_staging_mode(StagingMode::Link);
        let wire = serde_json::to_value(&staged).unwrap();
        assert_eq!(wire["root_preparation"], "reuse");
        assert_eq!(wire["staging_mode"], "link");
        let dep = DependencyRef::new("compiler").unwrap();
        let wire = serde_json::to_value(&dep).unwrap();
        assert!(wire.get("installonly").is_none(), "{wire}");
        assert!(wire.get("sysroot").is_none(), "{wire}");
        let dep = dep.with_installonly(true).with_sysroot(true);
        let wire = serde_json::to_value(&dep).unwrap();
        assert_eq!(wire["installonly"], true);
        assert_eq!(wire["sysroot"], true);
    }

    #[test]
    fn mutants_root_path_and_multiline_validation() {
        assert!(validate_root_path(&test_root()).is_ok());
        assert!(validate_root_path(Path::new("relative/root")).is_err());
        let filesystem_root = test_root().ancestors().last().unwrap().to_owned();
        assert!(validate_root_path(&filesystem_root).is_err());
        // Current-dir segment only: components() drops it, so the
        // raw-spelling check is the one that refuses.
        let separator = std::path::MAIN_SEPARATOR;
        let current = PathBuf::from(format!(
            "{}{separator}.{separator}root",
            test_root().parent().unwrap().display()
        ));
        assert!(validate_root_path(&current).is_err(), "{current:?}");
        // Parent-dir component only, no current-dir segment.
        let parent = PathBuf::from(format!(
            "{}{separator}..{separator}root",
            test_root().parent().unwrap().display()
        ));
        assert!(validate_root_path(&parent).is_err(), "{parent:?}");
        assert!(validate_multiline("changelog", "line one\n\tline two").is_ok());
        assert!(validate_multiline("changelog", "").is_err());
        assert!(validate_multiline("changelog", "  \n ").is_err());
        assert!(validate_multiline("changelog", "carriage\rreturn").is_err());
        assert!(validate_multiline("changelog", "bell\u{7}").is_err());
        // The changelog builder routes through the same check.
        assert!(request().with_changelog("ok\ntext").is_ok());
        assert!(request().with_changelog("bad\u{7}text").is_err());
    }

    #[test]
    fn mutants_contract_epoch_colon_and_single_component_root() {
        // Epoch colon in a rich declaration: between digits only.
        assert!(validate_declaration_name("name", "(gcc >= 1:2.0)").is_ok());
        assert!(validate_declaration_name("name", "(gcc >= 1:secret)").is_err());
        assert!(validate_declaration_name("name", "(gcc >= :2)").is_err());
        assert!(validate_declaration_name("name", "(gcc >= 1:)").is_err());
        // A single normal component under the root is a valid root;
        // the filesystem root itself (no normal component) refuses.
        let single = test_root().parent().unwrap().to_owned();
        assert!(validate_root_path(&single).is_ok(), "{single:?}");
        let filesystem_root = test_root().ancestors().last().unwrap().to_owned();
        assert!(validate_root_path(&filesystem_root).is_err());
    }

    #[test]
    fn mutants_contract_range_and_build_user_getters() {
        let range = ContractRange::new(2, 5).unwrap();
        assert_eq!(range.min(), 2);
        assert_eq!(range.max(), 5);
        assert!(range.contains(2));
        assert!(range.contains(5));
        assert!(!range.contains(1));
        assert!(!range.contains(6));
        let user = BuildUserRef::new(1000, 1001).unwrap();
        assert_eq!(user.uid(), 1000);
        assert_eq!(user.gid(), 1001);
    }

    #[test]
    fn mutants_declared_url_validation_edges() {
        for valid in [
            "http://example.org/input.txt",
            "https://example.org/input.txt",
            "ftp://example.org/input.txt",
            "https://example.org/a%20b",
            "https://example.org/%2f",
            "https://example.org/a%20b%2Fc",
        ] {
            assert!(validate_declared_url(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "https://example.org/a b",
            "https://example.org/a\tb",
            "https://example.org/a\u{7}b",
            "https://example.org/%",
            "https://example.org/%2",
            "https://example.org/%zz",
            "https://example.org/%2z",
            "https://example.org/%z2",
            // A valid triplet must not skip validation of the next %.
            "https://example.org/%20%zz",
            "file:///etc/passwd",
            "example.org/input.txt",
            "https://user@example.org/input.txt",
            "https://user:secret@example.org/input.txt",
            "https://:secret@example.org/input.txt",
            "https://@example.org/input.txt",
            // Without `//` the raw authority is empty, so only
            // the parsed username / password clauses can refuse.
            "https:user@example.org/input.txt",
            "https::secret@example.org/input.txt",
        ] {
            assert!(validate_declared_url(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn container_annotation_judged_whole() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let annotation = ContainerAnnotation::new(
            vec![AnnotationRepo::new("https://example.invalid/anno/", Some(42)).unwrap()],
            Some("registry.example.invalid/base:1.2".into()),
            Some(digest.clone()),
            None,
        )
        .unwrap();
        assert!(annotation.has_registry_fields());
        // Repositories alone carry no registry fields; each
        // registry field on its own counts.
        let repos_only = ContainerAnnotation::new(
            vec![AnnotationRepo::new("https://example.invalid/anno/", None).unwrap()],
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!repos_only.has_registry_fields());
        for single in [
            ContainerAnnotation::new(
                vec![],
                Some("registry.example.invalid/base:1.2".into()),
                None,
                None,
            ),
            ContainerAnnotation::new(vec![], None, Some(digest.clone()), None),
            ContainerAnnotation::new(vec![], None, None, Some(digest.clone())),
        ] {
            assert!(single.unwrap().has_registry_fields());
        }
        assert_eq!(annotation.repos()[0].url(), "https://example.invalid/anno/");
        assert_eq!(annotation.repos()[0].priority(), Some(42));
        let metadata = BuildMetadata::default().with_container_annotation(annotation);
        assert!(metadata.container_annotation().is_some());
        // Empty annotation, credential repo URL, bad
        // digest, and whitespace refname all refuse at
        // construction and on the wire instead of being
        // dropped silently as stock drops a malformed
        // annotation file.
        assert!(ContainerAnnotation::new(vec![], None, None, None).is_err());
        assert!(AnnotationRepo::new("https://user:secret@example.invalid/", None).is_err());
        assert!(AnnotationRepo::new("ftp://example.invalid/", None).is_err());
        // A query or fragment would render verbatim into
        // the published sidecar, token and all.
        assert!(AnnotationRepo::new("https://example.invalid/repo/?token=secret", None).is_err());
        assert!(AnnotationRepo::new("https://example.invalid/repo/#fragment", None).is_err());
        assert!(ContainerAnnotation::new(vec![], None, Some("sha256:abc".into()), None).is_err());
        assert!(ContainerAnnotation::new(vec![], Some("bad ref".into()), None, None).is_err());
        for bad in [
            "https://user:secret@registry.example/base:1",
            "@",
            ":",
            "/",
            "a;b|c&d<e>f#g?h=i",
            "..",
            "base@sha256:abc",
            "Registry.Example/Base:1",
            "registry.example/base:",
            "registry.example/base:.1",
            "registry.example/base:-1",
            "registry.example:port/base",
            "registry.example:0/base",
            "registry.example:65536/base",
            "registry.example:99999/base",
            "my___image",
            "my..image",
            "my.-image",
            "[::1]",
            "[::1]:0/base",
            "[not-an-ip]/base",
            "registry.example/base:1/more",
            "[::1]/base:1/more",
            // A trailing separator refuses, not panics.
            "registry.example/a-",
        ] {
            assert!(
                ContainerAnnotation::new(vec![], Some(bad.into()), None, None).is_err(),
                "{bad}"
            );
        }
        for good in [
            "registry.example.invalid/base:1.2",
            "registry.example.invalid:5000/base",
            "base",
            "example/base@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "my__image",
            "my---image",
            "registry.example.invalid/my__image:1",
            "registry.example.invalid/base:_1",
            "[::1]:5000/base",
            "[2001:db8::1]/base:1.2",
            // A lone component's colon is a tag, not a port.
            "base:latest",
        ] {
            assert!(
                ContainerAnnotation::new(vec![], Some(good.into()), None, None).is_ok(),
                "{good}"
            );
        }
        // Past 512 bytes refuses even when every
        // component is itself within bounds.
        let long = format!("{}/{}/base", "a".repeat(255), "b".repeat(255));
        assert!(ContainerAnnotation::new(vec![], Some(long), None, None).is_err());
        assert!(ContainerAnnotation::new(vec![], Some("a".repeat(255)), None, None).is_ok());
        assert!(ContainerAnnotation::new(vec![], Some("a".repeat(256)), None, None).is_err());
        assert!(AnnotationRepo::new("HTTPS://example.invalid/", None).is_err());
        let wire = serde_json::json!({
            "container_annotation": {
                "repos": [{"url": "https://example.invalid/anno/", "priority": 42}],
                "registry_refname": "registry.example.invalid/base:1.2",
                "registry_digest": digest,
            },
        });
        let parsed: BuildMetadata = serde_json::from_value(wire).unwrap();
        let parsed = parsed.container_annotation().unwrap();
        assert_eq!(parsed.repos().len(), 1);
        assert_eq!(
            parsed.registry_refname(),
            Some("registry.example.invalid/base:1.2")
        );
        for bad in [
            serde_json::json!({"container_annotation": {}}),
            serde_json::json!({"container_annotation": {"repos": [{"url": "https://example.invalid/", "x": 1}]}}),
            serde_json::json!({"container_annotation": {"registry_digest": "sha256:abc"}}),
            serde_json::json!({"container_annotation": {"repos": [{"url": "https://example.invalid/?token=secret"}]}}),
        ] {
            assert!(serde_json::from_value::<BuildMetadata>(bad).is_err());
        }
    }

    #[test]
    fn mutants_build_metadata_builders_and_getters() {
        let empty = BuildMetadata::default();
        assert!(empty.is_empty());
        assert_eq!(empty.package(), None);
        assert_eq!(empty.disturl(), None);
        assert_eq!(empty.incarnation(), None);
        assert_eq!(empty.buildtime(), None);
        assert_eq!(empty.vcs(), None);
        assert_eq!(empty.host_arch(), None);
        let metadata = BuildMetadata::default()
            .with_package("pkg-name")
            .unwrap()
            .with_disturl("https://example.org/dist")
            .unwrap()
            .with_incarnation(7)
            .with_buildtime(1_700_000_000)
            .with_vcs("abc123")
            .unwrap()
            .with_host_arch("aarch64")
            .unwrap();
        assert!(!metadata.is_empty());
        assert_eq!(metadata.package(), Some("pkg-name"));
        assert_eq!(metadata.disturl(), Some("https://example.org/dist"));
        assert_eq!(metadata.incarnation(), Some(7));
        assert_eq!(metadata.buildtime(), Some(1_700_000_000));
        assert_eq!(metadata.vcs(), Some("abc123"));
        assert_eq!(metadata.host_arch(), Some("aarch64"));
        assert!(BuildMetadata::default().with_package("").is_err());
        assert!(
            BuildMetadata::default()
                .with_disturl("https://user@example.org/")
                .is_err()
        );
        assert!(BuildMetadata::default().with_vcs("").is_err());
        assert!(BuildMetadata::default().with_host_arch("").is_err());
        let wire = serde_json::json!({
            "package": "wire-pkg",
            "disturl": "https://example.org/wire",
            "incarnation": 3,
            "buildtime": 42,
            "vcs": "def456",
            "host_arch": "x86_64",
        });
        let parsed: BuildMetadata = serde_json::from_value(wire).unwrap();
        assert_eq!(parsed.package(), Some("wire-pkg"));
        assert_eq!(parsed.disturl(), Some("https://example.org/wire"));
        assert_eq!(parsed.incarnation(), Some(3));
        assert_eq!(parsed.buildtime(), Some(42));
        assert_eq!(parsed.vcs(), Some("def456"));
        assert_eq!(parsed.host_arch(), Some("x86_64"));
        assert!(
            serde_json::from_value::<BuildMetadata>(serde_json::json!({"package": ""})).is_err()
        );
    }

    #[test]
    fn mutants_stage_result_and_dependency_getters() {
        let failed =
            StageResult::failed(Stage::Build, Duration::from_millis(9), Some(7), "boom").unwrap();
        assert_eq!(failed.exit_code(), Some(7));
        assert_eq!(
            StageResult::succeeded(Stage::Build, Duration::ZERO).exit_code(),
            None
        );
        assert_eq!(
            StageResult::skipped(Stage::Build, "not run")
                .unwrap()
                .exit_code(),
            None
        );
        let dep = DependencyRef::new("compiler").unwrap();
        assert_eq!(dep.constraint(), None);
        assert_eq!(dep.hdrmd5(), None);
        assert_eq!(dep.origin(), None);
        assert!(!dep.is_installonly());
        assert!(!dep.is_sysroot());
        let dep = dep
            .with_constraint(">= 2.0")
            .unwrap()
            .with_hdrmd5("0123456789abcdef0123456789abcdef")
            .unwrap()
            .with_origin("solver")
            .unwrap()
            .with_installonly(true)
            .with_sysroot(true);
        assert_eq!(dep.constraint(), Some(">= 2.0"));
        assert_eq!(dep.hdrmd5(), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(dep.origin(), Some("solver"));
        assert!(dep.is_installonly());
        assert!(dep.is_sysroot());
    }

    #[test]
    fn mutants_dep_set_iteration_and_contains() {
        let first = DependencyRef::new("first").unwrap();
        let second = DependencyRef::new("second").unwrap().with_preinstall(true);
        let absent = DependencyRef::new("absent").unwrap();
        let mut deps = DepSet::new();
        assert!(deps.insert(first.clone()));
        assert!(deps.insert(second.clone()));
        assert!(deps.contains(&first));
        assert!(deps.contains(&second));
        assert!(!deps.contains(&absent));
        assert!(!DepSet::new().contains(&first));
        let names: Vec<&str> = (&deps).into_iter().map(DependencyRef::name).collect();
        assert_eq!(names, ["first", "second"]);
        let empty_deps = DepSet::new();
        let empty: Vec<&DependencyRef> = (&empty_deps).into_iter().collect();
        assert!(empty.is_empty());
    }

    #[test]
    fn mutants_artifact_size_and_manifest_completeness() {
        let artifact = ArtifactRef::new("rpm", "RPMS/pkg.rpm").unwrap();
        assert_eq!(artifact.size_bytes(), None);
        assert_eq!(artifact.clone().with_size_bytes(42).size_bytes(), Some(42));
        let digest = "a".repeat(64);
        let sized_only = artifact.clone().with_size_bytes(42);
        let digest_only = artifact.clone().with_sha256(&digest).unwrap();
        let complete = artifact
            .clone()
            .with_size_bytes(42)
            .with_sha256(&digest)
            .unwrap();
        // Complete requires size and digest on every artifact.
        assert!(ArtifactManifest::new(vec![sized_only], true).is_err());
        assert!(ArtifactManifest::new(vec![digest_only], true).is_err());
        assert!(ArtifactManifest::new(vec![artifact], true).is_err());
        assert!(ArtifactManifest::new(vec![complete], true).is_ok());
        assert!(
            ArtifactManifest::new(
                vec![ArtifactRef::new("rpm", "RPMS/pkg.rpm").unwrap()],
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn mutants_request_getters_exact() {
        let plain = BuildRequest::new(
            None,
            "pkg.example",
            "sources",
            "x86_64",
            legacy_distro(),
            layout(),
        )
        .unwrap();
        assert_eq!(plain.backend(), None);
        assert_eq!(plain.jobs(), None);
        assert_eq!(plain.timeout_secs(), None);
        assert_eq!(plain.staging_mode(), StagingMode::Copy);
        let request = request().with_staging_mode(StagingMode::CopyAsIs);
        assert_eq!(request.contract_version(), BuildRequest::CONTRACT_VERSION);
        assert_eq!(request.backend(), Some("example"));
        assert_eq!(request.jobs(), NonZeroU32::new(4));
        assert_eq!(request.timeout_secs(), NonZeroU64::new(3600));
        assert_eq!(request.staging_mode(), StagingMode::CopyAsIs);
    }

    #[test]
    fn mutants_metric_counter_getters() {
        let counter = MetricCounter::new("stage.build", 3, 100, 40).unwrap();
        assert_eq!(counter.name(), "stage.build");
        assert_eq!(counter.count(), 3);
        assert_eq!(counter.total_ms(), 100);
        assert_eq!(counter.max_ms(), 40);
    }

    fn mutants_verdict(outcome: Outcome) -> Verdict {
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", "RPMS/pkg.rpm")
                    .unwrap()
                    .with_size_bytes(1)
                    .with_sha256("b".repeat(64))
                    .unwrap(),
            ],
            outcome == Outcome::Success,
        )
        .unwrap();
        Verdict {
            contract_version: BuildRequest::CONTRACT_VERSION,
            supported_contract_versions: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
            engine_version: "1.0".into(),
            backend: Some("example".into()),
            outcome,
            unchanged: false,
            retry: RetryHint::None,
            stage: if outcome == Outcome::Success {
                Stage::Artifacts.into()
            } else {
                Stage::Build.into()
            },
            error_kind: (outcome == Outcome::Failure).then(|| ErrorKind::Recipe.into()),
            diagnostic: (outcome == Outcome::Failure).then(|| "boom".to_owned()),
            manifest,
            stages: Vec::new(),
            counters: Vec::new(),
            log_path: Some(PathBuf::from("build.log")),
        }
    }

    #[test]
    fn mutants_verdict_validation_and_getters() {
        let success = mutants_verdict(Outcome::Success);
        assert_eq!(success.contract_version(), BuildRequest::CONTRACT_VERSION);
        assert!(success.is_success());
        assert_eq!(success.log_path(), Some(Path::new("build.log")));
        let failure = mutants_verdict(Outcome::Failure);
        assert!(!failure.is_success());
        assert_eq!(failure.log_path(), Some(Path::new("build.log")));
        let mut no_log = mutants_verdict(Outcome::Failure);
        no_log.log_path = None;
        assert_eq!(no_log.log_path(), None);
        // Success carries neither error kind nor diagnostic; each
        // one alone refuses.
        let mut verdict = mutants_verdict(Outcome::Success);
        verdict.stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, Duration::ZERO))
            .collect();
        assert!(verdict.validate().is_ok());
        let mut with_kind = verdict.clone();
        with_kind.error_kind = Some(ErrorKind::Recipe.into());
        assert!(with_kind.validate().is_err());
        let mut with_diagnostic = verdict.clone();
        with_diagnostic.diagnostic = Some("boom".into());
        assert!(with_diagnostic.validate().is_err());
        // Required stages must each record success: artifacts
        // skipped refuses even though init and build succeeded.
        let mut skipped_final = verdict.clone();
        skipped_final.stages[2] = StageResult::skipped(Stage::Artifacts, "not run").unwrap();
        assert!(skipped_final.validate().is_err());
        let mut skipped_build = verdict;
        skipped_build.stages[1] = StageResult::skipped(Stage::Build, "not run").unwrap();
        assert!(skipped_build.validate().is_err());
        // A newer engine's verdict stays readable: contract
        // version 2 inside a supported range containing it is
        // preserved, not read back as version 1.
        let wire = serde_json::json!({
            "contract_version": 2,
            "supported_contract_versions": {"min": 1, "max": 2},
            "engine_version": "9.9.9",
            "outcome": "failure",
            "stage": "signing",
            "error_kind": "quota-exceeded",
            "diagnostic": "quota",
        });
        let verdict: Verdict = serde_json::from_value(wire).unwrap();
        assert_eq!(verdict.contract_version(), 2);
        assert_eq!(verdict.supported_contract_versions().min(), 1);
        assert_eq!(verdict.supported_contract_versions().max(), 2);
    }

    #[test]
    fn mutants_stable_refusal_sanitizes_exactly() {
        let verdict = Verdict::stable_refusal(
            "1.0",
            ErrorKind::InvalidRequest,
            "bad\u{7}text\tkept\nsecond line",
        );
        assert_eq!(verdict.diagnostic(), Some("bad text\tkept\nsecond line"));
        assert_eq!(verdict.engine_version(), "1.0");
        let verdict = Verdict::stable_refusal("not a token", ErrorKind::Engine, "  ");
        assert_eq!(verdict.engine_version(), "unknown");
        assert_eq!(verdict.diagnostic(), Some("build failed"));
    }

    #[test]
    fn mutants_claimed_entry_and_backend_info_getters() {
        let entry = ClaimedEntry::new("rpm", "openSUSE:Leap", ExecutionMode::EngineRoot).unwrap();
        assert_eq!(entry.distro(), "openSUSE:Leap");
        assert_eq!(entry.release(), None);
        assert!(entry.arches().is_empty());
        let entry = entry
            .with_release("16.0")
            .unwrap()
            .with_arches(vec!["x86_64".into(), "aarch64".into()])
            .unwrap();
        assert_eq!(entry.release(), Some("16.0"));
        assert_eq!(entry.arches(), ["x86_64", "aarch64"]);
        for arch in ["X86_64", "any", "all", "noarch"] {
            assert!(
                ClaimedEntry::new("rpm", "openSUSE:Leap", ExecutionMode::EngineRoot)
                    .unwrap()
                    .with_arches(vec![arch.into()])
                    .is_err(),
                "{arch}"
            );
        }
        let entry = entry
            .with_evidence(
                ClaimEvidenceRecord::new(
                    "run-1",
                    ClaimEvidenceVerdict::Clean,
                    vec!["hello".into()],
                    "2026-12-21",
                    BuildRequest::CONTRACT_VERSION,
                    "rpm",
                    "openSUSE:Leap",
                    Some("16.0".into()),
                    vec!["x86_64".into(), "aarch64".into()],
                    ExecutionMode::EngineRoot,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(entry.evidence().is_some());
        let info = BackendInfo::new("rpm")
            .unwrap()
            .with_capabilities(vec!["sccache".into(), "baselibs".into()])
            .unwrap()
            .with_execution_modes(vec![
                ExecutionMode::EngineRoot,
                ExecutionMode::DeclarationLess,
            ])
            .unwrap()
            .with_claimed(vec![entry])
            .unwrap();
        assert_eq!(info.id(), "rpm");
        assert_eq!(info.capabilities(), ["sccache", "baselibs"]);
        assert_eq!(
            info.execution_modes(),
            [ExecutionMode::EngineRoot, ExecutionMode::DeclarationLess]
        );
        assert_eq!(info.claimed().len(), 1);
    }

    #[test]
    fn evidence_packages_may_name_a_multibuild_flavor() {
        let record = |packages: Vec<String>| {
            ClaimEvidenceRecord::new(
                "run-1",
                ClaimEvidenceVerdict::Clean,
                packages,
                "2026-12-23",
                BuildRequest::CONTRACT_VERSION,
                "rpm",
                "openSUSE:Factory",
                None,
                vec!["x86_64".into()],
                ExecutionMode::EngineRoot,
            )
        };
        assert!(record(vec!["demo:extra".into()]).is_ok());
        assert!(record(vec!["demo:extra:more".into()]).is_err());
        assert!(record(vec!["demo:".into()]).is_err());
        assert!(record(vec![":extra".into()]).is_err());
    }

    #[test]
    fn sbom_config_judges_dist_and_configdir_shapes() {
        // Stock --dist is a bare config name resolved
        // under --configdir, or an absolute buildconfig
        // file path (BUILD_DIST); --configdir is an
        // absolute directory. Every other shape refuses
        // instead of reaching generate_sbom guessed.
        let bare = SbomConfig::new("tumbleweed", "/usr/lib/build/configs").unwrap();
        assert_eq!(bare.dist(), "tumbleweed");
        assert_eq!(bare.configdir(), Path::new("/usr/lib/build/configs"));
        assert!(SbomConfig::new("leap-16.0", "/usr/lib/build/configs").is_ok());
        // Stock accepts a trailing slash; it normalizes.
        let slashed = SbomConfig::new(
            "/etc/build/configs/tumbleweed.conf/",
            "/usr/lib/build/configs/",
        )
        .unwrap();
        assert_eq!(slashed.dist(), "/etc/build/configs/tumbleweed.conf");
        assert_eq!(slashed.configdir(), Path::new("/usr/lib/build/configs"));
        assert!(
            SbomConfig::new(
                "/etc/build/configs/tumbleweed.conf",
                "/usr/lib/build/configs"
            )
            .is_ok()
        );
        for dist in [
            "",
            ".",
            "..",
            ".build",
            "-tumbleweed",
            "openSUSE:Factory",
            "configs/tumbleweed.conf",
            "../tumbleweed",
            "tumble weed",
            "tumbleweed\n",
            "/",
            "/usr/../etc/tumbleweed.conf",
        ] {
            assert!(
                SbomConfig::new(dist, "/usr/lib/build/configs").is_err(),
                "dist {dist:?} must refuse"
            );
        }
        for configdir in [
            "",
            "configs",
            ".",
            "/",
            "/usr/../etc",
            "/usr/lib/build\nconfigs",
        ] {
            assert!(
                SbomConfig::new("tumbleweed", configdir).is_err(),
                "configdir {configdir:?} must refuse"
            );
        }
        // The request field round-trips and defaults absent.
        assert_eq!(request().sbom(), None);
        let request = request().with_sbom(bare.clone());
        assert_eq!(request.sbom(), Some(&bare));
        let json = serde_json::to_string(&request).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["sbom"]["dist"], "tumbleweed");
        assert_eq!(
            serde_json::from_str::<BuildRequest>(&json).unwrap(),
            request
        );
        // A malformed shape on the wire refuses the same way.
        let mut value = value;
        value["sbom"]["configdir"] = serde_json::json!("relative/configs");
        assert!(serde_json::from_value::<BuildRequest>(value).is_err());
    }

    #[test]
    fn declaration_constraint_length_bound_is_exact() {
        // The bound is inclusive: a constraint at the limit
        // passes, one byte past it refuses.
        assert!(validate_declaration_constraint(&"a".repeat(8192)).is_ok());
        assert!(validate_declaration_constraint(&"a".repeat(8193)).is_err());
    }

    #[test]
    fn evidence_record_getters_and_waived_bound_are_exact() {
        let record = ClaimEvidenceRecord::new(
            "run-1",
            ClaimEvidenceVerdict::Clean,
            vec!["hello".into()],
            "2026-12-21",
            BuildRequest::CONTRACT_VERSION,
            "rpm",
            "example",
            None,
            Vec::new(),
            ExecutionMode::ProviderOwnsRoot,
        )
        .unwrap();
        assert_eq!(record.date(), "2026-12-21");
        assert_eq!(record.mode(), ExecutionMode::ProviderOwnsRoot);
        // The waived-difference count bound is inclusive.
        let waived = |count: usize| {
            (0..count)
                .map(|index| format!("waived-{index}"))
                .collect::<Vec<_>>()
        };
        assert!(record.clone().with_waived_differences(waived(16)).is_ok());
        assert!(record.with_waived_differences(waived(17)).is_err());
    }

    #[test]
    fn backend_info_serialize_struct_len_matches_fields() {
        // The declared struct length counts exactly the
        // fields written: id and execution_modes always,
        // capabilities and claimed only when non-empty.
        // Formats that frame by length rely on the count
        // matching, so pin it with a recording serializer
        // instead of JSON, which ignores the hint.
        let modes_only = BackendInfo::new("rpm")
            .unwrap()
            .with_execution_modes(vec![ExecutionMode::EngineRoot])
            .unwrap();
        assert_eq!(modes_only.serialize(StructLen).unwrap(), (2, 2));
        let with_capabilities = modes_only
            .clone()
            .with_capabilities(vec!["sccache".into()])
            .unwrap();
        assert_eq!(with_capabilities.serialize(StructLen).unwrap(), (3, 3));
        let entry = ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot)
            .unwrap()
            .with_evidence(
                ClaimEvidenceRecord::new(
                    "run-1",
                    ClaimEvidenceVerdict::Clean,
                    vec!["hello".into()],
                    "2026-12-21",
                    BuildRequest::CONTRACT_VERSION,
                    "rpm",
                    "example",
                    None,
                    Vec::new(),
                    ExecutionMode::EngineRoot,
                )
                .unwrap(),
            )
            .unwrap();
        let with_claimed = with_capabilities.with_claimed(vec![entry]).unwrap();
        assert_eq!(with_claimed.serialize(StructLen).unwrap(), (4, 4));
    }

    #[test]
    fn evidence_and_annotation_getters_and_serialize_len_are_exact() {
        // The supported range is a single version today, so
        // the getter must return the stored field, not the
        // literal: a version bump must not silently lie.
        let mut request = request();
        request.contract_version = 7;
        assert_eq!(request.contract_version(), 7);

        let digest = format!("sha256:{}", "b".repeat(64));
        let fatdigest = format!("sha256:{}", "c".repeat(64));
        let annotation = ContainerAnnotation::new(
            Vec::new(),
            Some("registry.example.invalid/base:1.2".into()),
            Some(digest.clone()),
            Some(fatdigest.clone()),
        )
        .unwrap();
        assert_eq!(annotation.registry_digest(), Some(digest.as_str()));
        assert_eq!(annotation.registry_fatdigest(), Some(fatdigest.as_str()));

        let record = ClaimEvidenceRecord::new(
            "run-1",
            ClaimEvidenceVerdict::Clean,
            vec!["hello".into()],
            "2026-12-21",
            BuildRequest::CONTRACT_VERSION,
            "rpm",
            "example",
            Some("16.0".into()),
            vec!["x86_64".into()],
            ExecutionMode::EngineRoot,
        )
        .unwrap()
        .with_waived_differences(vec!["scheduler incarnation".into()])
        .unwrap();
        // Same stored-field pin for the evidence getter.
        let mut versioned = record.clone();
        versioned.contract_version = 7;
        assert_eq!(versioned.contract_version(), 7);
        assert_eq!(record.format(), "rpm");
        assert_eq!(record.distro(), "example");
        assert_eq!(
            record.waived_differences(),
            ["scheduler incarnation".to_string()].as_slice()
        );
        // Declared struct length counts the eight always
        // fields plus release, arches, and waived
        // differences when present; JSON ignores the hint,
        // so pin it with the recording serializer.
        assert_eq!(record.serialize(StructLen).unwrap(), (11, 11));
        let bare = ClaimEvidenceRecord::new(
            "run-1",
            ClaimEvidenceVerdict::Clean,
            vec!["hello".into()],
            "2026-12-21",
            BuildRequest::CONTRACT_VERSION,
            "rpm",
            "example",
            None,
            Vec::new(),
            ExecutionMode::EngineRoot,
        )
        .unwrap()
        .with_waived_differences(vec!["scheduler incarnation".into()])
        .unwrap();
        assert_eq!(bare.serialize(StructLen).unwrap(), (9, 9));

        // Claimed-entry declared length counts format,
        // distro, mode, and evidence always, plus release
        // and arches only when present.
        let claimed = |release: Option<&str>, arches: Vec<String>| {
            let mut entry = ClaimedEntry::new("rpm", "example", ExecutionMode::EngineRoot).unwrap();
            if let Some(release) = release {
                entry = entry.with_release(release).unwrap();
            }
            entry
                .with_arches(arches.clone())
                .unwrap()
                .with_evidence(
                    ClaimEvidenceRecord::new(
                        "run-1",
                        ClaimEvidenceVerdict::Clean,
                        vec!["hello".into()],
                        "2026-12-21",
                        BuildRequest::CONTRACT_VERSION,
                        "rpm",
                        "example",
                        release.map(str::to_owned),
                        arches,
                        ExecutionMode::EngineRoot,
                    )
                    .unwrap(),
                )
                .unwrap()
        };
        assert_eq!(
            claimed(None, Vec::new()).serialize(StructLen).unwrap(),
            (4, 4)
        );
        assert_eq!(
            claimed(Some("16.0"), Vec::new())
                .serialize(StructLen)
                .unwrap(),
            (5, 5)
        );
        assert_eq!(
            claimed(None, vec!["x86_64".into()])
                .serialize(StructLen)
                .unwrap(),
            (5, 5)
        );
        assert_eq!(
            claimed(Some("16.0"), vec!["x86_64".into()])
                .serialize(StructLen)
                .unwrap(),
            (6, 6)
        );

        // Zero and past the 2100 ceiling refuse on their
        // own; the ceiling itself is a plausible epoch.
        assert!(request.clone().with_source_date_epoch(0).is_err());
        assert!(
            request
                .clone()
                .with_source_date_epoch(4_102_444_801)
                .is_err()
        );
        assert!(
            request
                .clone()
                .with_source_date_epoch(4_102_444_800)
                .is_ok()
        );
    }

    #[test]
    fn mutants_info_validation_refuses() {
        assert!(Info::new("not a token", Vec::new()).is_err());
        let backend = || {
            BackendInfo::new("rpm")
                .unwrap()
                .with_execution_modes(vec![ExecutionMode::EngineRoot])
                .unwrap()
        };
        assert!(Info::new("1.0", vec![backend(), backend()]).is_err());
        // A backend declaring no execution mode refuses.
        let modeless = BackendInfo::new("rpm").unwrap();
        assert!(Info::new("1.0", vec![modeless]).is_err());
        let info = Info::new("1.0", vec![backend()]).unwrap();
        assert_eq!(info.engine_version(), "1.0");
        assert_eq!(info.backends().len(), 1);
    }

    #[test]
    fn mutants_contract_shard8_pins() {
        // render_buildenv renders every set stamp in stock
        // order, shell-quoting string values; unset stamps
        // render nothing, and an explicit incarnation 0 is
        // recorded rather than dropped.
        let metadata = BuildMetadata::default()
            .with_incarnation(0)
            .with_disturl("https://example.org/dist")
            .unwrap()
            .with_buildtime(1_700_000_000);
        assert_eq!(
            render_buildenv(&metadata, Some("1'2")),
            "BUILD_INCARNATION=0\nBUILD_DISTURL='https://example.org/dist'\nBUILD_RELEASE='1'\\''2'\nBUILD_BUILDTIME=1700000000\n"
        );
        assert_eq!(render_buildenv(&BuildMetadata::default(), None), "");
        assert_eq!(
            render_buildenv(&BuildMetadata::default(), Some("16.0")),
            "BUILD_RELEASE='16.0'\n"
        );
        // Evidence getters return the stored corpus run and
        // release, narrowed and unnarrowed alike.
        let record = |release: Option<String>| {
            ClaimEvidenceRecord::new(
                "run-8",
                ClaimEvidenceVerdict::Clean,
                vec!["hello".into()],
                "2026-12-21",
                BuildRequest::CONTRACT_VERSION,
                "rpm",
                "example",
                release,
                vec!["x86_64".into()],
                ExecutionMode::EngineRoot,
            )
            .unwrap()
        };
        assert_eq!(record(Some("16.0".into())).corpus_run(), "run-8");
        assert_eq!(record(Some("16.0".into())).release(), Some("16.0"));
        assert_eq!(record(None).release(), None);
        // A single underscore separates alnum runs; it does
        // not swallow the following character, and a
        // trailing single underscore refuses.
        for good in ["a_b", "a__b", "registry.example.invalid/a_b:1"] {
            assert!(
                ContainerAnnotation::new(vec![], Some(good.into()), None, None).is_ok(),
                "{good}"
            );
        }
        for bad in ["a_.b", "a_", "a_-b", "registry.example.invalid/a_"] {
            assert!(
                ContainerAnnotation::new(vec![], Some(bad.into()), None, None).is_err(),
                "{bad}"
            );
        }
        // The refname length bound is exact: 512 bytes
        // accepts, 513 refuses.
        let exact = format!("{}/{}:t", "a".repeat(255), "b".repeat(254));
        assert_eq!(exact.len(), 512);
        assert!(ContainerAnnotation::new(vec![], Some(exact), None, None).is_ok());
        let past = format!("{}/{}:t", "a".repeat(255), "b".repeat(255));
        assert_eq!(past.len(), 513);
        assert!(ContainerAnnotation::new(vec![], Some(past), None, None).is_err());
    }

    #[test]
    fn mutants_contract_shard9_pins() {
        // Only incarnation, disturl, and buildtime are
        // buildenv stamps; metadata without any of them,
        // including other fields alone, has none.
        assert!(!BuildMetadata::default().has_buildenv_stamps());
        assert!(
            !BuildMetadata::default()
                .with_package("hello")
                .unwrap()
                .has_buildenv_stamps()
        );
        assert!(
            BuildMetadata::default()
                .with_incarnation(0)
                .has_buildenv_stamps()
        );
        assert!(
            BuildMetadata::default()
                .with_disturl("https://example.org/dist")
                .unwrap()
                .has_buildenv_stamps()
        );
        assert!(
            BuildMetadata::default()
                .with_buildtime(0)
                .has_buildenv_stamps()
        );

        // The shortest absolute SBOM path has one normal
        // segment; the filesystem root itself refuses.
        assert!(SbomConfig::new("tumbleweed", "/a").is_ok());
        assert!(SbomConfig::new("tumbleweed", "/").is_err());

        // The waived-difference length bound is inclusive:
        // 128 bytes accepts, 129 refuses.
        let record = ClaimEvidenceRecord::new(
            "run-9",
            ClaimEvidenceVerdict::Clean,
            vec!["hello".into()],
            "2026-12-21",
            BuildRequest::CONTRACT_VERSION,
            "rpm",
            "example",
            None,
            vec!["x86_64".into()],
            ExecutionMode::EngineRoot,
        )
        .unwrap();
        assert!(
            record
                .clone()
                .with_waived_differences(vec!["x".repeat(128)])
                .is_ok()
        );
        assert!(
            record
                .with_waived_differences(vec!["x".repeat(129)])
                .is_err()
        );
    }

    #[test]
    fn mutants_contract_shard10_pins() {
        // Evidence arches refuse on either ground alone: an
        // uppercase arch is a valid identifier but not a
        // canonical arch token, and a leading-dash arch has
        // no uppercase but is not an identifier.
        let evidence = |arches: Vec<String>| {
            ClaimEvidenceRecord::new(
                "run-10",
                ClaimEvidenceVerdict::Clean,
                vec!["hello".into()],
                "2026-12-21",
                BuildRequest::CONTRACT_VERSION,
                "rpm",
                "example",
                None,
                arches,
                ExecutionMode::EngineRoot,
            )
        };
        assert!(evidence(vec!["x86_64".into()]).is_ok());
        assert!(evidence(vec!["X86_64".into()]).is_err());
        assert!(evidence(vec!["-x86_64".into()]).is_err());

        // Info declared struct length counts engine_version
        // and contract_range always, plus backends only
        // when present; JSON ignores the hint, so pin it
        // with the recording serializer.
        let bare = Info::new("1.0", Vec::new()).unwrap();
        assert_eq!(bare.serialize(StructLen).unwrap(), (2, 2));
        let backend = BackendInfo::new("rpm")
            .unwrap()
            .with_execution_modes(vec![ExecutionMode::EngineRoot])
            .unwrap();
        let with_backends = Info::new("1.0", vec![backend]).unwrap();
        assert_eq!(with_backends.serialize(StructLen).unwrap(), (3, 3));

        // A special scheme needs no // for the parser to
        // read an authority, so credentials before a later
        // :// refuse on either ground alone: a non-git
        // username without a password, and a git username
        // with one. Empty userinfo there refuses too, as
        // it does in a disturl.
        for vcs in [
            "https:user@example.org://git@evil.example/repo.git",
            "https:git:pass@example.org://git@evil.example/repo.git",
            "https:@example.org://evil.example/repo.git",
            r"git://git\@evil.example/repo.git",
            r"git://git:pass\@evil.example/repo.git",
        ] {
            assert!(
                BuildMetadata::default().with_vcs(vcs).is_err(),
                "accepted vcs {vcs:?}"
            );
        }
        assert!(validate_disturl("https:@example.org://evil.example/x").is_err());
    }

    #[test]
    fn mutants_contract_shard11_pins() {
        // The declaration-name length bound is inclusive:
        // a rich expression of exactly 8192 bytes accepts,
        // one byte past it refuses even though every token
        // is a valid opaque name on its own.
        let exact = format!("(aaaaa{})", " or a".repeat(1637));
        assert_eq!(exact.len(), 8192);
        assert!(validate_declaration_name("name", &exact).is_ok());
        let past = format!("(aaaaaa{})", " or a".repeat(1637));
        assert_eq!(past.len(), 8193);
        assert!(validate_declaration_name("name", &past).is_err());

        // The SBOM absolute-path length bound is likewise
        // inclusive: 512 bytes accepts, 513 refuses.
        let exact = format!("/{}", "a".repeat(511));
        assert_eq!(exact.len(), 512);
        assert!(SbomConfig::new("tumbleweed", &exact).is_ok());
        let past = format!("/{}", "a".repeat(512));
        assert_eq!(past.len(), 513);
        assert!(SbomConfig::new("tumbleweed", &past).is_err());
    }
}
