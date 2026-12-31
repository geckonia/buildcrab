//! Preinstallimage backend: tar the installed root and
//! write `preinstallimage.info` from the solver-recorded
//! header digests.
//!
//! Narrow core: the spec-like `_preinstallimage` recipe
//! carrying an optional `Name:` (the Factory
//! preinstallimage-base/minimal recipes carry none, the
//! OBS package name supplying the identity upstream, and
//! stock builds them as-is), `BuildRequires:`, and
//! `#!BuildIgnore:` lines, parsed as stock `Build::Rpm`
//! parses them: the keyword is case-insensitive, the
//! dependency list splits on commas and whitespace, and
//! the `BuildPrereq:`/`#!BuildRequires:` aliases add
//! dependencies while `BuildConflicts:` and
//! `#!BuildConflicts:` drop them like `#!BuildIgnore:`.
//! Stock anchors the keyword at the line start, so an
//! indented tag or directive line carries nothing. A
//! version constraint declares as the dependency's
//! opaque constraint (stock `=>`/`=<` spellings
//! normalised as stock normalises them) and a rich
//! dependency declares verbatim, as the rpm backend
//! declares both. An arch/project qualifier refuses:
//! stock drops a dependency whose positive qualifier
//! matches the target and keeps a non-matching one,
//! keeps every positively qualified dependency when no
//! target is recorded, and inverts both for a negated
//! qualifier, so no qualifier reading declares the set
//! stock's scheduler would resolve. A comma beside
//! a rich entry or a constraint operator, or inside a
//! capability name refuses likewise: stock tokenises
//! those shapes into bogus dependencies. A `!=` constraint refuses
//! likewise: stock tokenises it into three bogus
//! dependencies. Scheduler/dispatch directives
//! (`#!AlsoNative:`/`#!OnlyNative:`, `#!BuildConstraint:`,
//! `#!BuildTarget:`, `#!RemoteAsset:`, bare
//! `#!ForceMultiVersion`/`#!NativeBuild`/`#!NoUseForBuild`)
//! refuse by name: the declaration contract carries no
//! native-dependency, dispatch-constraint, target, or
//! remote-asset field, so declaring the recipe without
//! them would declare a different build. Any other tag
//! or `#!` directive, a conditional (`%if`), or a macro
//! construct refuses instead of being approximated. The caller-resolved rpm
//! closure installs into the prepared root; the build
//! steps then write the stock `.preinstall_image/`
//! records (one `<hdrmd5> <name>-<evr> <buildtime>-<arch>`
//! file per installed package, the set downstream
//! preinstall consumption reads back), tar the root
//! uncompressed over the stock
//! top-level set, write `preinstallimage.info` as
//! `<hdrmd5>  <package>` lines from the solver-recorded
//! header digests (the worker `.build.meta` values, or
//! rpmlist `rpmid:` entries, for the files stock
//! computes the digest from while installing), and
//! compress the tar the stock way: `zstd -19` when
//! zstd is present, gzip otherwise, so the publisher
//! sees `preinstallimage.tar.zst` or
//! `preinstallimage.tar.gz` beside
//! `preinstallimage.info` under the layout other
//! directory. Stock chooses on the host; the modelled
//! core chooses in the root closure, the only tool
//! surface it runs on. A closure with neither tool
//! fails the compression step, and exactly one
//! archive name is produced.
//!
//! A declared `source_date_epoch` arms the reproducible
//! profile: the canonical build environment travels on
//! the closure install steps and the records, tar, info,
//! and compression steps, tar member mtimes clamp to the
//! epoch (older intentional mtimes preserved) with
//! numeric owners, zstd compression pins to one thread
//! instead of every core and gzip drops its header
//! name/mtime, and the writer-owned artifacts
//! pin mode 0644 and the epoch mtime. The profile tar
//! spelling is GNU tar only (bytewise member sort, pax
//! atime/ctime deleted, POSIX ACLs and the `user.*` and
//! `security.capability` extended attributes archived;
//! host-label attribute namespaces are not archived): a
//! root without GNU tar refuses instead of falling back
//! to a spelling whose pax headers and member order carry
//! ambient values. The closure install steps also run
//! under the canonical umask, so scriptlet-created modes
//! follow the profile. GNU tar archives a member's
//! extended attributes in the root filesystem's
//! listxattr order and spells no sort for them, so the
//! tar step declares the executor-side ordering of the
//! archive's pax extended-attribute records: after the
//! tar command succeeds the executor sorts each
//! header's attribute records bytewise by keyword, and
//! a member carrying more than one archived attribute
//! archives to the same bytes on filesystems that list
//! attributes in different orders. Attribute names
//! that differ only past an `=` in the name spell the
//! same pax keyword and refuse instead of sorting. An
//! epoch-less plan is the stock shape exactly; no
//! epoch is invented.
//!
//! The four build steps are embedded shell by
//! justification, counted in the shell allowlist: each
//! is a root step declaring sys-chroot, and each judges
//! the root closure's own tools in the root namespace
//! -- the records step queries the installed rpmdb
//! with the root's `rpm`, the tar step enumerates the
//! root top level and picks the root's GNU tar or
//! bsdtar spelling, the compression step picks the
//! closure's zstd or gzip by presence, and the info
//! step publishes exclusively in the root. A typed op
//! or image operation runs in the engine process on
//! the host side of the root, so flipping these would
//! judge host tools and a host rpmdb, or none, in
//! place of the closure's -- a different build, not a
//! typed spelling of this one. They flip when a typed
//! in-root operation mechanism exists; until then the
//! scripts stay fixed text with values as positional
//! parameters, never interpolated.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::RunAs;
use buildcrab_core::runner::StepText;

use super::{
    IMAGE_DEPENDENCY_FLAGS, PREINSTALLIMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
    rpm_install_plan, validate_bare_name, validate_image_init, validate_image_plan,
    validate_recipe_name, workdir,
};

/// The preinstallimage backend.
#[derive(Debug, Default)]
pub struct PreinstallImageBackend;

impl PreinstallImageBackend {
    pub fn new() -> Self {
        Self
    }
}

struct PreinstallRecipe {
    // Absent on the Factory shape; identity is the
    // request package, and declaration and plan do not
    // read the parsed name.
    name: Option<String>,
    requires: Vec<Dependency>,
}

fn unsupported(message: String) -> BackendError {
    BackendError::Unsupported(message)
}

/// Split one dependency list value into entries as stock
/// `Build::Rpm` tokenises it: commas and whitespace both
/// separate entries, except inside a parenthesised rich
/// dependency, which stock keeps as one entry. Empty
/// entries from doubled or trailing commas carry nothing.
fn dep_entries(value: &str) -> Vec<String> {
    let mut entries = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for c in value.chars() {
        match c {
            '(' => {
                depth += 1;
                current.push(c);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(c);
            }
            _ if depth == 0 && (c.is_whitespace() || c == ',') => {
                if !current.is_empty() {
                    entries.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        entries.push(current);
    }
    entries
}

/// Tokens of a rich dependency entry: parentheses are
/// separate tokens, except a capability name's own
/// parentheses stay part of the name token.
fn rich_tokens(entry: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = entry.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            '(' if current.is_empty() => tokens.push("(".into()),
            ')' if current.is_empty() => tokens.push(")".into()),
            '(' => {
                // Capability name: consume to its close.
                current.push(c);
                for inner in chars.by_ref() {
                    current.push(inner);
                    if inner == ')' {
                        break;
                    }
                }
            }
            ')' => {
                tokens.push(std::mem::take(&mut current));
                tokens.push(")".into());
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// A rich dependency entry judged against the stock
/// rich grammar: one operator kind per parenthesised
/// level (`and`/`or`/`with` chains, a single `without`, or a
/// single `if`/`unless` with optional `else`), atoms are
/// bare or capability names with an optional version
/// constraint. Anything else refuses instead of being
/// declared in a form the scheduler rejects. Returns the
/// canonical rendering, stock `=>`/`=<` spellings
/// normalised as on the plain path, plus the atom names
/// the expression mentions.
fn validate_rich(what: &str, entry: &str) -> Result<(String, Vec<String>), BackendError> {
    let refuse = || {
        unsupported(format!(
            "preinstallimage {what} rich dependency is not modelled; refusing"
        ))
    };
    if entry.contains(['[', ']', '%', ',']) {
        return Err(refuse());
    }
    let tokens = rich_tokens(entry);
    let mut atoms = Vec::new();
    let mut pos = 0usize;
    fn operand(
        tokens: &[String],
        pos: &mut usize,
        atoms: &mut Vec<String>,
        depth: usize,
        refuse: &dyn Fn() -> BackendError,
    ) -> Result<(), BackendError> {
        if depth > 32 {
            return Err(refuse());
        }
        match tokens.get(*pos).map(String::as_str) {
            Some("(") => {
                *pos += 1;
                expr(tokens, pos, atoms, depth + 1, refuse)?;
                if tokens.get(*pos).map(String::as_str) != Some(")") {
                    return Err(refuse());
                }
                *pos += 1;
                Ok(())
            }
            Some(name)
                if !matches!(
                    name,
                    "and"
                        | "or"
                        | "with"
                        | "without"
                        | "if"
                        | "unless"
                        | "else"
                        | "not"
                        | "<"
                        | "<="
                        | "="
                        | ">="
                        | ">"
                        | "=>"
                        | "=<"
                ) && !name.starts_with(['<', '>', '=', '!']) =>
            {
                if name.contains(['<', '>', '=', '@', '#'])
                    || name
                        .split('(')
                        .next()
                        .is_some_and(|head| head.contains(':'))
                {
                    return Err(refuse());
                }
                validate_bare_name("preinstallimage rich dependency", name)
                    .map_err(|_| refuse())?;
                atoms.push(name.to_owned());
                *pos += 1;
                if let Some(operator) = tokens.get(*pos).map(String::as_str) {
                    if matches!(operator, "<" | "<=" | "=" | ">=" | ">" | "=>" | "=<") {
                        *pos += 1;
                        let version = tokens.get(*pos).ok_or_else(refuse)?;
                        validate_version(version).map_err(|_| refuse())?;
                        *pos += 1;
                    } else if operator.starts_with(['<', '>', '=', '!']) {
                        return Err(refuse());
                    }
                }
                Ok(())
            }
            _ => Err(refuse()),
        }
    }
    fn expr(
        tokens: &[String],
        pos: &mut usize,
        atoms: &mut Vec<String>,
        depth: usize,
        refuse: &dyn Fn() -> BackendError,
    ) -> Result<(), BackendError> {
        operand(tokens, pos, atoms, depth, refuse)?;
        let mut operator: Option<&str> = None;
        while let Some(token) = tokens.get(*pos).map(String::as_str) {
            match token {
                "and" | "or" | "with" | "without" => {
                    if operator.is_some_and(|seen| seen != token || token == "without") {
                        return Err(refuse());
                    }
                    operator = Some(token);
                    *pos += 1;
                    operand(tokens, pos, atoms, depth, refuse)?;
                }
                "if" | "unless" if operator.is_none() => {
                    *pos += 1;
                    operand(tokens, pos, atoms, depth, refuse)?;
                    if tokens.get(*pos).map(String::as_str) == Some("else") {
                        *pos += 1;
                        operand(tokens, pos, atoms, depth, refuse)?;
                    }
                    return Ok(());
                }
                _ => return Ok(()),
            }
        }
        Ok(())
    }
    if tokens.first().map(String::as_str) != Some("(") {
        return Err(refuse());
    }
    operand(&tokens, &mut pos, &mut atoms, 0, &refuse)?;
    if pos != tokens.len() {
        return Err(refuse());
    }
    let mut rendered = String::new();
    for token in &tokens {
        let token = match token.as_str() {
            "=>" => ">=",
            "=<" => "<=",
            other => other,
        };
        if !rendered.is_empty() && token != ")" && !rendered.ends_with('(') {
            rendered.push(' ');
        }
        rendered.push_str(token);
    }
    Ok((rendered, atoms))
}

/// A constraint version in stock EVR shape: an optional
/// numeric epoch, then a version/release token. Anything
/// credential-shaped or punctuated beyond EVR refuses.
fn validate_version(version: &str) -> Result<(), BackendError> {
    let body = match version.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
                return Err(unsupported("invalid constraint version".into()));
            }
            rest
        }
        None => version,
    };
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_' | '~' | '-' | '^'))
        || !body
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(unsupported("invalid constraint version".into()));
    }
    Ok(())
}

/// One dependency list value judged into declared
/// dependencies. A bare or capability name declares
/// plainly; `name OP version` declares the opaque
/// constraint, with stock's `=>`/`=<` spellings
/// normalised to `>=`/`<=` as stock normalises them; a
/// rich entry declares verbatim. The drop lists
/// (`#!BuildIgnore:` and kin) take bare names only: a
/// constrained or rich drop is conditional, and the
/// declaration carries no conditional-drop form, so it
/// refuses instead of dropping the name outright.
fn dep_list(
    what: &str,
    value: &str,
    sink: &mut Vec<Dependency>,
    drops: bool,
) -> Result<(), BackendError> {
    // Stock tokenises a comma beside a rich entry or
    // a constraint operator into bogus dependencies;
    // a comma after a plain name is its list separator.
    let bytes: Vec<char> = value.chars().collect();
    if bytes.iter().enumerate().any(|(index, c)| {
        *c == ','
            && (bytes[..index]
                .iter()
                .rev()
                .find(|before| !before.is_whitespace())
                .is_some_and(|before| matches!(before, '<' | '>' | '='))
                || bytes[index + 1..]
                    .iter()
                    .find(|after| !after.is_whitespace())
                    .is_some_and(|after| matches!(after, '<' | '>' | '=')))
    }) {
        return Err(unsupported(format!(
            "preinstallimage {what} comma shape is not modelled; refusing"
        )));
    }
    let entries = dep_entries(value);
    let mut index = 0;
    while index < entries.len() {
        let entry = &entries[index];
        index += 1;
        if entry.contains(',') {
            return Err(unsupported(format!(
                "preinstallimage {what} comma shape is not modelled; refusing"
            )));
        }
        if entry.contains(['[', ']']) {
            return Err(unsupported(format!(
                "preinstallimage {what} arch/project qualifier is not modelled; refusing"
            )));
        }
        if entry.starts_with('(') {
            if value.contains(&format!("{entry},")) {
                return Err(unsupported(format!(
                    "preinstallimage {what} comma shape is not modelled; refusing"
                )));
            }
            if drops {
                return Err(unsupported(format!(
                    "preinstallimage {what} rich dependency is not modelled; refusing"
                )));
            }
            let (rendered, _atoms) = validate_rich(what, entry)?;
            push_dep(
                sink,
                Dependency {
                    name: rendered,
                    constraint: None,
                },
            );
            continue;
        }
        if entry.contains(['<', '>', '=', '%'])
            || entry.contains(['(', ')']) && !is_capability(entry)
        {
            return Err(unsupported(format!(
                "preinstallimage {what} constraint is not modelled; refusing"
            )));
        }
        validate_bare_name(&format!("preinstallimage {what}"), entry)?;
        let mut constraint = None;
        if let Some(operator) = entries.get(index) {
            let normalised = match operator.as_str() {
                "<" | "<=" | "=" | ">=" | ">" => Some(operator.as_str()),
                "=>" => Some(">="),
                "=<" => Some("<="),
                "!=" => {
                    return Err(unsupported(format!(
                        "preinstallimage {what} != constraint is not modelled; refusing"
                    )));
                }
                _ if operator.starts_with(['<', '>', '=']) => {
                    return Err(unsupported(format!(
                        "preinstallimage {what} constraint is not modelled; refusing"
                    )));
                }
                _ => None,
            };
            if let Some(operator) = normalised {
                if drops {
                    return Err(unsupported(format!(
                        "preinstallimage {what} constraint is not modelled; refusing"
                    )));
                }
                let version = entries.get(index + 1).ok_or_else(|| {
                    unsupported(format!(
                        "preinstallimage {what} constraint is not modelled; refusing"
                    ))
                })?;
                validate_version(version).map_err(|_| {
                    unsupported(format!(
                        "preinstallimage {what} constraint is not modelled; refusing"
                    ))
                })?;
                constraint = Some(format!("{operator} {version}"));
                index += 2;
            }
        }
        push_dep(
            sink,
            Dependency {
                name: entry.clone(),
                constraint,
            },
        );
    }
    Ok(())
}

fn is_capability(entry: &str) -> bool {
    entry.split_once('(').is_some_and(|(head, rest)| {
        !head.is_empty()
            && rest
                .strip_suffix(')')
                .is_some_and(|inner| !inner.contains(['(', ')']))
    })
}

fn push_dep(sink: &mut Vec<Dependency>, dep: Dependency) {
    if !sink.contains(&dep) {
        sink.push(dep);
    }
}

/// An unmodelled `#!` directive refuses by name, as an
/// unknown plain tag does: stock acts on directives the
/// narrow core does not model (`#!AlsoNative:` and
/// `#!OnlyNative:` native dependency lists,
/// `#!BuildConstraint:`/`#!BuildTarget:` dispatch
/// semantics, `#!RemoteAsset:` source materialisation,
/// bare `#!ForceMultiVersion`/`#!NativeBuild`/
/// `#!NoUseForBuild` scheduler flags), and the
/// declaration contract carries no field for any of
/// them, so ignoring one would declare a different
/// recipe. Only a plain directive name is echoed.
fn unknown_directive(tag: &str) -> BackendError {
    let name = tag.strip_prefix("#!").unwrap_or(tag);
    if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        unsupported(format!(
            "preinstallimage #!{name} directive is not modelled; refusing"
        ))
    } else {
        unsupported("preinstallimage #! directive is not modelled; refusing".into())
    }
}

fn parse_preinstallimage(text: &str) -> Result<PreinstallRecipe, BackendError> {
    let mut name = None;
    let mut requires: Vec<Dependency> = Vec::new();
    let mut drops: Vec<Dependency> = Vec::new();
    for raw_line in text.lines() {
        // Stock anchors the keyword at the line start: a
        // leading-whitespace tag is not a keyword and a
        // leading-whitespace `#!` line is a comment. Only
        // a `%` construct is recognised indented.
        if raw_line.starts_with(char::is_whitespace) {
            if raw_line.trim_start().starts_with('%') {
                return Err(unsupported(
                    "preinstallimage conditional or macro construct is not modelled; refusing"
                        .into(),
                ));
            }
            continue;
        }
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        // The `#!` directives are comments to every other
        // reader; the dependency ones are judged below
        // with the tags, case-insensitively as stock
        // lowercases the keyword, and any other directive
        // refuses by name. Any other comment carries
        // nothing.
        let directive = line.starts_with("#!");
        if line.starts_with('#') && !directive {
            continue;
        }
        if line.starts_with('%') {
            return Err(unsupported(
                "preinstallimage conditional or macro construct is not modelled; refusing".into(),
            ));
        }
        let Some((tag, value)) = line.split_once(':') else {
            if directive {
                // A bare directive (stock acts on
                // `#!ForceMultiVersion` and kin) or a
                // modelled directive missing its colon
                // value: neither shape is modelled.
                let token = line.split_whitespace().next().unwrap_or(line);
                return Err(unknown_directive(token));
            }
            return Err(BackendError::InvalidRecipe(
                "preinstallimage line carries no tag".into(),
            ));
        };
        let value = value.trim();
        // Stock keywords are case-insensitive and allow
        // whitespace before the colon.
        let tag = tag.trim();
        match tag.to_ascii_lowercase().as_str() {
            "name" if !directive => {
                // Stock takes the first token of the value.
                let value = value.split_whitespace().next().unwrap_or("");
                validate_bare_name("preinstallimage Name", value)?;
                if name.replace(value.to_owned()).is_some() {
                    return Err(BackendError::InvalidRecipe(
                        "preinstallimage recipe repeats Name:".into(),
                    ));
                }
            }
            "buildrequires" | "buildprereq" | "#!buildrequires" => {
                dep_list("BuildRequires", value, &mut requires, false)?;
            }
            "#!buildignore" | "buildconflicts" | "#!buildconflicts" => {
                dep_list("BuildIgnore", value, &mut drops, true)?;
            }
            _ if directive => return Err(unknown_directive(tag)),
            _ => {
                return Err(unsupported(
                    "preinstallimage tag is not modelled; refusing".into(),
                ));
            }
        }
    }
    // BuildIgnore drops the named package from the
    // declared set, as the scheduler ignores it despite
    // existing dependencies; a constrained declaration of
    // the same name drops with it.
    let dropped: Vec<&str> = drops.iter().map(|dep| dep.name.as_str()).collect();
    // Stock checks a drop against every rich atom, so a
    // drop naming one changes the expression; the
    // declaration cannot carry that, so it refuses
    // instead of silently keeping the atom.
    for dep in &requires {
        if dep.name.starts_with('(') {
            let (_rendered, atoms) = validate_rich("BuildRequires", &dep.name)?;
            if atoms.iter().any(|atom| dropped.contains(&atom.as_str())) {
                return Err(unsupported(
                    "preinstallimage BuildIgnore of a rich dependency atom is not modelled; refusing"
                        .into(),
                ));
            }
        }
    }
    requires.retain(|dep| !dropped.contains(&dep.name.as_str()));
    if requires.is_empty() {
        return Err(BackendError::InvalidRecipe(
            "preinstallimage recipe declares no BuildRequires:".into(),
        ));
    }
    Ok(PreinstallRecipe { name, requires })
}

/// The installed set both stock record surfaces carry:
/// `(package, hdrmd5)` per installed dependency, in
/// package-name order. Stock `init_buildsystem` writes
/// `.preinstall_image/<package>` records while installing,
/// computing the header md5 from each staged rpm file,
/// and `recipe_build_preinstallimage` writes
/// `preinstallimage.info` from those records; the tar
/// packages the records themselves, and downstream
/// preinstall consumption reads them back. The modelled
/// source is the solver-recorded header digest on each
/// resolved dependency (the worker `.build.meta` value,
/// or an rpmlist `rpmid:` entry, recorded for the same
/// file); a staged-only
/// dependency installs nothing and carries no record, and
/// an installed dependency without a recorded digest
/// refuses instead of writing records stock would never
/// produce. The header md5 is not queryable from the
/// installed root, so there is no rpmdb fallback. A
/// package name that is not a bare record filename
/// refuses: stock records are scheduler package names,
/// and a capability-shaped name would write a record the
/// stock glob never reads back.
fn installed_records(request: &BuildRequest) -> Result<Vec<(&str, &str)>, BackendError> {
    let mut installed: Vec<(&str, &str)> = Vec::new();
    for dependency in request
        .dependencies()
        .iter()
        .filter(|dependency| !dependency.is_noinstall())
    {
        let hdrmd5 = dependency.hdrmd5().ok_or_else(|| {
            unsupported(format!(
                "preinstallimage dependency {:?} carries no solver header md5 \
                 (.build.meta/rpmlist rpmid:); refusing to write preinstallimage.info \
                 and its .preinstall_image record without it",
                dependency.name()
            ))
        })?;
        if dependency.name().starts_with('.')
            || dependency.name().contains([':', '(', ')'])
            || validate_bare_name("preinstallimage dependency", dependency.name()).is_err()
        {
            return Err(unsupported(format!(
                "preinstallimage dependency {:?} is not a bare package \
                 name; refusing to write its .preinstall_image record",
                dependency.name()
            )));
        }
        if installed.iter().any(|(name, _)| *name == dependency.name()) {
            return Err(unsupported(format!(
                "preinstallimage dependency {:?} resolves twice; refusing \
                 to write preinstallimage.info and .preinstall_image \
                 records for a duplicated package",
                dependency.name()
            )));
        }
        installed.push((dependency.name(), hdrmd5));
    }
    if installed.is_empty() {
        return Err(unsupported(
            "preinstallimage resolved closure installs no package; refusing \
             to tar an empty root"
                .into(),
        ));
    }
    // Stock iterates the `.preinstall_image/` glob, which
    // is filename order; judged here as byte order (the
    // C-locale glob order), not host locale collation.
    installed.sort_by(|left, right| left.0.cmp(right.0));
    Ok(installed)
}

/// The `preinstallimage.info` content: one
/// `<hdrmd5>  <package>` line per installed package, in
/// package-name order, as stock writes it from its
/// `.preinstall_image/` records.
fn info_content(request: &BuildRequest) -> Result<String, BackendError> {
    Ok(installed_records(request)?
        .iter()
        .map(|(name, hdrmd5)| format!("{hdrmd5}  {name}\n"))
        .collect())
}

fn declaration(request: &BuildRequest, recipe: &PreinstallRecipe) -> Declaration {
    Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe.requires.clone(),
        outputs: vec![
            Output {
                name: "preinstallimage.tar".into(),
                kind: "preinstallimage".into(),
                name_is_placeholder: false,
            },
            Output {
                name: "preinstallimage.info".into(),
                kind: "preinstallimage-info".into(),
                name_is_placeholder: false,
            },
        ],
        ..Default::default()
    }
}

/// The preinstallimage reproducible profile environment
/// for the records, tar, info, and compression steps, when an
/// epoch is declared. Without a declared epoch the map
/// is empty and no profile is invented.
fn reproducible_step_env(
    request: &BuildRequest,
) -> Result<std::collections::BTreeMap<String, StepText>, BackendError> {
    match request.source_date_epoch() {
        Some(epoch) => Ok(
            buildcrab_core::reproducible::preinstallimage_profile_environment(epoch)
                .map_err(|error| BackendError::Unsupported(error.to_string()))?
                .into_iter()
                .map(|(key, value)| (key, value.into()))
                .collect(),
        ),
        None => Ok(std::collections::BTreeMap::new()),
    }
}

impl RecipeBackend for PreinstallImageBackend {
    fn id(&self) -> &'static str {
        "preinstallimage"
    }

    fn recipe_patterns(&self) -> &'static [&'static str] {
        &["_preinstallimage"]
    }

    fn recipe_name(&self) -> Option<&'static str> {
        Some("_preinstallimage")
    }

    fn capabilities(&self) -> &'static [&'static str] {
        &["preinstallimage"]
    }

    fn execution_modes(&self) -> &'static [ExecutionMode] {
        &[ExecutionMode::EngineRoot]
    }

    fn supported_request_fields(&self) -> &'static [&'static str] {
        PREINSTALLIMAGE_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        super::refuse_modulemd_sidecar(request, "preinstallimage")?;
        validate_image_init(request, "preinstallimage")?;
        if request.variant().is_some() {
            return Err(unsupported(
                "preinstallimage variant is not modelled; refusing".into(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        super::refuse_modulemd_sidecar(request, "preinstallimage")?;
        validate_recipe_name(request, "_preinstallimage")?;
        recipe_inside_sources(request)?;
        let recipe = parse_preinstallimage(&read_recipe(request)?)?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        super::refuse_modulemd_sidecar(context.request(), "preinstallimage")?;
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "preinstallimage does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(
            request,
            "preinstallimage",
            &[],
            PREINSTALLIMAGE_REQUEST_FIELDS,
        )?;
        self.validate_init(request)?;
        validate_recipe_name(request, "_preinstallimage")?;
        recipe_inside_sources(request)?;
        let recipe = parse_preinstallimage(&read_recipe(request)?)?;
        let _ = &recipe.name;
        let other = request.root_layout().other().to_owned();
        let info = other.join("preinstallimage.info");
        let archive = other.join("preinstallimage.tar");
        // Stock order: the `.preinstall_image/` records
        // exist before the tar (init_buildsystem writes
        // them while installing and the tar packages them),
        // then tar the installed root uncompressed over its
        // top-level set, write the info file, then
        // compress. All steps run as root: the root tree is
        // root-owned after install. Paths ride as $1 so no
        // shell quoting of a layout path is approximated.
        //
        // The tar set is the stock `recipe_build_preinstallimage`
        // enumeration judged against the engine layout: every
        // top-level entry except `.build*` (the kernel,
        // hostarch, initrd, and console entries are packaged),
        // `.init_b_cache`, `.preinstallimage*`, `.srcfiles*`,
        // `.pkgs`, `.rpm-cache`, `installed-pkg`, `proc`, and
        // `sys`, with the engine layout directories excluded
        // wherever the request places them (the default layout
        // puts OTHER/SOURCES at the root top, the OBS layout
        // under usr/src/packages), plus the OBS topdir and
        // build home themselves: the archive and info file
        // under other must never tar themselves or the
        // sources. The engine staging tree (`deps/`, the
        // stock `.pkgs` equivalent) and the sccache names
        // are engine state, not root content, and stay out
        // the same way. Layout excludes are anchored per
        // tool (GNU `--anchored`, bsdtar `--exclude=^...`,
        // the shape `init_buildsystem` itself uses): an
        // unanchored `OTHER` would silently drop every
        // nested `OTHER` in the root, which stock tars.
        // Stock word-splits the set, so a top-level entry
        // carrying whitespace or a glob character would tar
        // the wrong paths silently; the modelled step
        // refuses it instead, a deliberate fail-closed
        // divergence. Epoch-less, the tar tool is
        // `bsdtar --format pax --chroot` when the root
        // carries it, else `tar`; stock chooses by host
        // presence, the modelled step by root presence.
        // Under a declared epoch the spelling is GNU tar
        // only and a root without it refuses (module doc).
        let layout = request.root_layout();
        let mut excludes: Vec<String> = Vec::new();
        for dir in [
            layout.sources(),
            layout.build(),
            layout.other(),
            layout.rpms(),
            layout.srpms(),
            layout.home(),
        ] {
            let exclude = buildcrab_core::backend::posix_path(dir)?;
            // The exclude paths ride word-split into the tar
            // step, so a layout path carrying whitespace or a
            // glob character refuses instead of matching the
            // wrong tree.
            if exclude
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '*' | '?' | '[' | '\\'))
            {
                return Err(unsupported(
                    "preinstallimage layout path carries whitespace or a glob \
                     character; refusing to exclude it from the root tar"
                        .into(),
                ));
            }
            if !excludes.contains(&exclude) {
                excludes.push(exclude);
            }
        }
        for fixed in ["usr/src/packages", "home/abuild"] {
            if !excludes.iter().any(|exclude| exclude == fixed) {
                excludes.push(fixed.to_owned());
            }
        }
        // The records step writes the stock record set
        // into the root before the tar packages it: one
        // `.preinstall_image/<package>` file per installed
        // dependency carrying `<hdrmd5> <name>-<evr>
        // <buildtime>-<arch>`, the `init_buildsystem`
        // record shape (epoch omitted when absent or zero,
        // release and arch omitted when unrecorded,
        // buildtime zero when unrecorded, as stock
        // `getbuildid` judges them). The hdrmd5 rides as a
        // positional pair per package (the solver-recorded
        // value, as the info file carries); the EVR,
        // buildtime, and arch judge from the installed
        // root rpmdb, the one place the installed header
        // fields remain queryable. A root without rpm, a
        // package the rpmdb does not carry exactly once
        // under its own name, or a field shape the stock
        // record reader would misparse refuses by name
        // instead of tarring a record set stock would
        // never produce. A pre-existing records path
        // clears first, as stock clears it at init: the
        // whole directory goes (dotfiles included, where a
        // non-dot glob would tar a stale dotfile), and a
        // symlinked or regular-file path is removed rather
        // than followed or refused on a raw mkdir error.
        let records = installed_records(request)?;
        let mut records_args = vec![
            StepText::literal("-c"),
            StepText::literal(
                ["root=$1; shift; \
                 command -v rpm >/dev/null 2>&1 || { \
                 echo \"preinstallimage root carries no rpm to judge \
                 .preinstall_image records; refusing\" >&2; exit 1; }; \
                 { rm -rf -- \"$root/.preinstall_image\" && \
                 mkdir -p \"$root/.preinstall_image\"; } || { \
                 echo \"preinstallimage cannot clear the records \
                 directory $root/.preinstall_image; refusing\" >&2; \
                 exit 1; }; \
                 tab=$(printf '\\t'); \
                 while test $# -ge 2; do pkg=$1; md5=$2; shift 2; \
                 out=$(rpm -q --qf \
                 '%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{BUILDTIME}\\t%{ARCH}\\n' \
                 -- \"$pkg\") || { \
                 echo \"preinstallimage package $pkg is not in the \
                 installed root rpmdb; refusing to write its \
                 .preinstall_image record\" >&2; exit 1; }; \
                 case \"$out\" in *\"
\"*) echo \"preinstallimage package $pkg resolves more than \
                 once in the installed root rpmdb; refusing to write \
                 its .preinstall_image record\" >&2; exit 1 ;; esac; \
                 rest=$out; name=${rest%%$tab*}; rest=${rest#*$tab}; \
                 epoch=${rest%%$tab*}; rest=${rest#*$tab}; \
                 version=${rest%%$tab*}; rest=${rest#*$tab}; \
                 release=${rest%%$tab*}; rest=${rest#*$tab}; \
                 buildtime=${rest%%$tab*}; arch=${rest#*$tab}; \
                 test \"$name\" = \"$pkg\" && test -n \"$version\" || { \
                 echo \"preinstallimage package $pkg rpmdb identity \
                 does not match its dependency name; refusing\" >&2; \
                 exit 1; }; \
                 case \"$version$release$arch\" in *[[:space:]]*) \
                 echo \"preinstallimage package $pkg rpmdb field \
                 carries whitespace; refusing\" >&2; exit 1 ;; esac; \
                 evr=$version; \
                 case \"$epoch\" in ''|'(none)'|0) ;; *[!0-9]*) \
                 echo \"preinstallimage package $pkg rpmdb epoch is \
                 not numeric; refusing\" >&2; exit 1 ;; \
                 *) evr=\"$epoch:$version\" ;; esac; \
                 case \"$release\" in ''|'(none)') ;; \
                 *) evr=\"$evr-$release\" ;; esac; \
                 case \"$buildtime\" in ''|'(none)') buildtime=0 ;; \
                 *[!0-9]*) echo \"preinstallimage package $pkg \
                 rpmdb buildtime is not numeric; refusing\" >&2; \
                 exit 1 ;; esac; \
                 stamp=$buildtime; \
                 case \"$arch\" in ''|'(none)') ;; \
                 *) stamp=\"$buildtime-$arch\" ;; esac; \
                 printf '%s %s-%s %s\\n' \"$md5\" \"$name\" \"$evr\" \
                 \"$stamp\" > \"$root/.preinstall_image/$pkg\" || exit 1; \
                 done"]
                .concat(),
            ),
            StepText::literal("sh"),
            StepText::literal("/"),
        ];
        for (name, hdrmd5) in &records {
            records_args.push(StepText::literal(*name));
            records_args.push(StepText::literal(*hdrmd5));
        }
        let profile_env = reproducible_step_env(request)?;
        let mut records_step = Step::build(
            "preinstallimage-records",
            BuildCommand::new_typed("sh", records_args)?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true)
        .with_env(profile_env.clone());
        if request.source_date_epoch().is_some() {
            // Under a declared epoch, zero included, the
            // profile environment and the sorted tar
            // branch arm, and the records directory and
            // files are tar members: their modes pin to
            // the canonical umask instead of the ambient
            // one, so identical epoch-zero builds archive
            // identical modes. Declared, not a shell
            // prefix.
            records_step = records_step.with_umask(0o022);
        }
        // Under a declared epoch the tar spelling pins
        // member mtimes to the clamp, drops owner names,
        // sorts members bytewise, deletes pax atime/ctime,
        // and archives POSIX ACLs with the `user.*` and
        // `security.capability` extended attributes. GNU
        // tar is the only spelling carrying those pins: a
        // root without it refuses instead of publishing
        // ambient pax headers and readdir member order.
        let tar_tail = match request.source_date_epoch() {
            Some(epoch) => format!(
                "excludes=; \
                 case \"$(tar --version 2>/dev/null)\" in *'GNU tar'*) ;; \
                 *) echo \"preinstallimage root carries no GNU tar; refusing to tar under a declared source_date_epoch\" >&2; exit 1 ;; esac; \
                 for path in \"$@\"; do excludes=\"$excludes --exclude=$path\"; done; \
                 exec tar --anchored --sort=name --numeric-owner --mtime=@{epoch} --clamp-mtime \
                 --pax-option=delete=atime,delete=ctime --acls --xattrs \
                 --xattrs-include='user.*' --xattrs-include=security.capability \
                 -cf \"$archive\" --one-file-system $excludes -- $topdirs"
            ),
            None => "excludes=; \
                 if test -x /usr/bin/bsdtar; then \
                 for path in \"$@\"; do excludes=\"$excludes --exclude=^$path\"; done; \
                 exec /usr/bin/bsdtar --format pax --chroot -cf \"$archive\" --one-file-system $excludes -- $topdirs; \
                 else \
                 for path in \"$@\"; do excludes=\"$excludes --exclude=$path\"; done; \
                 exec tar --anchored -cf \"$archive\" --one-file-system $excludes -- $topdirs; \
                 fi"
                .to_owned(),
        };
        let tar_script = format!(
            "archive=$1; root=$2; shift 2; cd \"$root\" || exit 1; topdirs=; \
                 for dir in .* *; do \
                 test -e \"$dir\" || test -L \"$dir\" || continue; \
                 case \"$dir\" in \
                 .|..) continue ;; \
                 .build.kernel.*|.build.hostarch.*|.build.initrd.*|.build.console.*) ;; \
                 .build*|.init_b_cache|.preinstallimage*|.srcfiles*|.pkgs|.rpm-cache|installed-pkg|proc|sys|deps|.sccache|.sccache-archive.tar) continue ;; \
                 esac; \
                 case \"$dir\" in *[[:space:]]*|*'*'*|*'?'*|*'['*|*'\\'*) \
                 echo \"preinstallimage root entry carries whitespace or a glob character; refusing\" >&2; exit 1 ;; esac; \
                 topdirs=\"$topdirs $dir\"; \
                 done; \
                 test -n \"$topdirs\" || exit 1; \
                 {tar_tail}"
        );
        let mut tar_args = vec![
            StepText::literal("-c"),
            StepText::literal(tar_script),
            StepText::literal("sh"),
            StepText::root_path(workdir(&archive)?),
            StepText::literal("/"),
        ];
        tar_args.extend(excludes.into_iter().map(StepText::literal));
        let mut tar_step = Step::build(
            "preinstallimage-tar",
            BuildCommand::new_typed("sh", tar_args)?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true)
        .with_env(profile_env.clone());
        if request.source_date_epoch().is_some() {
            // GNU tar spells no sort for a member's
            // extended attributes, which archive in
            // listxattr order; the executor orders the
            // archive's pax attribute records after the
            // tar command succeeds (module doc). The
            // epoch-less stock shape declares no
            // ordering and keeps the tar bytes as
            // written.
            tar_step = tar_step.with_normalize_tar_xattrs(workdir(&archive)?);
        }
        // The info content is judged at plan time from the
        // solver-recorded header digests and rides as $2, so
        // no package name is ever shell-quoted.
        // Under the profile the info artifact pins mode
        // 0644 and the epoch mtime. Either way the
        // writer-owned output is removed first and
        // created exclusively (noclobber), so no ambient
        // mode or symlink target survives the write and
        // a replanted symlink refuses instead of being
        // written through.
        let info_script = match request.source_date_epoch() {
            Some(epoch) => format!(
                "rm -f \"$1\" && (set -C; printf %s \"$2\" > \"$1\") \
                 && test -f \"$1\" && test ! -L \"$1\" && chmod 0644 \"$1\" \
                 && touch -d @{epoch} \"$1\""
            ),
            None => "rm -f \"$1\" && (set -C; printf %s \"$2\" > \"$1\") \
                     && test -f \"$1\" && test ! -L \"$1\""
                .to_owned(),
        };
        let info_step = Step::build(
            "preinstallimage-info",
            BuildCommand::new_typed(
                "sh",
                vec![
                    StepText::literal("-c"),
                    StepText::literal(info_script),
                    StepText::literal("sh"),
                    StepText::root_path(workdir(&info)?),
                    StepText::literal(info_content(request)?),
                ],
            )?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true)
        .with_env(profile_env.clone());
        // Stock compresses on the host with
        // `zstd --no-progress --rm -19 -T0` when zstd is
        // present, else plain gzip; the modelled core
        // makes the same choice in the root closure (see
        // the module doc). A present-but-failing zstd
        // fails the step, as stock, never falls through
        // to gzip; a closure with neither tool fails
        // closed. The final checks pin exactly one
        // archive name beside no uncompressed tar.
        // Declared jobs set the zstd thread count. Under
        // the profile with no jobs declared zstd pins to
        // one thread (stock -T0 follows the CPU count, and
        // zstd frame bytes vary with the thread count),
        // gzip drops its header name/mtime, and the
        // archive pins mode 0644 and the epoch mtime
        // instead of ambient umask and wall time.
        let threads = match (request.jobs(), request.source_date_epoch()) {
            (Some(jobs), _) => jobs.get(),
            (None, Some(_)) => 1,
            (None, None) => 0,
        };
        let compress_script = match request.source_date_epoch() {
            Some(epoch) => format!(
                "rm -f \"$1.zst\" \"$1.gz\" && \
                 if command -v zstd >/dev/null 2>&1; then \
                 echo \"Compressing preinstallimage using 'zstd'.\" && \
                 zstd --no-progress --rm -19 -T{threads} \"$1\" && out=\"$1.zst\"; \
                 else echo \"Compressing preinstallimage using 'gzip'.\" && \
                 gzip -n \"$1\" && out=\"$1.gz\"; fi && \
                 chmod 0644 \"$out\" && touch -d @{epoch} \"$out\" && \
                 test ! -e \"$1\" && test -f \"$out\" && test ! -L \"$out\" && \
                 {{ test \"$out\" != \"$1.zst\" || test ! -e \"$1.gz\"; }} && \
                 {{ test \"$out\" != \"$1.gz\" || test ! -e \"$1.zst\"; }}"
            ),
            None => format!(
                "rm -f \"$1.zst\" \"$1.gz\" && \
                 if command -v zstd >/dev/null 2>&1; then \
                 echo \"Compressing preinstallimage using 'zstd'.\" && \
                 zstd --no-progress --rm -19 -T{threads} \"$1\" && out=\"$1.zst\"; \
                 else echo \"Compressing preinstallimage using 'gzip'.\" && \
                 gzip \"$1\" && out=\"$1.gz\"; fi && \
                 test ! -e \"$1\" && test -f \"$out\" && test ! -L \"$out\" && \
                 {{ test \"$out\" != \"$1.zst\" || test ! -e \"$1.gz\"; }} && \
                 {{ test \"$out\" != \"$1.gz\" || test ! -e \"$1.zst\"; }}"
            ),
        };
        let compress_step = Step::build(
            "preinstallimage-compress",
            BuildCommand::new_typed(
                "sh",
                vec![
                    StepText::literal("-c"),
                    StepText::literal(compress_script),
                    StepText::literal("sh"),
                    StepText::root_path(workdir(&archive)?),
                ],
            )?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true)
        .with_env(profile_env);
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_install(rpm_install_plan(request, request.source_date_epoch())?)
            .with_directories(vec![other])
            .with_build_steps(vec![records_step, tar_step, info_step, compress_step])
            .with_artifact_specs(vec![
                other_artifact_spec(request, "preinstallimage", "preinstallimage.tar.{zst,gz}")?,
                other_artifact_spec(request, "preinstallimage-info", "preinstallimage.info")?,
            ]);
        plan.validate()?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const RECIPE: &str = "Name: base\nBuildRequires: bash coreutils\n#!BuildIgnore: coreutils\n";

    fn request_with(text: &str) -> (PathBuf, BuildRequest) {
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-preinstallimage-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("_preinstallimage"), text).unwrap();
        let request = super::super::test_request(
            "_preinstallimage",
            dir.clone(),
            "x86_64",
            "openSUSE:Factory",
        );
        (dir, request)
    }

    fn dep(name: &str, hdrmd5: Option<&str>) -> buildcrab_core::contract::DependencyRef {
        let dep = buildcrab_core::contract::DependencyRef::new(name)
            .unwrap()
            .with_location(format!("deps/{name}.rpm"))
            .unwrap();
        match hdrmd5 {
            Some(hdrmd5) => dep.with_hdrmd5(hdrmd5).unwrap(),
            None => dep,
        }
    }

    fn request_with_deps(
        text: &str,
        deps: Vec<buildcrab_core::contract::DependencyRef>,
    ) -> (PathBuf, BuildRequest) {
        let (dir, request) = request_with(text);
        (
            dir,
            request
                .with_dependencies(deps.into_iter().collect())
                .unwrap(),
        )
    }

    const BASH_MD5: &str = "0123456789abcdef0123456789abcdef";
    const COREUTILS_MD5: &str = "fedcba9876543210fedcba9876543210";

    #[test]
    fn declare_and_plan_model_name_requires_and_ignore() {
        let (_dir, request) = request_with_deps(RECIPE, vec![dep("bash", Some(BASH_MD5))]);
        let backend = PreinstallImageBackend::new();
        assert!(backend.claimed().is_empty());
        let declared = backend.declare(&request).unwrap();
        let deps: Vec<&str> = declared
            .dependencies
            .iter()
            .map(|dep| dep.name.as_str())
            .collect();
        assert_eq!(deps, ["bash"]);
        let plan = backend
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let step_ids: Vec<&str> = plan
            .build_steps()
            .iter()
            .map(|step| step.id.as_str())
            .collect();
        assert_eq!(
            step_ids,
            [
                "preinstallimage-records",
                "preinstallimage-tar",
                "preinstallimage-info",
                "preinstallimage-compress"
            ]
        );
        assert_eq!(plan.artifact_specs().len(), 2);
        assert!(
            plan.artifact_specs()[0]
                .pattern()
                .ends_with("preinstallimage.tar.{zst,gz}"),
            "publisher artifact is the stock zstd/gzip name: {}",
            plan.artifact_specs()[0].pattern()
        );
        assert_eq!(declared.outputs[0].name, "preinstallimage.tar");
    }

    fn declared_deps(text: &str) -> Vec<String> {
        let (_dir, request) = request_with(text);
        PreinstallImageBackend::new()
            .declare(&request)
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| match &dep.constraint {
                Some(constraint) => format!("{} {constraint}", dep.name),
                None => dep.name.clone(),
            })
            .collect()
    }

    #[test]
    fn nameless_recipe_declares_and_plans_like_stock() {
        // The Factory preinstallimage-base/minimal shape:
        // BuildRequires and #!BuildIgnore only, the OBS
        // package name supplying the identity upstream.
        // Stock builds it as-is; the parsed name is unused
        // in declaration and plan, so absence declares the
        // same dependencies and plans the same steps.
        let text = "BuildRequires: bash coreutils\n#!BuildIgnore: coreutils\n";
        assert_eq!(declared_deps(text), ["bash"]);
        let (_dir, request) = request_with_deps(text, vec![dep("bash", Some(BASH_MD5))]);
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        assert_eq!(plan.build_steps().len(), 4);
        // An indented Name is not a keyword to stock, so
        // the recipe is nameless and declares the same way.
        assert_eq!(
            declared_deps("  Name: base\nBuildRequires: bash\n"),
            ["bash"]
        );
    }

    #[test]
    fn stock_dep_shapes_declare_as_stock_parses_them() {
        // Stock Build::Rpm lowercases the keyword and
        // splits the dependency list on commas and
        // whitespace: a comma list declares the bare
        // names, and a lowercase ignore drops its package
        // instead of being read as a comment.
        assert_eq!(
            declared_deps("Name: base\nBuildRequires: bash, coreutils\n#!buildignore: coreutils\n"),
            ["bash"]
        );
        assert_eq!(
            declared_deps("name: base\nbuildrequires: bash,coreutils, grep,\n"),
            ["bash", "coreutils", "grep"]
        );
        // The stock aliases carry the same packdeps
        // semantics: BuildPrereq and #!BuildRequires add
        // dependencies, BuildConflicts and
        // #!BuildConflicts drop them like #!BuildIgnore.
        assert_eq!(
            declared_deps(
                "Name: base\nBuildPrereq: bash\n#!BuildRequires: coreutils, grep\n\
                 #!BuildConflicts: grep\nBuildConflicts: coreutils\n"
            ),
            ["bash"]
        );
        // Whitespace before the colon and a capability
        // name are stock shapes; the name is the first
        // token of its value.
        assert_eq!(
            declared_deps(
                "Name: base extra\nBuildRequires : pkgconfig(foo), bash\n\
                 #!BuildIgnore : bash\n"
            ),
            ["pkgconfig(foo)"]
        );
        // A version constraint declares as the opaque
        // constraint, stock =>/=< spellings normalised as
        // stock normalises them; the same name under two
        // constraints declares both, and a rich entry
        // declares verbatim.
        assert_eq!(
            declared_deps(
                "Name: base\nBuildRequires: bash >= 5, gcc => 12 make =< 4 pkgconfig(foo) < 2\n"
            ),
            ["bash >= 5", "gcc >= 12", "make <= 4", "pkgconfig(foo) < 2"]
        );
        assert_eq!(
            declared_deps("Name: base\nBuildRequires: bash >= 5 bash < 7 (alpha or beta >= 1)\n"),
            ["bash >= 5", "bash < 7", "(alpha or beta >= 1)"]
        );
        // A bare-name drop removes a constrained
        // declaration of the same name with it.
        assert_eq!(
            declared_deps("Name: base\nBuildRequires: bash >= 5 coreutils\n#!BuildIgnore: bash\n"),
            ["coreutils"]
        );
        // Stock anchors the keyword: an indented tag line
        // is not a keyword and an indented directive is a
        // comment, so neither declares nor drops.
        assert_eq!(
            declared_deps(
                "Name: base\n  BuildRequires: bash\n #!BuildIgnore: coreutils\n\
                 BuildRequires: coreutils\n  Version: 1\n"
            ),
            ["coreutils"]
        );
    }

    #[test]
    fn unmodelled_shapes_refuse_by_name() {
        for (text, needle) in [
            (format!("{RECIPE}Version: 1\n"), "tag is not modelled"),
            (format!("%if 1\n{RECIPE}%endif\n"), "conditional"),
            // A constrained or rich drop is conditional;
            // the declaration carries no such form.
            (
                "Name: base\nBuildRequires: bash\n#!BuildIgnore: bash >= 5\n".into(),
                "constraint",
            ),
            (
                "Name: base\nBuildRequires: bash\n#!BuildIgnore: (bash or coreutils)\n".into(),
                "rich",
            ),
            // Stock drops a positive qualifier-matching
            // dependency, keeps a non-matching one and
            // every positively qualified one with no
            // recorded target, and inverts both for a
            // negated qualifier, so no qualifier reading
            // declares the resolved set.
            (
                RECIPE.replace("bash coreutils", "bash [x86_64]"),
                "qualifier",
            ),
            (
                RECIPE.replace("bash coreutils", "bash [home:bar]"),
                "qualifier",
            ),
            // Stock tokenises != into three bogus
            // dependencies; doubled operators and a
            // versionless constraint are likewise refused.
            (RECIPE.replace("bash coreutils", "bash != 5"), "!="),
            (RECIPE.replace("bash coreutils", "bash == 5"), "constraint"),
            (RECIPE.replace("bash coreutils", "bash >="), "constraint"),
            (
                RECIPE.replace("bash coreutils", "(bash or coreutils) [x86_64]"),
                "qualifier",
            ),
            // Comma shapes stock tokenises into bogus
            // dependencies refuse instead of declaring
            // cleanly.
            (
                RECIPE.replace("bash coreutils", "(bash or coreutils), grep"),
                "comma",
            ),
            (RECIPE.replace("bash coreutils", "bash,>=,5"), "comma"),
            (RECIPE.replace("bash coreutils", "bash, >= 5"), "comma"),
            (RECIPE.replace("bash coreutils", "bash >= , 5"), "comma"),
            (
                RECIPE.replace("bash coreutils", "(bash without coreutils without grep)"),
                "rich",
            ),
            (RECIPE.replace("bash coreutils", "bash >=, 5"), "comma"),
            (
                RECIPE.replace("bash coreutils", "pkgconfig(foo,bar)"),
                "comma",
            ),
            // Rich grammar: mixed operators, a dangling
            // operator, and a missing operator refuse.
            (
                RECIPE.replace("bash coreutils", "(bash and coreutils or grep)"),
                "rich",
            ),
            (RECIPE.replace("bash coreutils", "(bash or)"), "rich"),
            (RECIPE.replace("bash coreutils", "(bash coreutils)"), "rich"),
            // A drop naming a rich atom changes the
            // expression stock resolves; it refuses.
            (
                "Name: base\nBuildRequires: (bash or coreutils) grep\n#!BuildIgnore: bash\n".into(),
                "rich dependency atom",
            ),
            // Credential-shaped constraint versions refuse.
            (
                RECIPE.replace("bash coreutils", "bash >= user:secret"),
                "constraint",
            ),
            // Absent Name: accepts like stock, but the
            // rest of the shape still refuses by name: an
            // unmodelled tag, no declared dependency, a
            // repeated or empty Name:.
            (
                "BuildRequires: bash\nVersion: 1\n".into(),
                "tag is not modelled",
            ),
            ("#!BuildIgnore: bash\n".into(), "declares no BuildRequires"),
            (
                "Name: base\nName: other\nBuildRequires: bash\n".into(),
                "repeats Name",
            ),
            ("Name:\nBuildRequires: bash\n".into(), "Name"),
            // Unknown #! directives refuse by name: stock
            // acts on AlsoNative/OnlyNative native lists,
            // BuildConstraint/BuildTarget dispatch,
            // RemoteAsset materialisation, and bare
            // ForceMultiVersion/NativeBuild/NoUseForBuild
            // scheduler flags, none of which the
            // declaration contract can carry, so silently
            // ignoring one would declare a different
            // recipe. A modelled directive without its
            // colon value is likewise not a modelled shape.
            (format!("{RECIPE}#!AlsoNative: gcc\n"), "AlsoNative"),
            (format!("{RECIPE}#!OnlyNative: make\n"), "OnlyNative"),
            (
                format!("{RECIPE}#!BuildConstraint: kernel\n"),
                "BuildConstraint",
            ),
            (format!("{RECIPE}#!BuildTarget: x86_64\n"), "BuildTarget"),
            (
                format!("{RECIPE}#!ForceMultiVersion\n"),
                "ForceMultiVersion",
            ),
            (format!("{RECIPE}#!NativeBuild\n"), "NativeBuild"),
            (format!("{RECIPE}#!NoUseForBuild\n"), "NoUseForBuild"),
            (
                format!("{RECIPE}#!RemoteAsset: https://example.invalid/a.tar\n"),
                "RemoteAsset",
            ),
            (format!("{RECIPE}#!RemoteAsset\n"), "RemoteAsset"),
            (format!("{RECIPE}#!BuildIgnore\n"), "BuildIgnore"),
            // Leading ! is the stock conflict packdep form,
            // not a bare name, in either list.
            (
                RECIPE.replace("bash coreutils", "!bash coreutils"),
                "bare name",
            ),
            (
                "Name: base\nBuildRequires: bash\n#!BuildIgnore: !bash\n".into(),
                "bare name",
            ),
            // An indented conditional is still a keyword
            // shape stock acts on (an indented Name is not
            // one and declares nameless, judged above).
            (format!("  %if 1\n{RECIPE}%endif\n"), "conditional"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = PreinstallImageBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The corpus fixtures stay modelled shapes the
        // backend declares.
        let hello = include_str!(
            "../../../tests/obs-harness/corpus/preinstallimage/\
             buildcrab-hello/_preinstallimage"
        );
        assert_eq!(declared_deps(hello), ["bash", "coreutils"]);
        let extra = include_str!(
            "../../../tests/obs-harness/corpus/preinstallimage/\
             buildcrab-extra/_preinstallimage"
        );
        assert_eq!(declared_deps(extra), ["bash", "coreutils"]);
        let unresolvable = include_str!(
            "../../../tests/obs-harness/corpus/preinstallimage/\
             buildcrab-unresolvable/_preinstallimage"
        );
        assert_eq!(
            declared_deps(unresolvable),
            ["buildcrab-nonexistent-dependency"]
        );
        assert!(PreinstallImageBackend::new().claimed().is_empty());
    }

    #[test]
    fn archive_and_info_steps_carry_the_stock_shape() {
        // Resolved out of name order, with a staged-only
        // dependency that installs nothing: the info lines
        // are `<hdrmd5>  <package>` in package-name order
        // for the installed set only, as stock writes them
        // from its `.preinstall_image/` records.
        let (_dir, request) = request_with_deps(
            RECIPE,
            vec![
                dep("coreutils", Some(COREUTILS_MD5)),
                dep("bash", Some(BASH_MD5)),
                dep("staged", None).with_noinstall(true),
            ],
        );
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let info_args = plan.build_steps()[2].command.args();
        assert!(
            info_args
                .iter()
                .any(|arg| *arg
                    == format!("{BASH_MD5}  bash\n{COREUTILS_MD5}  coreutils\n").as_str()),
            "info content is hdrmd5 lines in name order: {info_args:?}"
        );
        // The tar step enumerates the stock top-level set:
        // `.build*` excluded with the kernel/hostarch/
        // initrd/console entries packaged, the stock cache
        // and pseudo-filesystem entries excluded, and the
        // engine layout directories excluded under the
        // default layout. The archive is uncompressed; the
        // compression step models the stock zstd/gzip
        // choice.
        let tar_args = plan.build_steps()[1].command.args();
        let script = tar_args
            .iter()
            .find(|arg| arg.contains("topdirs"))
            .expect("tar step carries the enumeration script");
        for needle in [
            ".build.kernel.*|.build.hostarch.*|.build.initrd.*|.build.console.*",
            ".build*|.init_b_cache|.preinstallimage*|.srcfiles*|.pkgs|.rpm-cache|installed-pkg|proc|sys|deps|.sccache|.sccache-archive.tar",
            "--anchored",
            "--exclude=^$path",
            "bsdtar --format pax --chroot",
            "--one-file-system",
        ] {
            assert!(script.contains(needle), "tar script carries {needle}");
        }
        assert!(
            !script.contains("-czf"),
            "the tar itself is uncompressed, as stock"
        );
        for needle in ["OTHER", "SOURCES"] {
            assert!(
                tar_args.iter().any(|arg| *arg == needle),
                "tar must exclude layout dir {needle} under the default layout"
            );
        }
        let compress_args = plan.build_steps()[3].command.args();
        assert!(
            compress_args
                .iter()
                .any(|arg| arg.contains("command -v zstd")
                    && arg.contains("zstd --no-progress --rm -19 -T0")
                    && arg.contains("gzip \"$1\"")),
            "compression models the stock zstd/gzip choice: {compress_args:?}"
        );
    }

    #[test]
    fn info_refuses_unrecorded_duplicated_or_empty_closure() {
        // No solver header md5: stock records it while
        // installing and fails without it; the modelled
        // core refuses instead of inventing an info line.
        // A duplicated package and an empty installed set
        // refuse the same way.
        for (deps, needle) in [
            (vec![dep("bash", None)], "no solver header md5"),
            (
                vec![
                    dep("bash", Some(BASH_MD5)),
                    dep("bash", Some(COREUTILS_MD5))
                        .with_location("deps/bash.rpm")
                        .unwrap(),
                ],
                "resolves twice",
            ),
            (vec![], "installs no package"),
            (
                vec![dep("bash", Some(BASH_MD5)).with_noinstall(true)],
                "installs no package",
            ),
            (
                vec![dep("libfoo.so.6()(64bit)", Some(BASH_MD5))],
                "not a bare package name",
            ),
            (
                vec![dep(".hidden", Some(BASH_MD5))],
                "not a bare package name",
            ),
        ] {
            let (_dir, request) = request_with_deps(RECIPE, deps);
            let error = PreinstallImageBackend::new()
                .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
                .unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn records_script_executes_the_stock_shape() {
        // Execute the planned records script against a
        // fixture root with a stub rpm answering the
        // rpmdb query: the record files carry the stock
        // `<hdrmd5> <name>-<evr> <buildtime>-<arch>` shape
        // (epoch only when recorded non-zero, release,
        // buildtime, and arch omitted or zeroed when
        // unrecorded), a stale record clears (dotfiles
        // included), a symlinked or regular-file records
        // path is replaced rather than followed, and a
        // missing, duplicated, or
        // mismatched rpmdb identity refuses by name.
        let (_dir, request) = request_with_deps(
            RECIPE,
            vec![
                dep("coreutils", Some(COREUTILS_MD5)),
                dep("bash", Some(BASH_MD5)),
            ],
        );
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let records_args = plan.build_steps()[0].command.args();
        // Positional pairs ride in package-name order,
        // the info file's set and order.
        assert_eq!(
            &records_args[records_args.len() - 4..],
            ["bash", BASH_MD5, "coreutils", COREUTILS_MD5]
        );
        let script = records_args
            .iter()
            .find(|arg| arg.contains(".preinstall_image"))
            .expect("records step carries the script")
            .resolve("");
        let root = std::env::temp_dir().join(format!(
            "buildcrab-preinstallimage-records-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let stub = root.join("stub-bin");
        std::fs::create_dir_all(&stub).unwrap();
        std::fs::write(
            stub.join("rpm"),
            "#!/bin/sh\n\
             for arg in \"$@\"; do pkg=$arg; done\n\
             case \"$pkg\" in\n\
             bash) printf 'bash\\t(none)\\t5.2\\t1.1\\t1700000000\\tx86_64\\n' ;;\n\
             coreutils) printf 'coreutils\\t2\\t9.5\\t2\\t1700000001\\tnoarch\\n' ;;\n\
             plain) printf 'plain\\t0\\t1.0\\t(none)\\t(none)\\t(none)\\n' ;;\n\
             multi) printf 'multi\\t(none)\\t1\\t1\\t1\\tx86_64\\nmulti\\t(none)\\t1\\t1\\t1\\ti686\\n' ;;\n\
             mismatch) printf 'other\\t(none)\\t1\\t1\\t1\\tx86_64\\n' ;;\n\
             *) exit 1 ;;\n\
             esac\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(stub.join("rpm"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let run = |pairs: &[&str], path: &std::path::Path| {
            std::process::Command::new("/bin/sh")
                .args(["-c", &script, "sh", root.to_str().unwrap()])
                .args(pairs)
                .env("PATH", path)
                .output()
                .unwrap()
        };
        let path = format!(
            "{}:{}",
            stub.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let path = std::path::Path::new(&path);
        // A stale record from a previous root clears,
        // dotfiles included: the whole records directory
        // goes, not just its non-dot glob.
        std::fs::create_dir_all(root.join(".preinstall_image")).unwrap();
        std::fs::write(root.join(".preinstall_image/stale"), "stale\n").unwrap();
        std::fs::write(root.join(".preinstall_image/.hidden"), "stale\n").unwrap();
        let output = run(
            &[
                "bash",
                BASH_MD5,
                "coreutils",
                COREUTILS_MD5,
                "plain",
                BASH_MD5,
            ],
            path,
        );
        assert!(
            output.status.success(),
            "records script: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(root.join(".preinstall_image/bash")).unwrap(),
            format!("{BASH_MD5} bash-5.2-1.1 1700000000-x86_64\n")
        );
        assert_eq!(
            std::fs::read_to_string(root.join(".preinstall_image/coreutils")).unwrap(),
            format!("{COREUTILS_MD5} coreutils-2:9.5-2 1700000001-noarch\n")
        );
        assert_eq!(
            std::fs::read_to_string(root.join(".preinstall_image/plain")).unwrap(),
            format!("{BASH_MD5} plain-1.0 0\n")
        );
        assert!(!root.join(".preinstall_image/stale").exists());
        assert!(!root.join(".preinstall_image/.hidden").exists());
        // A symlinked records directory is replaced, and
        // the link target gains no records.
        std::fs::remove_dir_all(root.join(".preinstall_image")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::fs::write(root.join("elsewhere/keep"), "keep\n").unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join(".preinstall_image")).unwrap();
        let output = run(&["bash", BASH_MD5], path);
        assert!(
            output.status.success(),
            "records symlink script: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(root.join(".preinstall_image/bash").is_file());
        assert!(!root.join("elsewhere/bash").exists());
        assert!(root.join("elsewhere/keep").is_file());
        // A regular file at the records path is removed
        // whole and recreated as the records directory.
        std::fs::remove_dir_all(root.join(".preinstall_image")).unwrap();
        std::fs::write(root.join(".preinstall_image"), "stale\n").unwrap();
        let output = run(&["bash", BASH_MD5], path);
        assert!(
            output.status.success(),
            "records regular-file script: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(root.join(".preinstall_image/bash").is_file());
        // Missing, duplicated, and mismatched rpmdb
        // identities refuse by name; a root without rpm
        // refuses before writing anything.
        for (pkg, needle) in [
            ("absent", "is not in the installed root rpmdb"),
            ("multi", "resolves more than once"),
            ("mismatch", "identity does not match"),
        ] {
            let output = run(&[pkg, BASH_MD5], path);
            assert!(!output.status.success(), "{pkg} must refuse");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(needle),
                "{pkg} refusal: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let output = run(&["bash", BASH_MD5], &root.join("no-bin"));
        assert!(!output.status.success(), "no rpm must refuse");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("root carries no rpm"),
            "no-rpm refusal: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn tar_script_executes_the_stock_set() {
        // Execute the planned tar script against a fixture
        // root: nested layout-named directories are root
        // content and stay, the engine staging tree and
        // layout directories stay out, the packaged
        // `.build.kernel.*` entry stays in, and a root with
        // no dot entry still tars. A glob-character entry
        // refuses instead of tarring wrongly.
        let (_dir, request) = request_with_deps(RECIPE, vec![dep("bash", Some(BASH_MD5))]);
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let script = plan.build_steps()[1]
            .command
            .args()
            .iter()
            .find(|arg| arg.contains("topdirs"))
            .expect("tar step carries the enumeration script")
            .resolve("");
        let root = std::env::temp_dir().join(format!(
            "buildcrab-preinstallimage-tar-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for dir in [
            "etc",
            "usr/share/doc/OTHER",
            "opt/home/abuild",
            "x/usr/src/packages",
            "home/abuild",
            "usr/src/packages",
            ".sccache-archive.tar",
            "OTHER",
            "SOURCES",
            "deps",
            ".sccache",
            ".build.kernel.1",
            ".build.foo",
            "proc",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join("file"), "x").unwrap();
        }
        let run = |script: &str, root: &std::path::Path| {
            std::process::Command::new("sh")
                .args([
                    "-c",
                    script,
                    "sh",
                    "OTHER/preinstallimage.tar",
                    root.to_str().unwrap(),
                    "OTHER",
                    "SOURCES",
                    "usr/src/packages",
                    "home/abuild",
                ])
                .output()
                .unwrap()
        };
        // The script chooses its tool by root presence of
        // /usr/bin/bsdtar, an absolute path the fixture root
        // cannot fake, so the native run covers whichever
        // branch this host carries. Where GNU tar is also
        // installed, a second run with the bsdtar probe
        // pointed at a nonexistent path pins the GNU branch
        // against the same fixture, so both branches execute
        // in one run on such hosts. Hosts without GNU tar
        // (macOS, whose tar is bsdtar) cover the bsdtar
        // branch natively and skip the forced leg.
        let assert_stock_set = |script: &str| {
            let output = run(script, &root);
            assert!(
                output.status.success(),
                "tar script: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let listing = std::process::Command::new("tar")
                .args([
                    "-tf",
                    root.join("OTHER/preinstallimage.tar").to_str().unwrap(),
                ])
                .output()
                .unwrap();
            let listing = String::from_utf8(listing.stdout).unwrap();
            for kept in [
                "etc/file",
                "usr/share/doc/OTHER/file",
                // Slash-pattern namesakes: only the anchored
                // layout paths drop, nested copies stay.
                "opt/home/abuild/file",
                "x/usr/src/packages/file",
                ".build.kernel.1/file",
            ] {
                assert!(listing.contains(kept), "kept {kept}: {listing}");
            }
            for dropped in [
                "OTHER/file",
                "SOURCES/file",
                "deps/file",
                ".sccache/file",
                ".sccache-archive.tar/file",
                "home/abuild/file",
                "usr/src/packages/file",
                ".build.foo/file",
                "proc/file",
            ] {
                assert!(
                    !listing.lines().any(|line| line == dropped),
                    "dropped {dropped}: {listing}"
                );
            }
        };
        assert_stock_set(&script);
        let gnu_tar = std::process::Command::new("tar")
            .arg("--version")
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains("GNU tar"))
            .unwrap_or(false);
        if gnu_tar {
            let gnu_script =
                script.replace("test -x /usr/bin/bsdtar", "test -x /nonexistent-bsdtar");
            assert_ne!(
                gnu_script, script,
                "bsdtar probe shape changed; update the forced-GNU leg"
            );
            assert_stock_set(&gnu_script);
        }
        // No dot entry at all: the unmatched `.*` glob is
        // skipped, not tarred literally.
        let bare = root.join("bare");
        std::fs::create_dir_all(bare.join("etc")).unwrap();
        std::fs::create_dir_all(bare.join("OTHER")).unwrap();
        std::fs::write(bare.join("etc/file"), "x").unwrap();
        let output = run(&script, &bare);
        assert!(
            output.status.success(),
            "bare root tar script: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // A glob-character, backslash, or whitespace
        // top-level entry refuses instead of tarring
        // wrongly. The refusal message is asserted, not
        // just the failure, and the `a`/`b` siblings exist:
        // without the whitespace alternative the `a b`
        // entry would word-split onto those siblings and
        // tar would succeed, so a bare failure assert would
        // pass on tar erroring over missing split parts
        // instead of on the refusal.
        for sibling in ["a", "b"] {
            std::fs::write(root.join(sibling), "x").unwrap();
        }
        for entry in ["[abc]", "a\\b", "a*b", "a?b", "a b"] {
            std::fs::write(root.join(entry), "x").unwrap();
            let output = run(&script, &root);
            assert!(!output.status.success(), "{entry} entry must refuse");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(
                    "preinstallimage root entry carries whitespace or a glob character; refusing"
                ),
                "{entry} refusal message: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::remove_file(root.join(entry)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }
    #[cfg(unix)]
    #[test]
    fn compress_script_models_stock_zstd_gzip_choice() {
        // The stock choice, judged in the root closure:
        // zstd present compresses with zstd, absent
        // falls back to gzip, neither fails closed, and
        // a failing zstd never falls through to gzip.
        // Exactly one archive name survives each shape.
        let (_dir, request) = request_with_deps(RECIPE, vec![dep("bash", Some(BASH_MD5))]);
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let script = plan.build_steps()[3]
            .command
            .args()
            .iter()
            .find(|arg| arg.contains("command -v zstd"))
            .expect("compress script")
            .to_string();
        let run = |tools: &[(&str, &str)]| {
            let dir = std::env::temp_dir().join(format!(
                "buildcrab-preinstallimage-compress-{}-{:?}-{}",
                std::process::id(),
                std::thread::current().id(),
                tools
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>()
                    .join("-")
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let bin = dir.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            // rm is the one unconditional external tool.
            let rm = ["/bin/rm", "/usr/bin/rm"]
                .into_iter()
                .find(|path| std::path::Path::new(path).exists())
                .expect("host rm");
            std::os::unix::fs::symlink(rm, bin.join("rm")).unwrap();
            for (name, body) in tools {
                let path = bin.join(name);
                std::fs::write(&path, body).unwrap();
                std::fs::set_permissions(
                    &path,
                    std::os::unix::fs::PermissionsExt::from_mode(0o755),
                )
                .unwrap();
            }
            let archive = dir.join("preinstallimage.tar");
            std::fs::write(&archive, b"tar-bytes").unwrap();
            // Stale archives from an earlier shape go first.
            std::fs::write(dir.join("preinstallimage.tar.zst"), b"stale").unwrap();
            std::fs::write(dir.join("preinstallimage.tar.gz"), b"stale").unwrap();
            let output = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&script)
                .arg("sh")
                .arg(&archive)
                .env("PATH", &bin)
                .output()
                .unwrap();
            let names: Vec<String> = [
                "preinstallimage.tar",
                "preinstallimage.tar.zst",
                "preinstallimage.tar.gz",
            ]
            .into_iter()
            .filter(|name| dir.join(name).exists())
            .map(str::to_owned)
            .collect();
            let _ = std::fs::remove_dir_all(&dir);
            (output, names)
        };
        let zstd =
            "#!/bin/sh\nfor last; do :; done\nprintf zstd > \"$last.zst\"\nrm -f \"$last\"\n";
        let gzip = "#!/bin/sh\nfor last; do :; done\nprintf gzip > \"$last.gz\"\nrm -f \"$last\"\n";
        let (output, names) = run(&[("zstd", zstd), ("gzip", gzip)]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(names, ["preinstallimage.tar.zst"]);
        assert!(String::from_utf8_lossy(&output.stdout).contains("using 'zstd'"));
        let (output, names) = run(&[("gzip", gzip)]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(names, ["preinstallimage.tar.gz"]);
        assert!(String::from_utf8_lossy(&output.stdout).contains("using 'gzip'"));
        let (output, _names) = run(&[]);
        assert!(!output.status.success(), "neither tool must fail closed");
        let (output, _names) = run(&[("zstd", "#!/bin/sh\nexit 3\n"), ("gzip", gzip)]);
        assert!(
            !output.status.success(),
            "failing zstd must not fall through to gzip"
        );
    }

    #[test]
    fn declared_epoch_arms_the_reproducible_profile() {
        // Epoch-less: the stock shape exactly, no step
        // environment, stock -T0 compression, no clamp.
        let (_dir, request) = request_with_deps(RECIPE, vec![dep("bash", Some(BASH_MD5))]);
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for step in plan.build_steps() {
            assert!(step.env.is_empty(), "{} env", step.id);
        }
        for step in plan.install().steps() {
            assert!(step.env.is_empty(), "install {} env", step.id);
        }
        let script = |plan: &BuildPlan, id: &str| {
            plan.build_steps()
                .iter()
                .find(|step| step.id == id)
                .unwrap_or_else(|| panic!("step {id}"))
                .command
                .args()
                .iter()
                .map(|arg| arg.resolve(""))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert!(script(&plan, "preinstallimage-tar").contains("bsdtar --format pax --chroot -cf"));
        assert!(!script(&plan, "preinstallimage-tar").contains("--clamp-mtime"));
        assert!(
            plan.build_steps()
                .iter()
                .all(|step| step.normalize_tar_xattrs.is_none()),
            "epoch-less plan declares no xattr ordering"
        );
        assert!(
            plan.build_steps()
                .iter()
                .find(|step| step.id == "preinstallimage-records")
                .is_some_and(|step| step.umask.is_none()),
            "epoch-less records declare no umask"
        );
        let compress = script(&plan, "preinstallimage-compress");
        assert!(
            compress.contains("zstd --no-progress --rm -19 -T0"),
            "{compress}"
        );
        assert!(compress.contains("gzip \"$1\""), "{compress}");
        assert!(!compress.contains("gzip -n"), "{compress}");
        let info = script(&plan, "preinstallimage-info");
        assert!(info.contains("rm -f"), "{info}");
        assert!(info.contains("set -C"), "{info}");
        // The regular non-symlink postcondition holds
        // epoch-less too, independently of timestamp
        // handling.
        assert!(info.contains("test -f"), "{info}");
        assert!(info.contains("test ! -L"), "{info}");
        assert!(!info.contains("chmod"), "{info}");
        assert!(!info.contains("touch"), "{info}");

        // Explicit zero epoch: the profile and sorted
        // tar branch arm at zero, so the records step
        // pins the canonical umask beside them; the
        // closure install steps arm none on zero.
        let zero = request.clone().with_source_date_epoch(0).unwrap();
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&zero, ExecutionMode::EngineRoot))
            .unwrap();
        assert!(
            plan.install()
                .steps()
                .iter()
                .all(|step| step.umask.is_none()),
            "epoch-zero install steps declare no umask"
        );
        assert!(
            plan.build_steps()
                .iter()
                .find(|step| step.id == "preinstallimage-records")
                .is_some_and(|step| step.umask == Some(0o022)),
            "epoch-zero records pin the canonical umask"
        );
        assert!(
            script(&plan, "preinstallimage-tar").contains("--mtime=@0"),
            "epoch-zero tar clamps at zero"
        );

        // Declared epoch: every step carries the canonical
        // environment, install steps included, the tar
        // spelling clamps member mtimes with numeric
        // owners under GNU tar only (bytewise sort, pax
        // atime/ctime deleted, ACLs and payload extended
        // attributes archived, no bsdtar fallback),
        // zstd pins to one thread, gzip drops its header
        // name/mtime, and the writer-owned artifacts pin
        // mode and epoch mtime.
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        for step in plan.install().steps().iter().chain(plan.build_steps()) {
            for (key, expected) in [
                ("SOURCE_DATE_EPOCH", "1767225600"),
                ("TZ", "UTC"),
                ("LC_ALL", "C.UTF-8"),
                ("HOSTNAME", "reproducible"),
                ("PYTHONHASHSEED", "0"),
            ] {
                assert_eq!(
                    step.env.get(key).map(|value| value.resolve("")),
                    Some(expected.to_owned()),
                    "{} {key}",
                    step.id
                );
            }
        }
        assert!(
            plan.build_steps()
                .iter()
                .find(|step| step.id == "preinstallimage-records")
                .is_some_and(|step| step.umask == Some(0o022)),
            "records modes pin under epoch"
        );
        let tar = script(&plan, "preinstallimage-tar");
        for needle in [
            "--sort=name",
            "--numeric-owner",
            "--mtime=@1767225600",
            "--clamp-mtime",
            "--pax-option=delete=atime,delete=ctime",
            "--acls",
            "--xattrs",
            "--xattrs-include='user.*'",
            "--xattrs-include=security.capability",
            "preinstallimage root carries no GNU tar; refusing to tar under a declared source_date_epoch",
        ] {
            assert!(tar.contains(needle), "tar script carries {needle}: {tar}");
        }
        assert!(
            !tar.contains("bsdtar"),
            "profile tar carries no bsdtar fallback: {tar}"
        );
        // GNU tar spells no sort for a member's
        // extended attributes, so the profile tar step
        // declares the executor-side ordering of the
        // archive's pax attribute records; no other
        // step declares it.
        for step in plan.build_steps() {
            let expected =
                (step.id == "preinstallimage-tar").then_some("/OTHER/preinstallimage.tar");
            assert_eq!(
                step.normalize_tar_xattrs
                    .as_ref()
                    .map(|archive| archive.as_str()),
                expected,
                "{} xattr ordering",
                step.id
            );
        }
        let info = script(&plan, "preinstallimage-info");
        assert!(info.contains("set -C"), "{info}");
        assert!(info.contains("chmod 0644"), "{info}");
        assert!(info.contains("touch -d @1767225600"), "{info}");
        let compress = script(&plan, "preinstallimage-compress");
        assert!(
            compress.contains("zstd --no-progress --rm -19 -T1"),
            "{compress}"
        );
        assert!(!compress.contains("-T0"), "{compress}");
        assert!(compress.contains("gzip -n \"$1\""), "{compress}");
        assert!(compress.contains("chmod 0644"), "{compress}");
        assert!(compress.contains("touch -d @1767225600"), "{compress}");

        // Declared jobs set the compression thread count,
        // epoch or not: the field is honoured, never
        // silently ignored.
        let request = request.with_jobs(std::num::NonZeroU32::new(4).unwrap());
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let compress = script(&plan, "preinstallimage-compress");
        assert!(
            compress.contains("zstd --no-progress --rm -19 -T4"),
            "{compress}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn profile_tar_script_is_perturbed_rerun_identical() {
        // Writer-level perturbed rerun: two roots with the
        // same declared content, created in opposite
        // order, with differing newer mtimes, directory
        // mtimes, timezone, and locale, tar to identical
        // bytes under the profile (older intentional
        // mtimes preserved by the clamp), payload
        // extended attributes, file capabilities, and
        // POSIX ACLs included where the host filesystem
        // and privileges carry them. The attributes are
        // set in opposite order on the two sides, so a
        // filesystem listing them in set order hands GNU
        // tar opposite listxattr orders; the executor
        // ordering the profile declares then sorts the
        // archive's pax attribute records before the
        // bytes compare. Hosts without GNU tar skip the
        // equality leg and cover the refusal below
        // instead.
        let gnu_tar = std::process::Command::new("tar")
            .arg("--version")
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).contains("GNU tar"))
            .unwrap_or(false);
        if !gnu_tar {
            return;
        }
        let (_dir, request) = request_with_deps(RECIPE, vec![dep("bash", Some(BASH_MD5))]);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let script = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "preinstallimage-tar")
            .expect("tar step")
            .command
            .args()
            .iter()
            .find(|arg| arg.contains("topdirs"))
            .expect("tar step carries the enumeration script")
            .resolve("");
        let base = std::env::temp_dir().join(format!(
            "buildcrab-preinstallimage-repro-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let mut archives = Vec::new();
        let mut attribute_legs = Vec::new();
        for (side, order, newer, tz) in [
            (
                "a",
                ["zeta", "alpha", "mid"],
                "1900000000",
                "Pacific/Kiritimati",
            ),
            (
                "b",
                ["mid", "alpha", "zeta"],
                "1800000000",
                "America/New_York",
            ),
        ] {
            let root = base.join(side);
            std::fs::create_dir_all(root.join("usr/bin")).unwrap();
            std::fs::create_dir_all(root.join("OTHER")).unwrap();
            for name in order {
                std::fs::write(root.join("usr/bin").join(name), name).unwrap();
            }
            std::fs::write(root.join("etcfile"), "etc").unwrap();
            // Payload attributes archive under the profile;
            // a host filesystem or privilege set without
            // them skips that leg on both sides alike, and
            // the legs that landed are asserted present in
            // the archive below, never assumed.
            attribute_legs.push(set_payload_attributes(
                &root.join("usr/bin/alpha"),
                side == "b",
            ));
            let touch = |when: &str, path: &std::path::Path| {
                let status = std::process::Command::new("touch")
                    .args(["-d", &format!("@{when}"), path.to_str().unwrap()])
                    .status()
                    .unwrap();
                assert!(status.success(), "touch {path:?}");
            };
            touch("1500000000", &root.join("usr/bin/alpha"));
            touch(newer, &root.join("usr/bin/zeta"));
            touch(newer, &root.join("etcfile"));
            touch(newer, &root.join("usr/bin"));
            touch(newer, &root.join("usr"));
            let output = std::process::Command::new("sh")
                .args([
                    "-c",
                    &script,
                    "sh",
                    "OTHER/preinstallimage.tar",
                    root.to_str().unwrap(),
                    "OTHER",
                    "SOURCES",
                    "usr/src/packages",
                    "home/abuild",
                ])
                .env("TZ", tz)
                .env("LC_ALL", "C.UTF-8")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "profile tar script: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            buildcrab_core::tar_xattr::sort_tar_pax_xattr_records_under_root(
                &root,
                std::path::Path::new("OTHER/preinstallimage.tar"),
            )
            .unwrap();
            archives.push(std::fs::read(root.join("OTHER/preinstallimage.tar")).unwrap());
        }
        assert_eq!(archives[0], archives[1], "perturbed rerun tar bytes differ");
        assert_eq!(
            attribute_legs[0], attribute_legs[1],
            "attribute legs differ between perturbed sides"
        );
        let carries = |needle: &[u8]| {
            archives[0]
                .windows(needle.len())
                .any(|window| window == needle)
        };
        if attribute_legs[0].contains("user") {
            assert!(carries(b"user.payload"), "user attribute name archives");
            assert!(carries(b"declared"), "user attribute value archives");
        }
        if attribute_legs[0].contains("cap") {
            assert!(carries(b"security.capability"), "file capability archives");
        }
        if attribute_legs[0].contains("user") && attribute_legs[0].contains("cap") {
            // The multi-xattr member's records sort
            // bytewise by keyword whatever order the
            // filesystem listed the attributes in.
            let position = |needle: &[u8]| {
                archives[0]
                    .windows(needle.len())
                    .position(|window| window == needle)
                    .unwrap()
            };
            assert!(
                position(b"SCHILY.xattr.security.capability=")
                    < position(b"SCHILY.xattr.user.payload="),
                "xattr records sort by keyword"
            );
        }
        if attribute_legs[0].contains("acl") {
            assert!(carries(b"SCHILY.acl.access"), "POSIX ACL archives");
            assert!(carries(b"user:12345"), "named ACL user archives numeric");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    fn set_payload_attributes(path: &std::path::Path, reverse: bool) -> String {
        // Best effort through python3: a host without
        // python3, the filesystem support, or the
        // privilege for a leg skips it on both perturbed
        // sides alike. The returned leg names state what
        // actually landed, so the archive assertions
        // cover exactly those legs.
        let script = "import os, struct, sys
path = sys.argv[1]
reverse = sys.argv[2] == 'reverse'
legs = []
def user():
    os.setxattr(path, 'user.payload', b'declared')
    legs.append('user')
def cap():
    os.setxattr(path, 'security.capability',
                struct.pack('<IIIII', 0x02000001, 1 << 13, 0, 0, 0))
    legs.append('cap')
def acl():
    entries = [(1, 7, 0xffffffff), (2, 4, 12345), (4, 5, 0xffffffff),
               (8, 6, 54321), (16, 4, 0xffffffff), (32, 5, 0xffffffff)]
    os.setxattr(path, 'system.posix_acl_access',
                struct.pack('<I', 2) + b''.join(
                    struct.pack('<HHI', *entry) for entry in entries))
    legs.append('acl')
for leg in ([acl, cap, user] if reverse else [user, cap, acl]):
    try:
        leg()
    except Exception:
        pass
print(' '.join(sorted(legs)))";
        std::process::Command::new("python3")
            .args([
                "-c",
                script,
                path.to_str().unwrap_or_default(),
                if reverse { "reverse" } else { "forward" },
            ])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .unwrap_or_default()
    }

    #[cfg(unix)]
    #[test]
    fn profile_tar_script_refuses_a_root_without_gnu_tar() {
        // A root whose `tar` is not GNU tar refuses under a
        // declared epoch instead of falling back to an
        // ambient spelling; no archive is written.
        let (_dir, request) = request_with_deps(RECIPE, vec![dep("bash", Some(BASH_MD5))]);
        let request = request.with_source_date_epoch(1_767_225_600).unwrap();
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let script = plan
            .build_steps()
            .iter()
            .find(|step| step.id == "preinstallimage-tar")
            .expect("tar step")
            .command
            .args()
            .iter()
            .find(|arg| arg.contains("topdirs"))
            .expect("tar step carries the enumeration script")
            .resolve("");
        let base = std::env::temp_dir().join(format!(
            "buildcrab-preinstallimage-nognu-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        let bin = base.join("bin");
        std::fs::create_dir_all(root.join("usr")).unwrap();
        std::fs::create_dir_all(root.join("OTHER")).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(root.join("usr/file"), "x").unwrap();
        std::fs::write(
            bin.join("tar"),
            "#!/bin/sh\necho 'bsdtar 3.8.10 - libarchive 3.8.10'\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(bin.join("tar"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &script,
                "sh",
                "OTHER/preinstallimage.tar",
                root.to_str().unwrap(),
                "OTHER",
                "SOURCES",
                "usr/src/packages",
                "home/abuild",
            ])
            .env("PATH", path)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "non-GNU tar root must refuse under a declared epoch"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("preinstallimage root carries no GNU tar; refusing"),
            "refusal message: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !root.join("OTHER/preinstallimage.tar").exists(),
            "no archive is written on refusal"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
