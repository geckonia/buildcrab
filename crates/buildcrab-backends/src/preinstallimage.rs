//! Preinstallimage backend: tar the installed root and
//! write `preinstallimage.info` from the root rpmdb.
//!
//! Narrow core: the spec-like `_preinstallimage` recipe
//! carrying `Name:`, `BuildRequires:`, and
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
//! steps then record the installed package set from the
//! root rpmdb and tar the root as
//! `preinstallimage.tar.gz` under the layout other
//! directory, beside `preinstallimage.info`.
//! That archive and info shape is not yet stock parity:
//! stock tars the root uncompressed, writes
//! `<hdrmd5>  <package>` info lines from the installed
//! set, and compresses the tar on the host with
//! `zstd -19` (gzip without zstd), so the publisher sees
//! `preinstallimage.tar.zst` or `.tar.gz`. Compression
//! and info-file parity are corpus evidence, not a claim
//! made here: no entry is claimed and every
//! preinstallimage target refuses at the claimed-entry
//! check until a clean dual-run corpus leg claims it.

use buildcrab_core::backend::{
    BackendError, BuildCommand, BuildPlan, Declaration, Dependency, Input, InputSource, Output,
    PlanContext, RecipeBackend, recipe_inside_sources,
};
use buildcrab_core::contract::{BuildRequest, ExecutionMode};
use buildcrab_core::install::Step;
use buildcrab_core::runner::RunAs;
use buildcrab_core::runner::StepText;

use super::{
    IMAGE_DEPENDENCY_FLAGS, IMAGE_REQUEST_FIELDS, other_artifact_spec, read_recipe,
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
    name: String,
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
    let name = name.ok_or_else(|| {
        BackendError::InvalidRecipe("preinstallimage recipe carries no Name:".into())
    })?;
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

fn declaration(request: &BuildRequest, recipe: &PreinstallRecipe) -> Declaration {
    Declaration {
        inputs: vec![Input {
            name: "recipe".into(),
            source: InputSource::File(request.recipe().to_owned()),
        }],
        dependencies: recipe.requires.clone(),
        outputs: vec![
            Output {
                name: "preinstallimage.tar.gz".into(),
                kind: "preinstallimage".into(),
                name_is_placeholder: false,
            },
            Output {
                name: "preinstallimage.info".into(),
                kind: "preinstallimage-info".into(),
                name_is_placeholder: false,
            },
        ],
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
        IMAGE_REQUEST_FIELDS
    }

    fn supported_dependency_flags(&self) -> &'static [&'static str] {
        IMAGE_DEPENDENCY_FLAGS
    }

    fn validate_init(&self, request: &BuildRequest) -> Result<(), BackendError> {
        validate_image_init(request, "preinstallimage")?;
        if request.variant().is_some() {
            return Err(unsupported(
                "preinstallimage variant is not modelled; refusing".into(),
            ));
        }
        Ok(())
    }

    fn declare(&self, request: &BuildRequest) -> Result<Declaration, BackendError> {
        validate_recipe_name(request, "_preinstallimage")?;
        recipe_inside_sources(request)?;
        let recipe = parse_preinstallimage(&read_recipe(request)?)?;
        Ok(declaration(request, &recipe))
    }

    fn plan(&self, context: &PlanContext<'_>) -> Result<BuildPlan, BackendError> {
        let request = context.request();
        if context.mode() != ExecutionMode::EngineRoot {
            return Err(unsupported(format!(
                "preinstallimage does not support execution mode {}",
                context.mode().name()
            )));
        }
        validate_image_plan(request, "preinstallimage", &[], IMAGE_REQUEST_FIELDS)?;
        self.validate_init(request)?;
        validate_recipe_name(request, "_preinstallimage")?;
        recipe_inside_sources(request)?;
        let recipe = parse_preinstallimage(&read_recipe(request)?)?;
        let _ = &recipe.name;
        let other = request.root_layout().other().to_owned();
        let info = other.join("preinstallimage.info");
        let archive = other.join("preinstallimage.tar.gz");
        // The info file records the installed set from the
        // root rpmdb, one package per line; the tar step
        // then archives the installed root. Both run as
        // root: the root tree is root-owned after install.
        // No pipeline: `rpm | sort` exits with sort's status
        // and would mask an rpmdb failure behind an empty
        // info file. The info path rides as $1 so no shell
        // quoting of a layout path is approximated.
        let info_step = Step::build(
            "preinstallimage-info",
            BuildCommand::new_typed(
                "sh",
                vec![
                    StepText::literal("-c"),
                    StepText::literal(
                        "rpm --root / -qa --qf '%{NAME} %{EVR} %{ARCH}\\n' > \"$1\" \
                         && sort -o \"$1\" \"$1\"",
                    ),
                    StepText::literal("sh"),
                    StepText::root_path(workdir(&info)?),
                ],
            )?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true);
        // Exclude the engine layout directories wherever the
        // request places them (the default layout puts
        // OTHER/SOURCES at the root top, the OBS layout under
        // usr/src/packages), plus the OBS topdir and build
        // home themselves: the archive and info file under
        // other must never tar themselves or the sources.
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
            let exclude = format!("--exclude=./{}", buildcrab_core::backend::posix_path(dir)?);
            if !excludes.contains(&exclude) {
                excludes.push(exclude);
            }
        }
        for fixed in ["./usr/src/packages", "./home/abuild"] {
            let exclude = format!("--exclude={fixed}");
            if !excludes.contains(&exclude) {
                excludes.push(exclude);
            }
        }
        let mut tar_args = vec![
            StepText::literal("-czf"),
            StepText::root_path(workdir(&archive)?),
            StepText::literal("--one-file-system"),
        ];
        tar_args.extend(excludes.into_iter().map(StepText::literal));
        tar_args.push(StepText::literal("-C"));
        tar_args.push(StepText::literal("/"));
        tar_args.push(StepText::literal("."));
        let tar_step = Step::build(
            "preinstallimage-tar",
            BuildCommand::new_typed("tar", tar_args)?,
        )
        .with_run_as(RunAs::Root)
        .with_sys_chroot(true);
        let plan = BuildPlan::new(declaration(request, &recipe), context.mode())
            .with_install(rpm_install_plan(request)?)
            .with_directories(vec![other])
            .with_build_steps(vec![info_step, tar_step])
            .with_artifact_specs(vec![
                other_artifact_spec(request, "preinstallimage", "preinstallimage.tar.gz")?,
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

    #[test]
    fn declare_and_plan_model_name_requires_and_ignore() {
        let (_dir, request) = request_with(RECIPE);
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
        assert_eq!(plan.build_steps()[1].id, "preinstallimage-tar");
        assert_eq!(plan.artifact_specs().len(), 2);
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
            (RECIPE.replace("Name: base\n", ""), "Name"),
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
            // An indented Name is not a keyword to stock,
            // while an indented conditional still is one.
            ("  Name: base\nBuildRequires: bash\n".into(), "Name"),
            (format!("  %if 1\n{RECIPE}%endif\n"), "conditional"),
        ] {
            let (_dir, request) = request_with(&text);
            let error = PreinstallImageBackend::new().declare(&request).unwrap_err();
            assert!(error.to_string().contains(needle), "{needle}: {error}");
        }
    }

    #[test]
    fn corpus_fixtures_declare_modelled_shapes() {
        // The dual-run corpus fixtures stay modelled shapes
        // the backend declares; the harness leg is prep
        // evidence and any claim waits for a clean
        // dual-run report.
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
    fn info_step_propagates_rpm_failure_and_tar_excludes_layout() {
        let (_dir, request) = request_with(RECIPE);
        let plan = PreinstallImageBackend::new()
            .plan(&PlanContext::new(&request, ExecutionMode::EngineRoot))
            .unwrap();
        let info_args = plan.build_steps()[0].command.args();
        assert!(
            info_args.iter().any(|arg| arg.contains("&&")),
            "rpm failure must not be masked by a sort pipeline"
        );
        assert!(
            !info_args.iter().any(|arg| arg.contains("| sort")),
            "pipeline exit status is sort, masking rpm failure"
        );
        let tar_args = plan.build_steps()[1].command.args();
        for needle in ["--exclude=./OTHER", "--exclude=./SOURCES"] {
            assert!(
                tar_args.iter().any(|arg| arg.contains(needle)),
                "tar must exclude layout dir {needle} under the default layout"
            );
        }
    }
}
