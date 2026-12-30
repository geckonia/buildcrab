//! Host-side harness and gate tooling.
//!
//! Subcommands: `shell-gate` (embedded-shell and harness-shell
//! allowlist), `compare` (typed verdict comparator),
//! `corpus-check` (corpus tier and fixture-identity tables),
//! `classify-argv` (engine argv grammar), and `dev-validate`
//! (the bounded fixture-only dev loop).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use buildcrab_core::contract::Verdict;
use serde::Deserialize;
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<u8, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(usage());
    };
    match command.as_str() {
        "shell-gate" => shell_gate_command(rest),
        "compare" => compare_command(rest),
        "corpus-check" => corpus_check_command(rest),
        "classify-argv" => classify_command(rest),
        "dev-validate" => dev_validate_command(rest),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: cargo xtask <shell-gate|compare|corpus-check|classify-argv|dev-validate> ...".to_owned()
}

/// The workspace root: the parent of this crate's directory,
/// unless `--root` overrides it.
fn root_from(args: &[String]) -> Result<(PathBuf, Vec<String>), String> {
    let mut root = None;
    let mut rest = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--root" {
            let value = iter.next().ok_or("--root needs a path")?;
            root = Some(PathBuf::from(value));
        } else {
            rest.push(arg.clone());
        }
    }
    let root = match root {
        Some(root) => root,
        None => Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or("xtask manifest has no parent directory")?
            .to_path_buf(),
    };
    Ok((root, rest))
}

// ---------------------------------------------------------------------------
// shell-gate
//
// Production embedded shell is counted per file and pattern:
// `*_SCRIPT` identifiers, shell program path literals, and
// shell programs passed to a typed-argv or process
// constructor -- bare names, bin paths, `concat!` joins,
// and identifiers bound to a shell literal in the same
// file all count, so spelling the program around the
// literal does not bypass the gate. The scan covers crate
// sources, crate `build.rs` files, and this xtask: shell
// hidden in build or harness code counts like shell in a
// backend. Harness shell is counted in lines per script
// anywhere in the tree outside corpus recipes. The
// allowlist records the exact counts and only shrinks: a
// removal shrinks its entry in the same change, and a
// count past the allowlist is growth, refused outright --
// new shell flips to a typed argv invocation or a typed
// executor operation instead of growing the list. The
// `--print` rendering refuses growth the same way, so it
// can only ever render a shrink.

const SCRIPT_SUFFIX: &str = "_SCRIPT";
const SHELL_NAMES: [&str; 4] = [
    concat!("s", "h"),
    concat!("ba", "sh"),
    concat!("da", "sh"),
    concat!("z", "sh"),
];
const TYPED_CONSTRUCTOR: &str = concat!("new_", "typed");

#[derive(Debug, Default, PartialEq, Eq)]
struct ShellCounts {
    /// (relative path, pattern) -> count in production Rust.
    production: BTreeMap<(String, &'static str), usize>,
    /// Relative path -> line count for harness shell scripts.
    harness: BTreeMap<String, usize>,
}

/// The production text of a source file: every
/// `#[cfg(test)] mod ... { ... }` span removed, the
/// production code before and after it kept. A test
/// module mid-file does not hide the production code
/// after it from the gate, and a cfg(test) helper item
/// does not truncate anything. A test module whose
/// braces do not balance keeps its text (fail closed:
/// shell in it counts rather than vanishing).
fn production_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut offset = 0;
    let mut cfg_test_at: Option<usize> = None;
    let mut cfg_test_out_len = 0usize;
    let mut lines = text.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_end();
        if trimmed.starts_with("#[cfg(") && trimmed.contains("test") {
            if cfg_test_at.is_none() {
                cfg_test_out_len = out.len();
            }
            cfg_test_at = Some(offset);
            out.push_str(line);
        } else if cfg_test_at.is_some()
            && (trimmed.starts_with("mod ") || trimmed.starts_with("pub mod "))
        {
            // The module declaration: a `mod name;` file
            // module is one line; a `mod name {` body
            // runs to its balancing brace.
            let rest = &text[offset..];
            match test_module_span(rest) {
                Some(span) => {
                    // Drop the attribute lines already
                    // emitted for this module, then the
                    // module itself.
                    out.truncate(cfg_test_out_len.min(out.len()));
                    out.push('\n');
                    let mut consumed = 0usize;
                    let mut last_line = line;
                    while consumed < span {
                        consumed += last_line.len();
                        if consumed >= span {
                            break;
                        }
                        match lines.next() {
                            Some(next) => last_line = next,
                            None => break,
                        }
                    }
                    // Production text after the closing
                    // brace on the same line stays.
                    let remainder = span - (consumed - last_line.len());
                    if remainder < last_line.len() {
                        out.push_str(&last_line[remainder..]);
                    }
                    offset += consumed;
                    cfg_test_at = None;
                    continue;
                }
                None => {
                    out.push_str(line);
                    cfg_test_at = None;
                }
            }
        } else {
            out.push_str(line);
            if !trimmed.starts_with("#[") {
                cfg_test_at = None;
            }
        }
        offset += line.len();
    }
    out
}

/// Byte span of a `mod name { ... }` or `mod name;`
/// declaration at the head of `text`, braces balanced
/// past string, raw-string, char, and comment content.
/// `None` when the braces never balance.
fn test_module_span(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0;
    // The declaration head, to its `{` or `;`.
    while i < bytes.len() && bytes[i] != b'{' && bytes[i] != b';' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b';' {
        return Some(i + 1);
    }
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'\'' => {
                // A char literal `'x'` / `'\\''`, never a
                // lifetime `'a`: only skip when the
                // closing quote follows the char shape.
                if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                    i += 4;
                } else if bytes.get(i + 2) == Some(&b'\'') {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                let mut comment_depth = 1usize;
                while i < bytes.len() && comment_depth > 0 {
                    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        comment_depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        comment_depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'r' if bytes.get(i + 1) == Some(&b'"')
                || (bytes.get(i + 1) == Some(&b'#')
                    && bytes[i + 1..].iter().take_while(|b| **b == b'#').count() > 0
                    && bytes.get(
                        i + 1 + bytes[i + 1..].iter().take_while(|b| **b == b'#').count(),
                    ) == Some(&b'"')) =>
            {
                // A raw string r"..." / r#"..."#: skip to
                // its closing quote and hashes.
                let hashes = bytes[i + 1..].iter().take_while(|b| **b == b'#').count();
                i += 2 + hashes;
                while i < bytes.len() {
                    if bytes[i] == b'"'
                        && bytes[i + 1..].iter().take(hashes).all(|b| *b == b'#')
                        && bytes[i + 1..].iter().take_while(|b| **b == b'#').count() >= hashes
                    {
                        i += 1 + hashes;
                        break;
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// A shell program spelling: a bare shell name, or a path
/// whose final component is one (`/usr/bin/...` and any
/// other directory alike).
fn is_shell_program(text: &str) -> bool {
    let name = text.rsplit('/').next().unwrap_or(text);
    SHELL_NAMES.contains(&name) && (text == name || text.contains('/'))
}

/// The string literal at the head of `text`, unescaped
/// only as far as shell spellings need (no escape in a
/// shell name or bin path survives judgement either way:
/// an escaped spelling simply does not match, and the
/// invocation scan still sees the constructor).
fn head_literal(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some((&rest[..end], &rest[end + 1..]))
}

/// The literals a `concat!` at the head of `text` joins,
/// when every argument is a string literal.
fn head_concat_literals(text: &str) -> Option<Vec<&str>> {
    let rest = text.strip_prefix("concat!")?.trim_start();
    let rest = rest.strip_prefix('(')?;
    let mut literals = Vec::new();
    let mut rest = rest.trim_start();
    loop {
        if let Some(tail) = rest.strip_prefix(')') {
            let _ = tail;
            return Some(literals);
        }
        let (literal, tail) = head_literal(rest)?;
        literals.push(literal);
        rest = tail.trim_start();
        if let Some(tail) = rest.strip_prefix(',') {
            rest = tail.trim_start();
        }
    }
}

/// Whether the expression at the head of `text` spells a
/// shell program: a literal, a `concat!` join of literals
/// (or a join carrying a shell fragment beside a
/// non-literal argument, which still spells shell around
/// the gate), or an identifier bound to one in `bound`.
fn spells_shell(text: &str, bound: &BTreeSet<String>) -> bool {
    let text = text.trim_start().trim_start_matches('&').trim_start();
    if let Some((literal, _)) = head_literal(text) {
        return is_shell_program(literal);
    }
    if text.starts_with("concat!") {
        if let Some(literals) = head_concat_literals(text) {
            return is_shell_program(&literals.concat());
        }
        // A join with a non-literal argument: any shell
        // fragment literal in it is shell spelled around
        // the gate.
        let mut rest = text;
        while let Some(open) = rest.find('"') {
            let Some((literal, tail)) = head_literal(&rest[open..]) else {
                break;
            };
            if is_shell_program(literal) || literal.ends_with("/bin/") || literal == "/bin/" {
                return true;
            }
            rest = tail;
            if rest.starts_with(')') {
                break;
            }
        }
        return false;
    }
    let ident: String = text
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
        .collect();
    let name = ident.rsplit(':').next().unwrap_or(&ident);
    bound.contains(name)
}

/// Identifiers bound to a shell spelling in this file:
/// `const`/`static`/`let` bindings whose value is a shell
/// literal or a `concat!` join spelling one. A constructor
/// handed such an identifier counts as a shell invocation.
fn shell_bindings(head: &str) -> BTreeSet<String> {
    let mut bound = BTreeSet::new();
    for line in head.lines() {
        let trimmed = line.trim_start();
        let rest = ["const ", "static ", "let ", "let mut "]
            .iter()
            .find_map(|prefix| trimmed.strip_prefix(prefix));
        let Some(rest) = rest else { continue };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        let Some((_, value)) = rest.split_once('=') else {
            continue;
        };
        if spells_shell(value.trim_start(), &bound) {
            bound.insert(name);
        }
    }
    bound
}

/// Shell program path literals in `head`, longest spelling
/// first so a `/usr/bin/...` path counts once, never also
/// as its `/bin/...` tail.
fn count_shell_literals(head: &str) -> usize {
    let mut paths: Vec<String> = Vec::new();
    for name in SHELL_NAMES {
        paths.push(format!("/usr/bin/{name}"));
        paths.push(format!("/bin/{name}"));
    }
    paths.sort_by_key(|path| std::cmp::Reverse(path.len()));
    let mut count = 0;
    let mut rest = head;
    while !rest.is_empty() {
        match paths.iter().find(|path| rest.starts_with(path.as_str())) {
            Some(path) => {
                count += 1;
                rest = &rest[path.len()..];
            }
            None => {
                let step = rest.chars().next().map_or(1, char::len_utf8);
                rest = &rest[step..];
            }
        }
    }
    count
}

fn count_production(text: &str) -> BTreeMap<&'static str, usize> {
    let head = production_text(text);
    let head = head.as_str();
    let mut counts = BTreeMap::new();
    let script_consts = count_script_identifiers(head);
    if script_consts > 0 {
        counts.insert("script-const", script_consts);
    }
    let shell_literals = count_shell_literals(head);
    if shell_literals > 0 {
        counts.insert("shell-literal", shell_literals);
    }
    // Every constructor spelling: the process and
    // typed-argv constructors by name (an aliased
    // `Command as Cmd` import counts under its alias),
    // and the typed constructor by its own name. A
    // path constructor naming a shell path is a
    // declaration, not an invocation.
    let bound = shell_bindings(head);
    let mut constructors = vec!["Command::new".to_owned(), TYPED_CONSTRUCTOR.to_owned()];
    let mut search = head;
    while let Some(index) = search.find("Command as ") {
        let rest = &search[index + "Command as ".len()..];
        let alias: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !alias.is_empty() {
            constructors.push(format!("{alias}::new"));
        }
        search = rest;
    }
    let mut shell_invocations = 0;
    for constructor in &constructors {
        let constructor = constructor.as_str();
        let mut search = head;
        while let Some(index) = search.find(constructor) {
            let rest = search[index + constructor.len()..].trim_start();
            if let Some(rest) = rest.strip_prefix('(')
                && spells_shell(rest, &bound)
            {
                shell_invocations += 1;
            }
            search = &search[index + constructor.len()..];
        }
    }
    if shell_invocations > 0 {
        counts.insert("shell-invocation", shell_invocations);
    }
    counts
}

fn count_script_identifiers(text: &str) -> usize {
    let bytes = text.as_bytes();
    let suffix = SCRIPT_SUFFIX.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i + suffix.len() <= bytes.len() {
        if &bytes[i..i + suffix.len()] == suffix {
            // The identifier before the suffix must be an
            // uppercase constant name, and the suffix must end
            // the identifier.
            let after_ok = bytes
                .get(i + suffix.len())
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
            let mut start = i;
            while start > 0
                && (bytes[start - 1].is_ascii_uppercase()
                    || bytes[start - 1].is_ascii_digit()
                    || bytes[start - 1] == b'_')
            {
                start -= 1;
            }
            let name = &text[start..i];
            if after_ok
                && name.len() >= 2
                && name.as_bytes()[0].is_ascii_uppercase()
                && name.bytes().any(|b| b.is_ascii_uppercase())
            {
                count += 1;
            }
            i += suffix.len();
        } else {
            i += 1;
        }
    }
    count
}

fn collect_shell_counts(root: &Path) -> Result<ShellCounts, String> {
    let mut counts = ShellCounts::default();
    // Production Rust: crate sources, crate build scripts,
    // and this xtask. A `build.rs` or xtask shell invocation
    // is embedded shell like any backend's.
    let mut rust_files = Vec::new();
    collect_files(&root.join("crates"), "rs", &mut rust_files)?;
    collect_files(&root.join("xtask/src"), "rs", &mut rust_files)?;
    rust_files.sort();
    for file in rust_files {
        let relative = relative_path(root, &file);
        let production = relative.contains("/src/")
            || relative.starts_with("xtask/src/")
            || (relative.starts_with("crates/") && relative.ends_with("/build.rs"));
        if !production {
            continue;
        }
        let text = read_text(&file)?;
        for (pattern, count) in count_production(&text) {
            counts.production.insert((relative.clone(), pattern), count);
        }
    }
    // Harness shell anywhere in the tree: a script moved
    // out of the harness directories still counts. Corpus
    // recipes are inherent shell, not harness glue.
    let mut scripts = Vec::new();
    collect_files(root, "sh", &mut scripts)?;
    scripts.sort();
    for file in scripts {
        let relative = relative_path(root, &file);
        if relative.contains("/corpus/") || relative.contains("/e2e-corpus/") {
            continue;
        }
        let text = read_text(&file)?;
        counts.harness.insert(relative, text.lines().count());
    }
    Ok(counts)
}

fn collect_files(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("read {}: {error}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|error| format!("read {}: {error}", dir.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|error| format!("stat {}: {error}", path.display()))?;
        if kind.is_dir() {
            // Build output and version control are not
            // sources, however much shell they carry.
            if matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("target" | ".git")
            ) {
                continue;
            }
            collect_files(&path, extension, out)?;
        } else if path.extension().is_some_and(|ext| ext == extension) {
            out.push(path);
        }
    }
    Ok(())
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))
}

fn render_allowlist(counts: &ShellCounts) -> String {
    let mut out = String::new();
    out.push_str(
        "# Exact embedded-shell and harness-shell counts.\n\
         # This list only shrinks: a removal shrinks its entry\n\
         # in the same change, and a count past an entry is\n\
         # growth, refused -- new shell flips to a typed argv\n\
         # invocation or a typed executor operation instead.\n",
    );
    for ((path, pattern), count) in &counts.production {
        let _ = writeln!(out, "production {path} {pattern} {count}");
    }
    for (path, lines) in &counts.harness {
        let _ = writeln!(out, "harness {path} lines {lines}");
    }
    out
}

fn parse_allowlist(text: &str) -> Result<ShellCounts, String> {
    let mut counts = ShellCounts::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("allowlist line {} is malformed: {line}", index + 1);
        if fields.len() != 4 {
            return Err(bad());
        }
        let count: usize = fields[3].parse().map_err(|_| bad())?;
        if count == 0 {
            // A zero entry is a growth surface kept open:
            // a shrunk-away count leaves the list.
            return Err(bad());
        }
        match fields[0] {
            "production" => {
                let pattern: &'static str = match fields[2] {
                    "script-const" => "script-const",
                    "shell-literal" => "shell-literal",
                    "shell-invocation" => "shell-invocation",
                    _ => return Err(bad()),
                };
                if counts
                    .production
                    .insert((fields[1].to_owned(), pattern), count)
                    .is_some()
                {
                    return Err(bad());
                }
            }
            "harness" => {
                if fields[2] != "lines"
                    || counts.harness.insert(fields[1].to_owned(), count).is_some()
                {
                    return Err(bad());
                }
            }
            _ => return Err(bad()),
        }
    }
    Ok(counts)
}

/// Every count past the allowlist: growth, refused. The
/// allowlist only shrinks, so there is no rendering or
/// review step that legitimises one of these.
fn shell_growth(actual: &ShellCounts, allowed: &ShellCounts) -> Vec<String> {
    let mut growth = Vec::new();
    for ((path, pattern), count) in &actual.production {
        let allowed_count = allowed
            .production
            .get(&(path.clone(), *pattern))
            .copied()
            .unwrap_or(0);
        if *count > allowed_count {
            growth.push(format!(
                "production {path} {pattern}: counted {count}, allowlist \
                 {allowed_count}; growth refused, flip the shell to a typed \
                 invocation or operation"
            ));
        }
    }
    for (path, lines) in &actual.harness {
        let allowed_lines = allowed.harness.get(path).copied().unwrap_or(0);
        if *lines > allowed_lines {
            growth.push(format!(
                "harness {path} lines: counted {lines}, allowlist \
                 {allowed_lines}; growth refused, move the judgement into \
                 the xtask"
            ));
        }
    }
    growth
}

fn shell_gate_diff(actual: &ShellCounts, allowed: &ShellCounts) -> Vec<String> {
    let mut diffs = shell_growth(actual, allowed);
    // What remains is shrink not yet recorded: the removal
    // shrinks its entry in the same change.
    for ((path, pattern), allowed_count) in &allowed.production {
        let actual_count = actual
            .production
            .get(&(path.clone(), *pattern))
            .copied()
            .unwrap_or(0);
        if actual_count < *allowed_count {
            diffs.push(format!(
                "production {path} {pattern}: counted {actual_count}, allowlist \
                 {allowed_count}; shrink the allowlist entry with the removal"
            ));
        }
    }
    for (path, allowed_lines) in &allowed.harness {
        let actual_lines = actual.harness.get(path).copied().unwrap_or(0);
        if actual_lines < *allowed_lines {
            diffs.push(format!(
                "harness {path} lines: counted {actual_lines}, allowlist \
                 {allowed_lines}; shrink the allowlist entry with the removal"
            ));
        }
    }
    diffs
}

fn shell_gate(root: &Path, allowlist: &Path) -> Result<Vec<String>, String> {
    let actual = collect_shell_counts(root)?;
    let allowed = parse_allowlist(&read_text(allowlist)?)?;
    Ok(shell_gate_diff(&actual, &allowed))
}

fn shell_gate_command(args: &[String]) -> Result<u8, String> {
    let (root, rest) = root_from(args)?;
    let mut allowlist = root.join("xtask/shell-allowlist.txt");
    let mut print = false;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--allowlist" => {
                allowlist = PathBuf::from(iter.next().ok_or("--allowlist needs a path")?);
            }
            "--print" => print = true,
            _ => return Err(format!("shell-gate: unknown argument {arg}")),
        }
    }
    if print {
        let actual = collect_shell_counts(&root)?;
        // Rendering is for recording a shrink. Against an
        // existing allowlist, growth refuses here too, so
        // `--print` can never be the step that grows it.
        if allowlist.is_file() {
            let allowed = parse_allowlist(&read_text(&allowlist)?)?;
            let growth = shell_growth(&actual, &allowed);
            if !growth.is_empty() {
                for line in &growth {
                    eprintln!("shell-gate: {line}");
                }
                return Ok(1);
            }
        }
        print!("{}", render_allowlist(&actual));
        return Ok(0);
    }
    let diffs = shell_gate(&root, &allowlist)?;
    if diffs.is_empty() {
        println!("shell-gate: ok");
        Ok(0)
    } else {
        for diff in &diffs {
            eprintln!("shell-gate: {diff}");
        }
        eprintln!(
            "shell-gate: {} difference(s); the allowlist only shrinks",
            diffs.len()
        );
        Ok(1)
    }
}

// ---------------------------------------------------------------------------
// compare: the typed dual-run comparator.
//
// Each side is a capture directory carrying verdict.json and,
// when the lint step ran, rpmcrab.json beside the artifacts the
// verdict manifest names. The comparator judges typed fields
// only: outcome, backend, stage, error kind, retry hint,
// manifest completeness, artifact kind/size/digest by path,
// stage results without durations, counter counts without
// timings, and rpmcrab findings as records. Engine version,
// diagnostic text, log path, and timings are not judged.
// A side without a verdict is a difference, never a pass:
// stock fallback captures state that difference or waive it
// with a reason. Waivers name a field prefix; an unused waiver
// is itself a difference, so the waiver list only shrinks.

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Waiver {
    field: String,
    reason: String,
}

/// The rpmcrab machine document as the core publishes
/// it: a full report (`program`, `version`, `packages`,
/// `checks`, `duration_secs`, `findings`, `summary`) or
/// the absent/broken status document (`program`,
/// `status`, `exit_code`, empty `findings`, null
/// `summary`, `note`). Unknown fields are the tool's to
/// add and never refuse the compare, as in the core
/// render; version and duration are not judged.
#[derive(Debug, Deserialize)]
struct LintReport {
    program: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    packages: Option<u64>,
    #[serde(default)]
    checks: Option<u64>,
    findings: Vec<LintFinding>,
    summary: Option<LintSummary>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    exit_code: Option<i64>,
}

impl LintReport {
    fn validate(&self) -> Result<(), String> {
        if self.program != "rpmcrab" {
            return Err(format!("program is {:?}, not rpmcrab", self.program));
        }
        match (&self.status, &self.summary) {
            (None, Some(_))
                if self.version.is_some() && self.packages.is_some() && self.checks.is_some() =>
            {
                Ok(())
            }
            (Some(status), None) if !status.is_empty() && self.exit_code.is_some() => Ok(()),
            _ => {
                Err("neither a full rpmcrab report nor an absent/broken status document".to_owned())
            }
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct LintFinding {
    level: String,
    check: String,
    package: String,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    line: Option<u64>,
    #[serde(default)]
    details: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct LintSummary {
    errors: u64,
    warnings: u64,
    filtered: u64,
    packages: u64,
    specfiles: u64,
    exit_code: i64,
}

struct Capture {
    verdict: Option<Verdict>,
    lint: Option<LintReport>,
    artifact_files: BTreeMap<String, (u64, String)>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn load_capture(dir: &Path) -> Result<Capture, String> {
    let verdict_path = dir.join("verdict.json");
    let verdict = if verdict_path.is_file() {
        let text = read_text(&verdict_path)?;
        Some(
            serde_json::from_str::<Verdict>(&text)
                .map_err(|error| format!("parse {}: {error}", verdict_path.display()))?,
        )
    } else {
        None
    };
    let lint_path = dir.join("rpmcrab.json");
    let lint = if lint_path.is_file() {
        let text = read_text(&lint_path)?;
        let report = serde_json::from_str::<LintReport>(&text)
            .map_err(|error| format!("parse {}: {error}", lint_path.display()))?;
        report
            .validate()
            .map_err(|error| format!("parse {}: {error}", lint_path.display()))?;
        Some(report)
    } else {
        None
    };
    let mut artifact_files = BTreeMap::new();
    if let Some(verdict) = &verdict {
        for artifact in verdict.manifest().artifacts() {
            let relative = artifact.path().to_string_lossy().replace('\\', "/");
            let path = dir.join(artifact.path());
            if path.is_file() {
                let bytes = std::fs::read(&path)
                    .map_err(|error| format!("read {}: {error}", path.display()))?;
                let digest = sha256_hex(&bytes);
                artifact_files.insert(relative, (bytes.len() as u64, digest));
            }
        }
    }
    Ok(Capture {
        verdict,
        lint,
        artifact_files,
    })
}

/// The lint diff between two captures, judged whether
/// or not a verdict is present: a missing verdict is a
/// difference, and it never masks the lint difference
/// beside it.
fn lint_diffs(left: &Capture, right: &Capture) -> Vec<String> {
    let mut diffs = Vec::new();
    match (&left.lint, &right.lint) {
        (None, None) => {}
        (Some(_), None) => diffs.push("rpmcrab.json: missing on the right".to_owned()),
        (None, Some(_)) => diffs.push("rpmcrab.json: missing on the left".to_owned()),
        (Some(left_lint), Some(right_lint)) => {
            let mut left_findings: Vec<&LintFinding> = left_lint.findings.iter().collect();
            let mut right_findings: Vec<&LintFinding> = right_lint.findings.iter().collect();
            left_findings.sort();
            right_findings.sort();
            if left_findings != right_findings {
                diffs.push(format!(
                    "rpmcrab.findings: left {} finding(s), right {} finding(s), \
                     records differ",
                    left_findings.len(),
                    right_findings.len()
                ));
            }
            if left_lint.summary != right_lint.summary {
                diffs.push("rpmcrab.summary: summaries differ".to_owned());
            }
            if left_lint.status != right_lint.status || left_lint.exit_code != right_lint.exit_code
            {
                diffs.push("rpmcrab.status: status documents differ".to_owned());
            }
            if left_lint.packages != right_lint.packages || left_lint.checks != right_lint.checks {
                diffs.push("rpmcrab.counts: package/check counts differ".to_owned());
            }
        }
    }
    diffs
}

fn compare_captures(left: &Capture, right: &Capture) -> Vec<String> {
    let mut diffs = Vec::new();
    let (Some(left_verdict), Some(right_verdict)) = (&left.verdict, &right.verdict) else {
        if left.verdict.is_none() {
            diffs.push("verdict: missing on the left".to_owned());
        }
        if right.verdict.is_none() {
            diffs.push("verdict: missing on the right".to_owned());
        }
        diffs.extend(lint_diffs(left, right));
        return diffs;
    };
    let mut field = |name: &str, left_value: String, right_value: String| {
        if left_value != right_value {
            diffs.push(format!("{name}: left {left_value}, right {right_value}"));
        }
    };
    field(
        "outcome",
        left_verdict.outcome().name().to_owned(),
        right_verdict.outcome().name().to_owned(),
    );
    field(
        "backend",
        left_verdict.backend().unwrap_or("-").to_owned(),
        right_verdict.backend().unwrap_or("-").to_owned(),
    );
    field(
        "stage",
        left_verdict.stage().as_str().to_owned(),
        right_verdict.stage().as_str().to_owned(),
    );
    field(
        "error-kind",
        left_verdict
            .error_kind()
            .map_or("-", |kind| kind.as_str())
            .to_owned(),
        right_verdict
            .error_kind()
            .map_or("-", |kind| kind.as_str())
            .to_owned(),
    );
    field(
        "retry",
        left_verdict.retry().name().to_owned(),
        right_verdict.retry().name().to_owned(),
    );
    field(
        "manifest.complete",
        left_verdict.manifest().is_complete().to_string(),
        right_verdict.manifest().is_complete().to_string(),
    );
    let stages = |verdict: &Verdict| {
        verdict
            .stages()
            .iter()
            .map(|stage| {
                let outcome = serde_json::to_value(stage.outcome())
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "?".to_owned());
                format!("{}={outcome}", stage.stage().as_str())
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    field("stages", stages(left_verdict), stages(right_verdict));
    let counters = |verdict: &Verdict| {
        let mut rows: Vec<String> = verdict
            .counters()
            .iter()
            .map(|counter| format!("{}={}", counter.name(), counter.count()))
            .collect();
        rows.sort();
        rows.join(",")
    };
    field("counters", counters(left_verdict), counters(right_verdict));

    let artifacts = |verdict: &Verdict| {
        verdict
            .manifest()
            .artifacts()
            .iter()
            .map(|artifact| {
                (
                    artifact.path().to_string_lossy().replace('\\', "/"),
                    format!(
                        "{}:{}:{}",
                        artifact.kind(),
                        artifact
                            .size_bytes()
                            .map_or("-".to_owned(), |size| size.to_string()),
                        artifact.sha256().unwrap_or("-")
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let left_artifacts = artifacts(left_verdict);
    let right_artifacts = artifacts(right_verdict);
    let paths: BTreeSet<&String> = left_artifacts
        .keys()
        .chain(right_artifacts.keys())
        .collect();
    for path in paths {
        match (left_artifacts.get(path), right_artifacts.get(path)) {
            (Some(left_value), Some(right_value)) if left_value != right_value => {
                diffs.push(format!(
                    "artifact.{path}: left {left_value}, right {right_value}"
                ));
            }
            (Some(_), None) => diffs.push(format!("artifact.{path}: missing on the right")),
            (None, Some(_)) => diffs.push(format!("artifact.{path}: missing on the left")),
            _ => {}
        }
    }
    // The files on disk must match the manifest that names them.
    for (side, capture, verdict) in [
        ("left", left, left_verdict),
        ("right", right, right_verdict),
    ] {
        for artifact in verdict.manifest().artifacts() {
            let relative = artifact.path().to_string_lossy().replace('\\', "/");
            match capture.artifact_files.get(&relative) {
                None => diffs.push(format!("artifact-file.{relative}: missing on the {side}")),
                Some((size, digest)) => {
                    if artifact.size_bytes().is_some_and(|want| want != *size) {
                        diffs.push(format!(
                            "artifact-file.{relative}: {side} size {size} \
                             does not match its manifest"
                        ));
                    }
                    if artifact.sha256().is_some_and(|want| want != digest) {
                        diffs.push(format!(
                            "artifact-file.{relative}: {side} digest {digest} \
                             does not match its manifest"
                        ));
                    }
                }
            }
        }
    }
    diffs.extend(lint_diffs(left, right));
    diffs
}

fn apply_waivers(diffs: Vec<String>, waivers: &[Waiver]) -> (Vec<String>, Vec<String>) {
    let mut used = vec![false; waivers.len()];
    let mut kept = Vec::new();
    let mut waived = Vec::new();
    for diff in diffs {
        let field = diff.split(':').next().unwrap_or("");
        match waivers.iter().position(|waiver| {
            field == waiver.field || field.starts_with(&format!("{}.", waiver.field))
        }) {
            Some(index) => {
                used[index] = true;
                waived.push(format!("{diff} (waived: {})", waivers[index].reason));
            }
            None => kept.push(diff),
        }
    }
    for (index, waiver) in waivers.iter().enumerate() {
        if !used[index] {
            kept.push(format!("waiver.{}: unused waiver", waiver.field));
        }
        if waiver.reason.trim().is_empty() {
            kept.push(format!("waiver.{}: waiver has no reason", waiver.field));
        }
    }
    (kept, waived)
}

fn compare_command(args: &[String]) -> Result<u8, String> {
    let mut positional = Vec::new();
    let mut waivers_path = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--waivers" {
            waivers_path = Some(PathBuf::from(iter.next().ok_or("--waivers needs a path")?));
        } else {
            positional.push(arg.clone());
        }
    }
    if positional.len() != 2 {
        return Err(
            "usage: cargo xtask compare <left-dir> <right-dir> [--waivers <file>]".to_owned(),
        );
    }
    let left = load_capture(Path::new(&positional[0]))?;
    let right = load_capture(Path::new(&positional[1]))?;
    let waivers: Vec<Waiver> = match &waivers_path {
        Some(path) => serde_json::from_str(&read_text(path)?)
            .map_err(|error| format!("parse {}: {error}", path.display()))?,
        None => Vec::new(),
    };
    let (diffs, waived) = apply_waivers(compare_captures(&left, &right), &waivers);
    for line in &waived {
        println!("compare: {line}");
    }
    if diffs.is_empty() {
        println!("compare: clean");
        Ok(0)
    } else {
        for diff in &diffs {
            eprintln!("compare: {diff}");
        }
        Ok(1)
    }
}

// ---------------------------------------------------------------------------
// corpus-check: the corpus tier and fixture-identity tables in
// tests/obs-harness/corpus.sh, judged as typed data. The shell
// file stays the single source the harness sources; this parser
// reads its case tables and fails closed on a shape it does not
// model, so the dev loop needs no shell to validate them.

#[derive(Debug, Default)]
struct Corpus {
    backends: BTreeSet<String>,
    variants: BTreeSet<(String, String)>,
    variant_arch: BTreeMap<String, String>,
    modelled_arches: BTreeSet<String>,
    allowed_arches: BTreeSet<(String, String)>,
    tiers: BTreeMap<(String, String), Vec<String>>,
}

fn function_body<'a>(text: &'a str, name: &str) -> Result<&'a str, String> {
    let start_marker = format!("\n{name}() {{\n");
    let start = text
        .find(&start_marker)
        .map(|index| index + start_marker.len())
        .or_else(|| text.strip_prefix(&format!("{name}() {{\n")).map(|_| 0))
        .ok_or_else(|| format!("corpus.sh: function {name} not found"))?;
    let rest = &text[start..];
    let end = rest
        .find("\n}\n")
        .ok_or_else(|| format!("corpus.sh: function {name} is unterminated"))?;
    Ok(&rest[..end])
}

/// Case arms of one corpus function: (labels, body) pairs.
/// Labels are the `a|b|c)` head; the body runs to `;;`.
fn case_arms(body: &str) -> Vec<(Vec<String>, String)> {
    let mut arms = Vec::new();
    let mut current: Option<(Vec<String>, String)> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if current.is_none() {
            let Some(close) = trimmed.find(')') else {
                continue;
            };
            let label = &trimmed[..close];
            let label_shaped = !label.is_empty()
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '|' | '*'));
            if !label_shaped {
                continue;
            }
            let labels: Vec<String> = label.split('|').map(str::to_owned).collect();
            let rest = trimmed[close + 1..].trim().to_owned();
            if let Some(end) = rest.find(";;") {
                arms.push((labels, rest[..end].trim().to_owned()));
            } else {
                current = Some((labels, rest));
            }
        } else if let Some((labels, mut arm_body)) = current.take() {
            if let Some(end) = trimmed.find(";;") {
                arm_body.push('\n');
                arm_body.push_str(trimmed[..end].trim());
                arms.push((labels, arm_body));
            } else {
                arm_body.push('\n');
                arm_body.push_str(trimmed);
                current = Some((labels, arm_body));
            }
        }
    }
    arms
}

fn parse_corpus(text: &str) -> Result<Corpus, String> {
    let mut corpus = Corpus::default();
    for (labels, body) in case_arms(function_body(text, "backend_status")?) {
        if body.contains("echo ok") {
            corpus.backends.extend(labels);
        }
    }
    for (labels, body) in case_arms(function_body(text, "fixture_variant_status")?) {
        if body.contains("echo ok") {
            for label in labels {
                let (backend, variant) = label
                    .split_once(':')
                    .ok_or_else(|| format!("corpus.sh: variant label {label} is malformed"))?;
                corpus
                    .variants
                    .insert((backend.to_owned(), variant.to_owned()));
            }
        }
    }
    for (labels, body) in case_arms(function_body(text, "variant_arch")?) {
        if let Some(arch) = body.split('"').nth(1).filter(|arch| !arch.is_empty()) {
            for label in labels {
                corpus.variant_arch.insert(label, arch.to_owned());
            }
        }
    }
    for (labels, body) in case_arms(function_body(text, "modelled_binary_arch")?) {
        if body.contains("return 0") {
            corpus.modelled_arches.extend(labels);
        }
    }
    for (labels, body) in case_arms(function_body(text, "variant_arch_allowed")?) {
        if body.contains("return 0") {
            for label in labels {
                let (variant, arch) = label
                    .split_once(':')
                    .ok_or_else(|| format!("corpus.sh: arch label {label} is malformed"))?;
                corpus
                    .allowed_arches
                    .insert((variant.to_owned(), arch.to_owned()));
            }
        }
    }
    for (labels, body) in case_arms(function_body(text, "tier_packages")?) {
        let Some(open) = body.find("PACKAGES=(") else {
            continue;
        };
        let list = &body[open + "PACKAGES=(".len()..];
        let Some(close) = list.find(')') else {
            return Err("corpus.sh: PACKAGES list is unterminated".to_owned());
        };
        let packages: Vec<String> = list[..close]
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        for label in labels {
            let (backend, tier) = label
                .split_once(':')
                .ok_or_else(|| format!("corpus.sh: tier label {label} is malformed"))?;
            if corpus
                .tiers
                .insert((backend.to_owned(), tier.to_owned()), packages.clone())
                .is_some()
            {
                return Err(format!("corpus.sh: duplicate tier {backend}:{tier}"));
            }
        }
    }
    if corpus.backends.is_empty()
        || corpus.variants.is_empty()
        || corpus.tiers.is_empty()
        || corpus.modelled_arches.is_empty()
    {
        return Err("corpus.sh: a modelled table parsed empty; refusing".to_owned());
    }
    Ok(corpus)
}

impl Corpus {
    fn validate_identity(
        &self,
        backend: &str,
        variant: &str,
        arch: Option<&str>,
    ) -> Result<String, String> {
        if !self.backends.contains(backend) {
            return Err(format!("unsupported backend {backend}"));
        }
        if !self
            .variants
            .contains(&(backend.to_owned(), variant.to_owned()))
        {
            return Err(format!(
                "variant {variant} is not modelled for backend {backend}"
            ));
        }
        let arch = match arch {
            Some(arch) => arch.to_owned(),
            None => self
                .variant_arch
                .get(variant)
                .cloned()
                .ok_or_else(|| format!("variant {variant} has no default arch"))?,
        };
        if arch.is_empty() || !arch.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("arch {arch} is not an arch token"));
        }
        if !self.modelled_arches.contains(&arch) {
            return Err(format!("unmodelled arch {arch}"));
        }
        let allowed = variant == "tumbleweed"
            || self
                .allowed_arches
                .contains(&(variant.to_owned(), arch.clone()));
        if !allowed {
            return Err(format!("arch {arch} is not an arch of variant {variant}"));
        }
        Ok(arch)
    }

    fn tier(&self, backend: &str, tier: &str) -> Result<&[String], String> {
        self.tiers
            .get(&(backend.to_owned(), tier.to_owned()))
            .map(Vec::as_slice)
            .ok_or_else(|| format!("tier {backend}:{tier} is not modelled"))
    }
}

fn check_tier_shape(corpus: &Corpus, backend: &str, real: bool) -> Result<(), String> {
    let smoke = corpus.tier(backend, "smoke")?;
    let full = corpus.tier(backend, "full")?;
    for (name, packages) in [("smoke", smoke), ("full", full)] {
        if packages.is_empty() {
            return Err(format!("{backend}:{name} tier is empty"));
        }
        let unique: BTreeSet<&String> = packages.iter().collect();
        if unique.len() != packages.len() {
            return Err(format!("{backend}:{name} tier repeats a package"));
        }
    }
    if full.len() <= smoke.len() {
        return Err(format!("{backend}:full does not extend smoke"));
    }
    for package in smoke {
        if !full.contains(package) {
            return Err(format!("{backend}:full misses smoke package {package}"));
        }
    }
    if real {
        let real_packages = corpus.tier(backend, "real")?;
        if real_packages.is_empty() {
            return Err(format!("{backend}:real tier is empty"));
        }
        let unique: BTreeSet<&String> = real_packages.iter().collect();
        if unique.len() != real_packages.len() {
            return Err(format!("{backend}:real tier repeats a package"));
        }
    }
    Ok(())
}

fn corpus_check(root: &Path) -> Result<(), String> {
    let text = read_text(&root.join("tests/obs-harness/corpus.sh"))?;
    let corpus = parse_corpus(&text)?;
    // Every modelled identity validates at its default arch.
    for (backend, variant) in &corpus.variants {
        corpus.validate_identity(backend, variant, None)?;
    }
    for backend in &corpus.backends {
        corpus.validate_identity(backend, "tumbleweed", None)?;
        let real = corpus
            .tiers
            .contains_key(&(backend.clone(), "real".to_owned()));
        check_tier_shape(&corpus, backend, real)?;
    }
    // The identities and tiers the dev loop pins by name.
    for backend in ["rpm", "deb", "arch", "flatpak", "apk", "kiwi"] {
        corpus.tier(backend, "real")?;
    }
    corpus.validate_identity("kiwi", "factory-aarch64", None)?;
    if corpus.tier("kiwi", "full")?.len() <= 3 {
        return Err("kiwi:full tier is not richer than the smoke shape".to_owned());
    }
    for backend in ["docker", "productcompose"] {
        corpus.validate_identity(backend, "factory-aarch64", None)?;
    }
    for variant in [
        "leap",
        "leap-aarch64",
        "factory-aarch64",
        "factory-i586",
        "factory-ppc64le",
        "factory-s390x",
        "factory-riscv64",
    ] {
        corpus.validate_identity("rpm", variant, None)?;
    }
    for variant in ["debian12", "debian-unstable"] {
        corpus.validate_identity("deb", variant, None)?;
        corpus.validate_identity("deb", variant, Some("x86_64"))?;
    }
    corpus.validate_identity("preinstallimage", "factory-aarch64", None)?;
    corpus.tier("preinstallimage", "real")?;
    Ok(())
}

fn corpus_check_command(args: &[String]) -> Result<u8, String> {
    let (root, rest) = root_from(args)?;
    if !rest.is_empty() {
        return Err("corpus-check: no arguments".to_owned());
    }
    corpus_check(&root)?;
    println!("corpus-check: ok");
    Ok(0)
}

// ---------------------------------------------------------------------------
// classify-argv: the engine argv grammar the harness capture
// classifier uses, as typed judgement. The option arity and
// verb tables mirror the engine parser: --flag=value and -flag
// forms, value flags consume the next token unless it starts
// with - (except --kiwi-parameter, taken verbatim), recipes
// are positionals, and a lifecycle verb beside a recipe or a
// build flag is contradictory.

#[derive(Debug, Default, PartialEq, Eq)]
struct ArgvParse {
    verbs: usize,
    recipes: usize,
    build_flag: bool,
    bad: bool,
    has_root: bool,
    root: String,
    recipe: String,
}

const BARE_BUILD_FLAGS: [&str; 20] = [
    "clean",
    "no-init",
    "noinit",
    "statistics",
    "norootforbuild",
    "changelog",
    "debuginfo",
    "debug",
    "baselibs",
    "baselibs-internal",
    "checks",
    "no-checks",
    "nochecks",
    "sccache",
    "ccache-create-archive",
    "copy-sources-asis",
    "linksources",
    "no-timestamps",
    "signdummy",
    "ccache",
];
const BARE_INERT_FLAGS: [&str; 4] = [
    "vm-disk-clean",
    "vmdisk-clean",
    "vm-use-mkfs-copyin",
    "vm-watchdog",
];
const VALUE_FLAGS: [&str; 65] = [
    "sysrq",
    "root",
    "rpmlist",
    "dist",
    "configdir",
    "arch",
    "hostarch",
    "host-arch",
    "logfile",
    "uid",
    "release",
    "buildflavor",
    "build-flavor",
    "obs-multibuild",
    "obsmultibuild",
    "obs-package",
    "obspackage",
    "disturl",
    "incarnation",
    "buildtime",
    "vcs",
    "reason",
    "jobs",
    "threads",
    "define",
    "with",
    "without",
    "extra-packs",
    "extrapacks",
    "X",
    "target",
    "stage",
    "buildtool-opt",
    "ccache-type",
    "sccache-uri",
    "sccache-archive",
    "pkg-ccache",
    "repos-directory",
    "oldpackages",
    "vm-memory",
    "xenmemory",
    "memory",
    "vm-disk-size",
    "vmdisk-rootsize",
    "vm-swap-size",
    "vmdisk-swapsize",
    "vm-type",
    "verbose",
    "vm-disk",
    "vm-swap",
    "xenswap",
    "swap",
    "vm-disk-filesystem",
    "vmdisk-filesystem",
    "vm-disk-filesystem-options",
    "vmdisk-filesystem-options",
    "vm-disk-mount-options",
    "vmdisk-mount-options",
    "vm-hugetlbfs",
    "hugetlbfs",
    "vm-kernel",
    "vm-initrd",
    "vm-cmdline",
    "vm-user",
    "cachedir",
];
const INERT_VALUE_FLAGS: [&str; 18] = [
    "verbose",
    "vm-disk",
    "vm-swap",
    "xenswap",
    "swap",
    "vm-disk-filesystem",
    "vmdisk-filesystem",
    "vm-disk-filesystem-options",
    "vmdisk-filesystem-options",
    "vm-disk-mount-options",
    "vmdisk-mount-options",
    "vm-hugetlbfs",
    "hugetlbfs",
    "vm-kernel",
    "vm-initrd",
    "vm-cmdline",
    "vm-user",
    "cachedir",
];

fn parse_engine_argv(args: &[String]) -> ArgvParse {
    let mut parse = ArgvParse::default();
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        i += 1;
        if !token.starts_with('-') || token.len() < 2 {
            parse.recipes += 1;
            parse.recipe = token.clone();
            continue;
        }
        let name = token.strip_prefix("--").unwrap_or_else(|| &token[1..]);
        if name.is_empty() || name.starts_with('-') {
            parse.bad = true;
            break;
        }
        let (name, inline) = match name.split_once('=') {
            Some((name, inline)) => {
                if inline.is_empty() {
                    parse.bad = true;
                }
                (name, Some(inline.to_owned()))
            }
            None => (name, None),
        };
        let mut value = inline.clone().unwrap_or_default();
        if name == "ccache" {
            // Bare --ccache or --ccache=sccache only; the bare
            // form never consumes the next token.
            if inline.as_deref().is_some_and(|value| value != "sccache") {
                parse.bad = true;
            }
            parse.build_flag = true;
            if parse.bad {
                break;
            }
            continue;
        }
        if name == "kill" || name == "wipe" {
            if inline.is_some() {
                parse.bad = true;
            }
            parse.verbs += 1;
            if parse.bad {
                break;
            }
            continue;
        }
        if BARE_BUILD_FLAGS.contains(&name) {
            if inline.is_some() {
                parse.bad = true;
            }
            parse.build_flag = true;
            if parse.bad {
                break;
            }
            continue;
        }
        if BARE_INERT_FLAGS.contains(&name) {
            if inline.is_some() {
                parse.bad = true;
                break;
            }
            continue;
        }
        if name == "kiwi-parameter" {
            if inline.is_none() {
                match args.get(i).filter(|value| !value.is_empty()) {
                    Some(next) => {
                        value = next.clone();
                        i += 1;
                    }
                    None => parse.bad = true,
                }
            }
        } else if VALUE_FLAGS.contains(&name) {
            if inline.is_none() {
                match args
                    .get(i)
                    .filter(|value| !value.starts_with('-') && !value.is_empty())
                {
                    Some(next) => {
                        value = next.clone();
                        i += 1;
                    }
                    None => parse.bad = true,
                }
            }
        } else {
            parse.bad = true;
        }
        if parse.bad {
            break;
        }
        match name {
            "sysrq" => {
                parse.verbs += 1;
                if value.len() != 1 {
                    parse.bad = true;
                }
            }
            "root" => {
                parse.has_root = true;
                parse.root = value;
            }
            "vm-type" => {
                if !matches!(
                    value.as_str(),
                    "none" | "chroot" | "podman" | "docker" | "nspawn"
                ) {
                    parse.bad = true;
                }
            }
            "ccache-type" => {
                if value != "sccache" {
                    parse.bad = true;
                }
                parse.build_flag = true;
            }
            _ if INERT_VALUE_FLAGS.contains(&name) => {}
            _ => parse.build_flag = true,
        }
        if parse.bad {
            break;
        }
    }
    parse
}

fn classify_argv(args: &[String]) -> &'static str {
    let parse = parse_engine_argv(args);
    if parse.bad || parse.verbs > 1 {
        return "bad";
    }
    if parse.verbs == 1 {
        return if parse.recipes > 0 || parse.build_flag {
            "bad"
        } else {
            "lifecycle"
        };
    }
    if parse.has_root && parse.recipes == 1 {
        let recipe = parse.recipe.as_str();
        let base = recipe.rsplit('/').next().unwrap_or(recipe);
        let build = recipe.ends_with(".spec")
            || recipe.ends_with(".dsc")
            || recipe.ends_with(".kiwi")
            || recipe.ends_with(".productcompose")
            || matches!(
                base,
                "PKGBUILD" | "APKBUILD" | "flatpak.yaml" | "_preinstallimage" | "Dockerfile"
            );
        return if build { "build" } else { "bad" };
    }
    "bad"
}

fn classify_command(args: &[String]) -> Result<u8, String> {
    let argv: Vec<String> = match args.split_first() {
        Some((first, rest)) if first == "--" => rest.to_vec(),
        _ => args.to_vec(),
    };
    let parse = parse_engine_argv(&argv);
    let class = classify_argv(&argv);
    println!(
        "{}",
        serde_json::json!({
            "class": class,
            "recipe": parse.recipe,
            "root": parse.root,
            "verbs": parse.verbs,
            "recipes": parse.recipes,
            "build_flag": parse.build_flag,
            "bad": parse.bad,
        })
    );
    Ok(if class == "bad" { 1 } else { 0 })
}

// ---------------------------------------------------------------------------
// dev-validate: the fixture-only dev loop, hard bound 300s.
// The comparator, snapshot, and repro fixture suites run in
// parallel; corpus tables and the shell gate judge in-process.
// No OBS stack, no dual-run corpus, no distro matrix.

fn run_bounded(root: &Path, program: &str, args: &[&str], bound: Duration) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|error| format!("spawn {program}: {error}"))?;
    let deadline = Instant::now() + bound;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("{program} {} failed: {status}", args.join(" ")))
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} {} exceeded the {}s bound",
                        args.join(" "),
                        bound.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(format!("wait for {program}: {error}")),
        }
    }
}

fn dev_validate_command(args: &[String]) -> Result<u8, String> {
    let (root, rest) = root_from(args)?;
    if !rest.is_empty() {
        return Err("dev-validate: no arguments".to_owned());
    }
    let started = Instant::now();
    let bound = Duration::from_secs(300);
    let suites = [
        "tests/obs-harness/test-dualrun-compare.py",
        "tests/obs-harness/test-snapshot-extract.py",
        "tests/obs-harness/test-repro-gate.py",
    ];
    let mut handles = Vec::new();
    for suite in suites {
        let root = root.clone();
        handles.push(std::thread::spawn(move || {
            println!("dev-validate: python3 {suite}");
            run_bounded(&root, "python3", &[suite], bound)
        }));
    }
    let mut failures = Vec::new();
    if let Err(error) = corpus_check(&root) {
        failures.push(format!("corpus-check: {error}"));
    }
    match shell_gate(&root, &root.join("xtask/shell-allowlist.txt")) {
        Ok(diffs) => failures.extend(diffs.into_iter().map(|diff| format!("shell-gate: {diff}"))),
        Err(error) => failures.push(format!("shell-gate: {error}")),
    }
    for handle in handles {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => failures.push(error),
            Err(_) => failures.push("dev-validate: a suite thread panicked".to_owned()),
        }
    }
    if started.elapsed() > bound {
        failures.push("dev-validate: over the 300s bound".to_owned());
    }
    if failures.is_empty() {
        println!(
            "dev-validate: ok in {}s (bound 300s)",
            started.elapsed().as_secs()
        );
        Ok(0)
    } else {
        for failure in &failures {
            eprintln!("dev-validate: {failure}");
        }
        eprintln!("dev-validate: FAILED");
        Ok(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buildcrab_core::Stage;
    use buildcrab_core::contract::{ArtifactManifest, ArtifactRef, StageResult};

    fn argv(tokens: &[&str]) -> Vec<String> {
        tokens.iter().map(|token| (*token).to_owned()).collect()
    }

    #[test]
    fn shell_gate_counts_production_only() {
        let script = format!("const FOO{}: &str = \"x\";", SCRIPT_SUFFIX);
        let shell = format!(
            "let a = BuildCommand::{}(\"/bin/{}\", vec![]);",
            TYPED_CONSTRUCTOR, SHELL_NAMES[0]
        );
        let text = format!(
            "{script}\n{shell}\n#[cfg(test)]\nmod tests {{ const BAR{SCRIPT_SUFFIX}: &str = \"y\"; }}"
        );
        let counts = count_production(&text);
        assert_eq!(counts.get("script-const"), Some(&1));
        assert_eq!(counts.get("shell-literal"), Some(&1));
        assert_eq!(counts.get("shell-invocation"), Some(&1));
        // Production code after the test module counts
        // too: the module span is removed, not the rest
        // of the file. Braces inside strings and
        // comments in the module do not end it early.
        let text = format!(
            "#[cfg(test)]\nmod tests {{ const A{SCRIPT_SUFFIX}: &str = \"}}\"; /* }} */ }}\n{script}\n{shell}\n"
        );
        let counts = count_production(&text);
        assert_eq!(counts.get("script-const"), Some(&1), "{counts:?}");
        assert_eq!(counts.get("shell-literal"), Some(&1), "{counts:?}");
        assert_eq!(counts.get("shell-invocation"), Some(&1), "{counts:?}");
    }

    #[test]
    fn shell_gate_counts_bypass_spellings() {
        // Every spelling around the plain literal counts:
        // bare names through either constructor, bin paths
        // under either prefix, a `concat!` join, and an
        // identifier bound to a shell literal.
        let sh = SHELL_NAMES[0];
        let bash = SHELL_NAMES[1];
        let dash = SHELL_NAMES[2];
        let text = format!(
            "fn f() {{\n\
             let a = Command::new(\"{bash}\");\n\
             let b = Command::new(\"/usr/bin/{sh}\");\n\
             let c = BuildCommand::new(\"{dash}\", vec![]);\n\
             let d = Command::new(concat!(\"/bin/\", \"{sh}\"));\n\
             const PROG: &str = \"{bash}\";\n\
             let e = Command::new(PROG);\n\
             let f = Command::new(\"rpm\");\n\
             let g = PosixPath::new(\"/bin/{sh}\");\n\
             }}\n"
        );
        let counts = count_production(&text);
        assert_eq!(counts.get("shell-invocation"), Some(&5), "{counts:?}");
        // The /usr/bin path counts once, never also as
        // its /bin tail; the path-constructor declaration
        // beside it is the second literal, not an
        // invocation.
        assert_eq!(counts.get("shell-literal"), Some(&2), "{counts:?}");
    }

    #[test]
    fn allowlist_round_trips_and_diff_names_both_directions() {
        let mut counts = ShellCounts::default();
        counts
            .production
            .insert(("crates/x/src/lib.rs".to_owned(), "script-const"), 2);
        counts
            .harness
            .insert("tests/obs-harness/run.sh".to_owned(), 10);
        let parsed = parse_allowlist(&render_allowlist(&counts)).unwrap();
        assert_eq!(parsed, counts);
        assert!(shell_gate_diff(&counts, &parsed).is_empty());
        let mut shrunk = ShellCounts::default();
        shrunk
            .production
            .insert(("crates/x/src/lib.rs".to_owned(), "script-const"), 1);
        let diffs = shell_gate_diff(&shrunk, &counts);
        assert_eq!(diffs.len(), 2, "{diffs:?}");
        assert!(
            diffs
                .iter()
                .all(|diff| diff.contains("shrink the allowlist")),
            "{diffs:?}"
        );
        // The reverse direction is growth, refused by name.
        let diffs = shell_gate_diff(&counts, &shrunk);
        assert_eq!(diffs.len(), 2, "{diffs:?}");
        assert!(
            diffs.iter().all(|diff| diff.contains("growth refused")),
            "{diffs:?}"
        );
        assert!(parse_allowlist("production only three fields").is_err());
        assert!(
            parse_allowlist("production crates/x/src/lib.rs script-const 0").is_err(),
            "a zero entry is malformed"
        );
    }

    fn capture_dir(artifact: &[u8], lint: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.rpm"), artifact).unwrap();
        let digest = sha256_hex(artifact);
        let manifest = ArtifactManifest::new(
            vec![
                ArtifactRef::new("rpm", "hello.rpm")
                    .unwrap()
                    .with_size_bytes(artifact.len() as u64)
                    .with_sha256(digest)
                    .unwrap(),
            ],
            true,
        )
        .unwrap();
        let stages = [Stage::Init, Stage::Build, Stage::Artifacts]
            .into_iter()
            .map(|stage| StageResult::succeeded(stage, Duration::from_millis(3)))
            .collect();
        let verdict = Verdict::success(
            "0.1.1",
            Some("rpm".to_owned()),
            manifest,
            stages,
            Vec::new(),
            None,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("verdict.json"),
            serde_json::to_string(&verdict).unwrap(),
        )
        .unwrap();
        if let Some(lint) = lint {
            std::fs::write(dir.path().join("rpmcrab.json"), lint).unwrap();
        }
        dir
    }

    // The real core-published shape, verbatim fields.
    const LINT: &str = r#"{"program":"rpmcrab","version":"0.4.8","packages":2,"checks":48,"duration_secs":0.1,"findings":[{"level":"W","check":"no-url-tag","package":"hello","arch":"noarch","line":null,"details":[]}],"summary":{"errors":0,"warnings":1,"filtered":0,"packages":2,"specfiles":0,"exit_code":0}}"#;
    const LINT_ABSENT: &str = r#"{"program":"rpmcrab","status":"absent","exit_code":0,"findings":[],"summary":null,"note":"rpmcrab not installed in build root; skipping rpmcrab"}"#;

    #[test]
    fn compare_clean_and_differences() {
        let left = capture_dir(b"payload", Some(LINT));
        let right = capture_dir(b"payload", Some(LINT));
        let diffs = compare_captures(
            &load_capture(left.path()).unwrap(),
            &load_capture(right.path()).unwrap(),
        );
        assert!(diffs.is_empty(), "{diffs:?}");

        let changed = capture_dir(b"other", Some(LINT));
        let diffs = compare_captures(
            &load_capture(left.path()).unwrap(),
            &load_capture(changed.path()).unwrap(),
        );
        assert!(
            diffs
                .iter()
                .any(|diff| diff.starts_with("artifact.hello.rpm")),
            "{diffs:?}"
        );

        let no_lint = capture_dir(b"payload", None);
        let diffs = compare_captures(
            &load_capture(left.path()).unwrap(),
            &load_capture(no_lint.path()).unwrap(),
        );
        assert_eq!(diffs, ["rpmcrab.json: missing on the right"]);

        // The absent/broken status document compares as
        // itself, and against a full report it differs.
        let absent_left = capture_dir(b"payload", Some(LINT_ABSENT));
        let absent_right = capture_dir(b"payload", Some(LINT_ABSENT));
        let diffs = compare_captures(
            &load_capture(absent_left.path()).unwrap(),
            &load_capture(absent_right.path()).unwrap(),
        );
        assert!(diffs.is_empty(), "{diffs:?}");
        let diffs = compare_captures(
            &load_capture(left.path()).unwrap(),
            &load_capture(absent_left.path()).unwrap(),
        );
        assert!(
            diffs.iter().any(|diff| diff.starts_with("rpmcrab.")),
            "{diffs:?}"
        );
        // An invented shape is a parse error, never a pass.
        let invented = capture_dir(
            b"payload",
            Some(r#"{"findings":[],"summary":{"errors":0,"warnings":0,"info":0}}"#),
        );
        assert!(load_capture(invented.path()).is_err());

        let empty = tempfile::tempdir().unwrap();
        let diffs = compare_captures(
            &load_capture(left.path()).unwrap(),
            &load_capture(empty.path()).unwrap(),
        );
        // A missing verdict never masks the lint diff
        // beside it.
        assert_eq!(
            diffs,
            [
                "verdict: missing on the right",
                "rpmcrab.json: missing on the right"
            ]
        );
    }

    #[test]
    fn waivers_apply_and_unused_waivers_fail() {
        let waivers = vec![Waiver {
            field: "artifact".to_owned(),
            reason: "payload differs by design".to_owned(),
        }];
        let (kept, waived) = apply_waivers(
            vec!["artifact.hello.rpm: left a, right b".to_owned()],
            &waivers,
        );
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(waived.len(), 1);
        let (kept, _) = apply_waivers(Vec::new(), &waivers);
        assert_eq!(kept, ["waiver.artifact: unused waiver"]);
    }

    #[test]
    fn corpus_tables_parse_and_validate() {
        let text = r#"
backend_status() {
    case "$1" in
        rpm|deb) echo ok ;;
        *) echo unknown ;;
    esac
}
fixture_variant_status() {
    case "$1:$2" in
        rpm:tumbleweed|rpm:leap|deb:tumbleweed) echo ok ;;
        *) echo unknown ;;
    esac
}
variant_arch() {
    case "$1" in
        tumbleweed|leap) echo "x86_64" ;;
        *) return 1 ;;
    esac
}
modelled_binary_arch() {
    case "$1" in
        x86_64|aarch64)
            return 0 ;;
        *) return 1 ;;
    esac
}
variant_arch_allowed() {
    case "$1:$2" in
        leap:x86_64) return 0 ;;
        tumbleweed:*) modelled_binary_arch "$2" ;;
        *) return 1 ;;
    esac
}
tier_packages() {
    case "$1:$2" in
        rpm:smoke|deb:smoke)
            PACKAGES=(
                hello
                failing
            )
            ;;
        rpm:full|deb:full)
            PACKAGES=(
                hello
                extra
                failing
            )
            ;;
        *) return 1 ;;
    esac
}
"#;
        let corpus = parse_corpus(text).unwrap();
        assert_eq!(
            corpus.validate_identity("rpm", "leap", None).unwrap(),
            "x86_64"
        );
        assert!(
            corpus
                .validate_identity("rpm", "leap", Some("aarch64"))
                .is_err()
        );
        assert!(corpus.validate_identity("deb", "leap", None).is_err());
        check_tier_shape(&corpus, "rpm", false).unwrap();
        assert!(parse_corpus("backend_status() {\n}\n").is_err());
    }

    #[test]
    fn classify_build_lifecycle_and_bad() {
        assert_eq!(
            classify_argv(&argv(&[
                "--root",
                "/root",
                "--arch",
                "x86_64",
                "hello.spec"
            ])),
            "build"
        );
        assert_eq!(
            classify_argv(&argv(&[
                "--root=/root",
                "--kiwi-parameter",
                "--add-repo",
                "image.kiwi"
            ])),
            "build"
        );
        assert_eq!(
            classify_argv(&argv(&["--kill", "--root", "/root"])),
            "lifecycle"
        );
        assert_eq!(classify_argv(&argv(&["--sysrq", "b"])), "lifecycle");
        assert_eq!(
            classify_argv(&argv(&["--wipe", "--root", "/root", "hello.spec"])),
            "bad"
        );
        assert_eq!(classify_argv(&argv(&["--unknown", "hello.spec"])), "bad");
        assert_eq!(classify_argv(&argv(&["--root"])), "bad");
        assert_eq!(
            classify_argv(&argv(&["--root", "/root", "--ccache=other", "hello.spec"])),
            "bad"
        );
        assert_eq!(
            classify_argv(&argv(&[
                "--root",
                "/root",
                "--vm-type",
                "xen",
                "hello.spec"
            ])),
            "bad"
        );
        assert_eq!(classify_argv(&argv(&["hello.spec"])), "bad");
    }
}
