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

/// Whether a `cfg` predicate can only hold under
/// `test`: `test` itself, an `all(...)` with a
/// test-only argument, or an `any(...)` whose every
/// argument is test-only. `any(test, feature = ...)`
/// and `not(test)` are production shapes and count.
fn cfg_test_only(expr: &str) -> bool {
    let expr = expr.trim();
    if expr == "test" {
        return true;
    }
    for (name, every) in [("all", false), ("any", true)] {
        let Some(rest) = expr.strip_prefix(name) else {
            continue;
        };
        let Some(inner) = rest.trim_start().strip_prefix('(') else {
            continue;
        };
        let Some(inner) = inner.strip_suffix(')') else {
            continue;
        };
        let args = split_cfg_args(inner);
        if args.is_empty() {
            return false;
        }
        return if every {
            args.iter().all(|arg| cfg_test_only(arg))
        } else {
            args.iter().any(|arg| cfg_test_only(arg))
        };
    }
    false
}

/// Top-level comma-separated `cfg` arguments, commas
/// inside nested predicates and strings kept whole.
fn split_cfg_args(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = skip_non_code(bytes, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                args.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        args.push(tail);
    }
    args
}

/// Skip a string, raw string, char literal, or comment
/// starting at `i`, returning the index past it.
/// `None` when no such token starts there (a lifetime
/// is not a char literal).
fn skip_non_code(bytes: &[u8], i: usize) -> Option<usize> {
    if i >= bytes.len() {
        return None;
    }
    match bytes[i] {
        b'"' => {
            let mut i = i + 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            Some((i + 1).min(bytes.len()))
        }
        b'\'' => {
            if bytes.get(i + 1) == Some(&b'\\') {
                // An escaped char: one escape sequence
                // (`\\`, `\'`, `\n`, `\x41`, `\u{...}`),
                // then the closing quote.
                let mut j = i + 2;
                match bytes.get(j) {
                    Some(b'u') if bytes.get(j + 1) == Some(&b'{') => {
                        while j < bytes.len() && bytes[j] != b'}' {
                            j += 1;
                        }
                        j += 1;
                    }
                    Some(b'x') => j += 3,
                    Some(_) => j += 1,
                    None => return None,
                }
                (bytes.get(j) == Some(&b'\'')).then_some(j + 1)
            } else {
                // One whole char, multi-byte included:
                // a lifetime (`'a`, `'static`) has no
                // closing quote after its first char and
                // does not skip. Without the width, the
                // closing quote of `'é'` reads as the
                // opening quote of the next literal and
                // unbalances the span around it.
                let first = *bytes.get(i + 1)?;
                if first == b'\'' || first == b'\n' || first == b'\r' {
                    return None;
                }
                let width = match first {
                    0x00..=0x7f => 1,
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => return None,
                };
                let end = i + 1 + width;
                if bytes
                    .get(i + 2..end)
                    .is_none_or(|rest| rest.iter().any(|byte| !(0x80..=0xbf).contains(byte)))
                {
                    return None;
                }
                (bytes.get(end) == Some(&b'\'')).then_some(end + 1)
            }
        }
        b'/' if bytes.get(i + 1) == Some(&b'/') => {
            let mut i = i + 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            Some(i)
        }
        b'/' if bytes.get(i + 1) == Some(&b'*') => {
            let mut i = i + 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(i)
        }
        b'r' | b'b' | b'c'
            if i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') =>
        {
            // A raw string r"..." / r#"..."# (byte form
            // br#...# and C form cr#...# alike); a plain
            // identifier is not. A plain byte or C
            // string skips at its quote instead.
            let mut j = i + 1;
            if matches!(bytes[i], b'b' | b'c') {
                if bytes.get(j) == Some(&b'r') {
                    j += 1;
                } else {
                    return None;
                }
            }
            let hashes = bytes[j..].iter().take_while(|b| **b == b'#').count();
            if bytes.get(j + hashes) != Some(&b'"') {
                return None;
            }
            j += hashes + 1;
            while j < bytes.len() {
                if bytes[j] == b'"'
                    && bytes[j + 1..].iter().take_while(|b| **b == b'#').count() >= hashes
                {
                    return Some(j + 1 + hashes);
                }
                j += 1;
            }
            Some(bytes.len())
        }
        _ => None,
    }
}

/// One attribute at the head of `text`: its byte span,
/// whether it is a test-only `cfg`, and whether it is
/// an inner (`#![...]`) attribute. `cfg_attr` is not a
/// `cfg`: the item stands in production.
fn attribute_span(text: &str) -> Option<(usize, bool, bool)> {
    let bytes = text.as_bytes();
    let inner = text.starts_with("#![");
    if !inner && !text.starts_with("#[") {
        return None;
    }
    let mut i = if inner { 3 } else { 2 };
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        if let Some(end) = skip_non_code(bytes, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    if depth > 0 {
        return None;
    }
    let content = text[if inner { 3 } else { 2 }..i - 1].trim();
    let test_only = content
        .strip_prefix("cfg")
        .and_then(|rest| rest.trim_start().strip_prefix('('))
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(cfg_test_only);
    Some((i, test_only, inner))
}

/// Whether the item at the head of `text` opens with a
/// declaration keyword (past visibility and qualifiers),
/// whose generic parameter commas do not end it.
fn declaration_head(text: &str) -> bool {
    let mut rest = text.trim_start();
    loop {
        let word: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        match word.as_str() {
            "pub" => {
                rest = rest[word.len()..].trim_start();
                if let Some(paren) = rest.strip_prefix('(') {
                    let Some(close) = paren.find(')') else {
                        return false;
                    };
                    rest = paren[close + 1..].trim_start();
                }
            }
            "async" | "unsafe" | "default" => {
                rest = rest[word.len()..].trim_start();
            }
            // `extern crate` / `extern { ... }` and
            // `extern "C" fn` are declarations alike.
            "extern" => return true,
            "fn" | "mod" | "struct" | "enum" | "trait" | "impl" | "union" | "type" | "use"
            | "static" | "const" | "macro" | "macro_rules" => return true,
            _ => return false,
        }
    }
}

/// Byte span of the item at the head of `text`: a
/// declaration or statement to its balancing brace
/// block or its top-level semicolon, a field, variant,
/// or match arm to its top-level comma. Braces and
/// semicolons inside strings, comments, parentheses,
/// and brackets do not end it. `None` when no end is
/// found (the caller keeps the text, fail closed).
fn item_span(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    // A macro definition ends at its delimiter, which
    // need not be braces.
    let head = text.trim_start();
    if head.starts_with("macro_rules") || head.starts_with("macro ") {
        let mut i = 0;
        while i < bytes.len() {
            if let Some(end) = skip_non_code(bytes, i) {
                i = end;
                continue;
            }
            if matches!(bytes[i], b'(' | b'[' | b'{') {
                let end = balancing_span(bytes, i)?;
                let mut j = end;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                return Some(if bytes.get(j) == Some(&b';') {
                    j + 1
                } else {
                    end
                });
            }
            if bytes[i] == b';' {
                return Some(i + 1);
            }
            i += 1;
        }
        return None;
    }
    let declaration = declaration_head(text);
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(end) = skip_non_code(bytes, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' if paren == 0 && bracket == 0 => {
                let end = balancing_span(bytes, i)?;
                // A block initializer or use tree is
                // followed by its semicolon; a body is
                // the whole item.
                let mut j = end;
                loop {
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    match skip_non_code(bytes, j) {
                        Some(next) if bytes[j] == b'/' => j = next,
                        _ => break,
                    }
                }
                return Some(if bytes.get(j) == Some(&b';') {
                    j + 1
                } else {
                    end
                });
            }
            b';' if paren == 0 && bracket == 0 => return Some(i + 1),
            b',' if paren == 0 && bracket == 0 && !declaration => return Some(i + 1),
            b'}' if paren == 0 && bracket == 0 => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Index past the delimiter balancing the opener at
/// `i`, past string, char, and comment content.
fn balancing_span(bytes: &[u8], i: usize) -> Option<usize> {
    let (open, close) = match bytes[i] {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    let mut depth = 0usize;
    let mut i = i;
    while i < bytes.len() {
        if let Some(end) = skip_non_code(bytes, i) {
            i = end;
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

/// The production text of a source file: every item a
/// test-only `cfg` gates removed -- module, function,
/// constant, use, impl, statement, any shape, indented
/// or same-line -- with the production code before and
/// after it kept. A leading inner `#![cfg(test)]`
/// makes the whole file test-only. An item whose span
/// does not resolve keeps its text (fail closed: shell
/// in it counts rather than vanishing), and a `cfg`
/// that can hold in production counts whole.
fn production_text(text: &str) -> String {
    // A leading inner test-only cfg gates the file.
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        match attribute_span(trimmed) {
            Some((_, test_only, true)) => {
                if test_only {
                    return String::new();
                }
            }
            _ => break,
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut offset = 0usize;
    // Attributes seen and not yet attached to an item:
    // whether any is a test-only cfg, and where their
    // emitted text starts so it can be dropped with
    // the item.
    let mut pending: Option<(bool, usize)> = None;
    let mut lines = text.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = &line[indent..];
        // Attribute lines, possibly several attributes
        // and the item itself on one line, possibly an
        // attribute spanning lines.
        if trimmed.starts_with("#[") {
            let mut pos = indent;
            let mut test_only = pending.map(|(test_only, _)| test_only).unwrap_or(false);
            let mut resolved = true;
            loop {
                let rest = &text[offset + pos..];
                match attribute_span(rest) {
                    Some((span, attr_test_only, false)) => {
                        test_only |= attr_test_only;
                        pos += span;
                    }
                    _ => {
                        resolved = false;
                        break;
                    }
                }
                // Whitespace and comments between
                // attributes on the same line.
                let rest = &text[offset + pos..];
                let skipped = rest.len() - rest.trim_start_matches([' ', '\t', '\r']).len();
                pos += skipped;
                if !text[offset + pos..].starts_with("#[") {
                    break;
                }
            }
            if resolved {
                // What follows the attributes on their
                // last line: nothing, a comment, or the
                // item itself.
                let after = &text[offset + pos..];
                let line_end = after.find('\n').map(|at| at + 1).unwrap_or(after.len());
                let remainder = after[..line_end].trim();
                if remainder.is_empty() || remainder.starts_with("//") {
                    if pending.is_none() {
                        pending = Some((test_only, out.len()));
                    } else if let Some((pending_test_only, _)) = &mut pending {
                        *pending_test_only |= test_only;
                    }
                    // Emit the attribute lines whole; a
                    // test-only item drops them again.
                    let consumed = pos + line_end;
                    out.push_str(&text[offset..offset + consumed]);
                    let mut covered = line.len();
                    while covered < consumed {
                        match lines.next() {
                            Some(next) => covered += next.len(),
                            None => break,
                        }
                    }
                    offset += consumed;
                    continue;
                }
                if test_only && let Some(span) = item_span(&text[offset + pos..]) {
                    let truncate = pending.map(|(_, at)| at).unwrap_or(out.len());
                    out.truncate(truncate.min(out.len()));
                    out.push('\n');
                    let consumed = pos + span;
                    let mut covered = line.len();
                    let mut last = line;
                    while covered < consumed {
                        match lines.next() {
                            Some(next) => {
                                covered += next.len();
                                last = next;
                            }
                            None => break,
                        }
                    }
                    if covered > consumed {
                        out.push_str(&last[last.len() - (covered - consumed)..]);
                    }
                    offset += covered;
                    pending = None;
                    continue;
                }
            }
            // Production attributes, or an attribute or
            // item span that does not resolve: keep the
            // line whole, fail closed.
            pending = None;
            out.push_str(line);
            offset += line.len();
            continue;
        }
        // Doc comments, comments, and blank lines
        // between attributes and their item keep the
        // attachment.
        if pending.is_some() && (trimmed.trim().is_empty() || trimmed.starts_with("//")) {
            out.push_str(line);
            offset += line.len();
            continue;
        }
        if let Some((true, truncate)) = pending
            && let Some(span) = item_span(&text[offset..])
        {
            out.truncate(truncate.min(out.len()));
            out.push('\n');
            let mut covered = line.len();
            let mut last = line;
            while covered < span {
                match lines.next() {
                    Some(next) => {
                        covered += next.len();
                        last = next;
                    }
                    None => break,
                }
            }
            if covered > span {
                out.push_str(&last[last.len() - (covered - span)..]);
            }
            offset += covered;
            pending = None;
            continue;
        }
        pending = None;
        out.push_str(line);
        offset += line.len();
    }
    out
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

/// The balanced-parenthesis span of a `concat!` at the
/// head of `text`, string literals skipped whole so a
/// parenthesis inside one never moves the depth. An
/// unbalanced invocation spans the rest of the text.
fn concat_span(text: &str) -> &str {
    let Some(open) = text.find('(') else {
        return text;
    };
    let mut depth = 0usize;
    let mut index = open;
    let bytes = text.as_bytes();
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'"' {
                    if bytes[index] == b'\\' {
                        index += 1;
                    }
                    index += 1;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..=index];
                }
            }
            _ => {}
        }
        index += 1;
    }
    text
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
        // the gate. The scan stays inside the concat
        // invocation's balanced parentheses, so a nested
        // macro argument (`env!("PREFIX")`) neither ends
        // the join early nor lets a later literal outside
        // it count.
        let span = concat_span(text);
        let mut rest = span;
        while let Some(open) = rest.find('"') {
            let Some((literal, tail)) = head_literal(&rest[open..]) else {
                break;
            };
            if is_shell_program(literal) || literal.ends_with("/bin/") || literal == "/bin/" {
                return true;
            }
            rest = tail;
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
        let rest = ["let mut ", "static mut ", "const ", "static ", "let "]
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
                if value.chars().count() != 1 {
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
    let mut command = Command::new(program);
    command.args(args).current_dir(root).stdin(Stdio::null());
    // Dedicated process group: the timeout terminates
    // the group, so harness children do not outlive it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command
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
                    buildcrab_core::runner::kill_process_group(child.id());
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
    fn concat_with_nested_macro_still_spells_shell() {
        // The first `)` closes env!, not the concat: the
        // shell suffix after it still counts, and a
        // literal outside the concat does not.
        assert!(spells_shell(
            "concat!(env!(\"PREFIX\"), \"/bin/sh\")",
            &BTreeSet::new()
        ));
        assert!(!spells_shell(
            "concat!(env!(\"PREFIX\"), \"tool\")",
            &BTreeSet::new()
        ));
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
    fn shell_gate_cfg_test_only_shapes() {
        let script = format!("const FOO{}: &str = \"x\";", SCRIPT_SUFFIX);
        let shell = format!(
            "let a = BuildCommand::{}(\"/bin/{}\", vec![]);",
            TYPED_CONSTRUCTOR, SHELL_NAMES[0]
        );
        // Test-only items of every shape strip, with
        // production after them kept: module, function,
        // constant, use, impl, statement, indented,
        // pub(crate), same-line, doc comment between,
        // multi-line predicate, stacked attributes.
        let text = format!(
            "#[cfg(test)]\nmod tests {{ {script} }}\n\
             #[cfg(all(test, unix))]\nfn helper() {{ {shell} }}\n\
             #[cfg(test)]\nconst BAR{SCRIPT_SUFFIX}: &str = \"y\";\n\
             #[cfg(test)]\nuse std::fs;\n\
             #[cfg(test)]\nimpl Thing {{ fn f() {{ {shell} }} }}\n\
             fn outer() {{\n    #[cfg(test)]\n    {shell}\n}}\n\
             mod inner {{\n    #[cfg(test)]\n    mod tests {{ {script} }}\n}}\n\
             #[cfg(test)]\npub(crate) mod more {{ {script} }}\n\
             #[cfg(test)] mod same_line {{ {script} }}\n\
             #[cfg(test)]\n/// documented\nmod documented {{ {script} }}\n\
             #[cfg(all(\n    test,\n    unix\n))]\nmod multiline {{ {script} }}\n\
             #[allow(dead_code)] #[cfg(test)]\nmod stacked {{ {script} }}\n\
             #[cfg(test)] #[allow(dead_code)] fn stacked_fn() {{ {shell} }}\n\
             {script}\n{shell}\n"
        );
        let counts = count_production(&text);
        assert_eq!(counts.get("script-const"), Some(&1), "{counts:?}");
        assert_eq!(counts.get("shell-literal"), Some(&1), "{counts:?}");
        assert_eq!(counts.get("shell-invocation"), Some(&1), "{counts:?}");
        // Escaped-backslash and brace char literals do
        // not unbalance the module span.
        let text = format!(
            "#[cfg(test)]\nmod tests {{ const C: char = '\\\\'; const D: char = '{{'; {script} }}\n{script}\n"
        );
        let counts = count_production(&text);
        assert_eq!(counts.get("script-const"), Some(&1), "{counts:?}");
        // A multi-byte char literal beside a brace char
        // and a raw C string carrying a quote and brace
        // do not unbalance the module span either: both
        // literals skip whole.
        for literal in [
            "const C: [char; 2] = ['é','{'];",
            "const S: &std::ffi::CStr = cr#\"\"}\"#;",
        ] {
            let text = format!("#[cfg(test)]\nmod tests {{ {literal} {script} }}\n{script}\n");
            let counts = count_production(&text);
            assert_eq!(
                counts.get("script-const"),
                Some(&1),
                "{literal}: {counts:?}"
            );
        }
        // A leading inner test-only cfg gates the file.
        let text = format!("#![cfg(test)]\n{script}\n{shell}\n");
        assert!(count_production(&text).is_empty());
        // Predicates that can hold in production count
        // whole, as does cfg_attr: any(test, ...),
        // not(test), a feature named test.
        for attr in [
            "#[cfg(any(test, feature = \"x\"))]",
            "#[cfg(not(test))]",
            "#[cfg(feature = \"test\")]",
            "#[cfg_attr(test, allow(dead_code))]",
        ] {
            let text = format!("{attr}\nmod production {{ {script} }}\n");
            let counts = count_production(&text);
            assert_eq!(counts.get("script-const"), Some(&1), "{attr}: {counts:?}");
        }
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
             let mut prog = \"{sh}\";\n\
             let h = Command::new(prog);\n\
             }}\n"
        );
        let counts = count_production(&text);
        assert_eq!(counts.get("shell-invocation"), Some(&6), "{counts:?}");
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
        // One multibyte character is one character.
        assert_eq!(classify_argv(&argv(&["--sysrq", "é"])), "lifecycle");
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

    #[cfg(unix)]
    #[test]
    fn run_bounded_timeout_terminates_the_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let started = dir.path().join("child-started");
        let marker = dir.path().join("child-survived");
        // The grandchild proves it started by recording
        // its pid (and the child waits for that proof)
        // before either sleeps, so a Python that cannot
        // start or a child that exits with an error
        // cannot pass as a timeout: the diagnostic must
        // name the bound and the started marker must
        // exist. Termination is then checked on the pid
        // directly: the grandchild sleeps far past the
        // poll deadline, so a survivor is still alive
        // when the deadline expires whenever it started,
        // instead of the assertion racing its marker
        // delay against the timeout.
        let script = format!(
            "import pathlib, subprocess, sys, time\n\
             subprocess.Popen([sys.executable, '-c', \
             'import os, time, pathlib; \
             pathlib.Path({started:?}).write_text(str(os.getpid())); \
             time.sleep(30); \
             pathlib.Path({marker:?}).write_text(\"x\")'])\n\
             while not (pathlib.Path({started:?}).exists() \
             and pathlib.Path({started:?}).read_text().strip()):\n\
             \x20   time.sleep(0.01)\n\
             time.sleep(30)\n",
            started = started.to_string_lossy(),
            marker = marker.to_string_lossy()
        );
        let result = run_bounded(
            dir.path(),
            "python3",
            &["-c", &script],
            Duration::from_secs(2),
        );
        let error = result.expect_err("the bound must fire");
        assert!(
            error.contains("exceeded the 2s bound"),
            "not the timeout diagnostic: {error}"
        );
        let pid = std::fs::read_to_string(&started)
            .unwrap_or_else(|error| panic!("grandchild never started: {error}"));
        let pid = pid.trim();
        assert!(!pid.is_empty(), "grandchild never started");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // A zombie orphan not yet reaped still answers
            // kill -0; its ps state gives it away.
            let alive = match std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", pid])
                .output()
            {
                Ok(output) => {
                    output.status.success()
                        && !String::from_utf8_lossy(&output.stdout)
                            .trim()
                            .starts_with('Z')
                }
                Err(error) => panic!("ps failed: {error}"),
            };
            if !alive {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "harness grandchild {pid} outlived the timeout"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!marker.exists(), "harness child outlived the timeout");
    }
}
