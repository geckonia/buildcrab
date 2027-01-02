//! Shell into a prepared root: the contract surface a caller
//! uses to debug a preserved build root without another
//! engine.
//!
//! One invocation enters the root the request layout names,
//! runs the command fragments through the root's shell
//! as the build user, and returns the exit code with stdout
//! and stderr separate. Each fragment runs as its own
//! brace group joined with `&&`, so a failing fragment
//! stops the rest and its exit is the shell exit, and a
//! fragment ending in a comment or carrying a heredoc
//! cannot swallow the fragments after it. Each group
//! runs with stdin from `/dev/null`, so a fragment
//! reading stdin cannot consume the payload the later
//! fragments travel in; a heredoc, pipe, or explicit
//! redirect in the fragment overrides that guard. A
//! fragment must be a complete command: one ending
//! inside a quote, heredoc, or compound construct
//! refuses instead of merging with the next fragment.
//! They travel on the shell's stdin, never in argv a
//! neighbouring process could read. There is no
//! interactive shell: an empty fragment list refuses.
//!
//! The caller owns isolation, as with a build: the engine
//! runs inside the per-build container and the root is a
//! directory in it (a copy of the preserved root, so the
//! shell cannot mutate the preserved tree). The shell
//! runs as one build step through the in-root executor,
//! so process management is the build steps' whole: the
//! identity-drop helper mounts proc/sys/dev in a private
//! namespace, chroots, drops to the build user with
//! supplementary groups cleared, and execs the root
//! shell; the step's process group and cgroup contain
//! every descendant, the timeout kills the whole step,
//! and output readers and the stdin writer join bounded
//! with truncation recorded, never discarded. A denied
//! mount, chroot, or drop refuses by name; nothing runs
//! outside the root or at a downgraded identity as a
//! substitute.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::contract::{
    BuildRequest, BuildUserRef, ContractError, ContractRange, ErrorKind, RootLayout,
};
#[cfg(target_os = "linux")]
use crate::executor::{DEFAULT_BUILD_GID, DEFAULT_BUILD_UID, RootExecutor};
#[cfg(any(target_os = "linux", test))]
use crate::install::StepOutcome;
#[cfg(target_os = "linux")]
use crate::install::{
    ExecutorErrorKind, ProgramState, Step, StepExecutor, classify_program_path_in_root,
};
#[cfg(target_os = "linux")]
use crate::runner::BuildUser;
use crate::runner::PosixPath;

/// Most command fragments one shell run takes.
pub const MAX_SHELL_COMMANDS: usize = 1024;
/// Largest total fragment payload, bytes.
pub const MAX_SHELL_COMMAND_BYTES: usize = 64 * 1024;
/// Longest shell timeout, seconds.
pub const MAX_SHELL_TIMEOUT_SECS: u64 = 604_800;

/// One shell invocation against a prepared root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawShellRequest")]
pub struct ShellRequest {
    contract_version: u32,
    root_layout: RootLayout,
    commands: Vec<String>,
    timeout_secs: NonZeroU64,
    #[serde(skip_serializing_if = "Option::is_none")]
    build_user: Option<BuildUserRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workdir: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShellRequest {
    contract_version: u32,
    root_layout: RootLayout,
    commands: Vec<String>,
    timeout_secs: NonZeroU64,
    #[serde(default)]
    build_user: Option<BuildUserRef>,
    #[serde(default)]
    workdir: Option<String>,
}

impl TryFrom<RawShellRequest> for ShellRequest {
    type Error = ContractError;

    fn try_from(raw: RawShellRequest) -> Result<Self, ContractError> {
        let mut request = ShellRequest::new(raw.root_layout, raw.commands, raw.timeout_secs)?;
        if raw.contract_version != BuildRequest::CONTRACT_VERSION {
            return Err(ContractError::UnsupportedContractVersion {
                found: raw.contract_version,
                supported: BuildRequest::CONTRACT_VERSION,
            });
        }
        request.build_user = raw.build_user;
        if let Some(workdir) = raw.workdir {
            request = request.with_workdir(workdir)?;
        }
        Ok(request)
    }
}

impl ShellRequest {
    /// A shell run over `commands` in the layout root,
    /// bounded by `timeout_secs`.
    pub fn new(
        root_layout: RootLayout,
        commands: Vec<String>,
        timeout_secs: NonZeroU64,
    ) -> Result<Self, ContractError> {
        validate_commands(&commands)?;
        if timeout_secs.get() > MAX_SHELL_TIMEOUT_SECS {
            return Err(ContractError::InvalidField {
                field: "timeout_secs",
                reason: "must not exceed the shell timeout bound",
            });
        }
        Ok(ShellRequest {
            contract_version: BuildRequest::CONTRACT_VERSION,
            root_layout,
            commands,
            timeout_secs,
            build_user: None,
            workdir: None,
        })
    }

    /// Run as this build user instead of the default.
    pub fn with_build_user(mut self, build_user: BuildUserRef) -> Self {
        self.build_user = Some(build_user);
        self
    }

    /// Run in this directory inside the root instead of the
    /// layout build directory. Spellings naming the same
    /// directory (repeated or trailing separators) store
    /// as the one canonical path; dot, parent, colon, and
    /// control spellings refuse as a step workdir does.
    pub fn with_workdir(mut self, workdir: impl Into<String>) -> Result<Self, ContractError> {
        let workdir = workdir.into();
        let canonical = canonical_workdir_spelling(&workdir);
        PosixPath::new(canonical.clone()).map_err(|_| ContractError::InvalidField {
            field: "workdir",
            reason: "must be an absolute path inside the root",
        })?;
        self.workdir = Some(canonical);
        Ok(self)
    }

    /// Serialized contract version.
    pub fn contract_version(&self) -> u32 {
        self.contract_version
    }

    /// The prepared root layout.
    pub fn root_layout(&self) -> &RootLayout {
        &self.root_layout
    }

    /// Command fragments, in order.
    pub fn commands(&self) -> &[String] {
        &self.commands
    }

    /// Timeout bound, seconds.
    pub fn timeout_secs(&self) -> NonZeroU64 {
        self.timeout_secs
    }

    /// Build user identity, when named.
    pub fn build_user(&self) -> Option<BuildUserRef> {
        self.build_user
    }

    /// Workdir inside the root, when named.
    pub fn workdir(&self) -> Option<&str> {
        self.workdir.as_deref()
    }
}

/// One spelling for a workdir: repeated and trailing
/// separators collapse, every other component (dot and
/// parent included) is left for [`PosixPath`] to judge.
/// A relative spelling stays relative and refuses there.
fn canonical_workdir_spelling(workdir: &str) -> String {
    if !workdir.starts_with('/') {
        return workdir.to_owned();
    }
    let parts: Vec<&str> = workdir.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// The directory the shell step runs in: the named
/// workdir, else the layout build directory derived
/// from its components, so a noncanonical layout
/// spelling (`work//build/`) names the same directory
/// the layout created instead of refusing on its
/// spelling. A layout directory a step workdir cannot
/// name (a colon component) refuses by name here, as
/// it does for a build step.
#[cfg(any(target_os = "linux", test))]
fn shell_workdir(request: &ShellRequest) -> Result<PosixPath, String> {
    let spelling = match request.workdir() {
        Some(workdir) => workdir.to_owned(),
        None => format!(
            "/{}",
            crate::backend::posix_path(request.root_layout().build())
                .map_err(|error| format!("shell workdir refuses: {error}"))?
        ),
    };
    PosixPath::new(spelling).map_err(|error| format!("shell workdir refuses: {error}"))
}

/// The stdin payload for the fragments: each fragment
/// is its own brace group, groups joined with `&&` on
/// their own lines and each group redirected from
/// `/dev/null`. A plain `a && b` join lets a fragment
/// ending in a comment comment out every later
/// fragment, and a heredoc fragment's delimiter line
/// carries the join so the heredoc swallows the rest;
/// the group lines keep both inside their fragment.
/// The redirect keeps a stdin-reading fragment (`cat`,
/// `read`) from consuming the payload the later
/// fragments travel in, while a heredoc, pipe, or
/// explicit redirect in the fragment overrides it for
/// that command. Groups run in the shell itself, so a
/// fragment's `cd` and variables carry to the next.
/// Validation refuses a fragment that ends inside a
/// quote, heredoc, or compound construct, so no
/// fragment merges with the next or drops it silently.
#[cfg(target_os = "linux")]
fn join_fragments(commands: &[String]) -> String {
    let mut payload = String::new();
    for (index, command) in commands.iter().enumerate() {
        if index > 0 {
            payload.push_str(" && ");
        }
        payload.push_str("{\n");
        payload.push_str(command);
        if !command.ends_with('\n') {
            payload.push('\n');
        }
        payload.push_str("} </dev/null");
    }
    payload.push('\n');
    payload
}

fn validate_commands(commands: &[String]) -> Result<(), ContractError> {
    if commands.is_empty() {
        return Err(ContractError::InvalidField {
            field: "commands",
            reason: "must name at least one command fragment; \
                     an empty list is not an interactive shell",
        });
    }
    if commands.len() > MAX_SHELL_COMMANDS {
        return Err(ContractError::InvalidField {
            field: "commands",
            reason: "must not exceed the shell command count bound",
        });
    }
    let mut total = 0usize;
    for command in commands {
        if command.trim().is_empty() {
            return Err(ContractError::InvalidField {
                field: "commands",
                reason: "must not carry a blank command fragment",
            });
        }
        if command.contains('\0') {
            return Err(ContractError::InvalidField {
                field: "commands",
                reason: "must not carry NUL in a command fragment",
            });
        }
        if command
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
        {
            return Err(ContractError::InvalidField {
                field: "commands",
                reason: "must carry a command, not only comments",
            });
        }
        if let Some(reason) = fragment_refusal(command) {
            return Err(ContractError::InvalidField {
                field: "commands",
                reason,
            });
        }
        total = total.saturating_add(command.len());
    }
    if total > MAX_SHELL_COMMAND_BYTES {
        return Err(ContractError::InvalidField {
            field: "commands",
            reason: "must not exceed the shell command byte bound",
        });
    }
    Ok(())
}

/// Why a fragment is not one complete command, when it
/// is not. The group join cannot contain a fragment
/// ending inside a quote, heredoc, substitution, or
/// compound construct: the shell would merge it with
/// the join and the next fragment and run neither as
/// written, beside a success exit. A trailing operator,
/// redirect, or line continuation merges the same way.
/// This scanner judges completeness only, not full
/// shell syntax: a balanced but invalid fragment still
/// reaches the shell, which errors naming itself. A
/// backslash in a comment does not continue the line,
/// and a continuation followed by a blank or comment
/// line ends the command, so both complete. Exotic
/// shapes the scanner cannot judge refuse here rather
/// than merge silently. A reserved word after a complex,
/// assignment, or redirect command name is an argument,
/// not a compound opener or closer, and a character
/// class containing `]` does not close a test bracket.
fn fragment_refusal(command: &str) -> Option<&'static str> {
    FragmentScanner::new(command).run()
}

const INCOMPLETE: &str = "must carry complete command fragments, not one ending \
                          inside a quote, heredoc, or compound construct";
const CONTINUATION: &str = "must not end in a line continuation";

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaseState {
    Subject,
    ExpectIn,
    Pattern,
    Body,
}

/// Where a character class scan stands: a `]` right
/// after `[` or its negation is a member, a POSIX
/// subexpression ends at its own `:]`, `=]`, or `.]`,
/// and only a later unescaped `]` closes the class.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClassState {
    Start,
    Negated,
    Body,
    Posix(char),
}

/// What a paren group holds: commands whose reserved
/// words judge, pattern or array words whose reserved
/// spellings are plain text, or a function definition's
/// empty parens.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ParenKind {
    Command,
    Pattern,
    Array,
    Function,
}

/// The word and command position a word-part group
/// (substitution, process substitution, extglob, array,
/// bracket group) interrupts, restored when it closes
/// so the group cannot leak its inner position outward.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SavedWord {
    at_command_start: bool,
    word_started: bool,
    word_complex: bool,
    word_command: bool,
    word_redirect: bool,
    expect_command: bool,
    expect_redirect: bool,
    expect_function_body: bool,
    function_name_pending: bool,
    function_paren_pending: bool,
    after_compound: bool,
    redirect_suffix: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    Single {
        ansi: bool,
    },
    Double,
    Backquote,
    Param {
        brace: usize,
    },
    Arith {
        paren: usize,
        command: bool,
    },
    Paren {
        kind: ParenKind,
        saved: Option<SavedWord>,
    },
    Bracket,
    CharClass {
        state: ClassState,
    },
    BraceGroup,
    If {
        then_seen: bool,
    },
    Loop {
        do_seen: bool,
    },
    Case {
        state: CaseState,
    },
}

struct FragmentScanner {
    chars: Vec<char>,
    index: usize,
    stack: Vec<Frame>,
    heredocs: std::collections::VecDeque<(String, bool)>,
    word: String,
    word_started: bool,
    word_complex: bool,
    word_command: bool,
    word_redirect: bool,
    at_command_start: bool,
    expect_command: bool,
    expect_redirect: bool,
    expect_function_body: bool,
    function_name_pending: bool,
    function_paren_pending: bool,
    after_compound: bool,
    redirect_suffix: bool,
    dangling_continuation: bool,
}

impl FragmentScanner {
    fn new(command: &str) -> Self {
        FragmentScanner {
            chars: command.chars().collect(),
            index: 0,
            stack: Vec::new(),
            heredocs: std::collections::VecDeque::new(),
            word: String::new(),
            word_started: false,
            word_complex: false,
            word_command: false,
            word_redirect: false,
            at_command_start: true,
            expect_command: false,
            expect_redirect: false,
            expect_function_body: false,
            function_name_pending: false,
            function_paren_pending: false,
            after_compound: false,
            redirect_suffix: false,
            dangling_continuation: false,
        }
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.index + ahead).copied()
    }

    fn top(&self) -> Option<Frame> {
        self.stack.last().copied()
    }

    /// Inside a quote, parameter, arithmetic, or test
    /// bracket, operators and comments lose their
    /// command meaning; everywhere else they keep it.
    fn plain(&self) -> bool {
        !matches!(
            self.top(),
            Some(
                Frame::Single { .. }
                    | Frame::Double
                    | Frame::Backquote
                    | Frame::Param { .. }
                    | Frame::Arith { .. }
                    | Frame::Bracket
                    | Frame::CharClass { .. }
            )
        )
    }

    fn in_case_pattern(&self) -> bool {
        matches!(
            self.top(),
            Some(Frame::Case {
                state: CaseState::Pattern
            })
        )
    }

    /// Inside a pattern or array group, reserved
    /// spellings are pattern text or elements, never
    /// compound openers or closers.
    fn pattern_context(&self) -> bool {
        matches!(
            self.top(),
            Some(Frame::Paren {
                kind: ParenKind::Pattern | ParenKind::Array,
                ..
            })
        )
    }

    fn in_pattern_group(&self) -> bool {
        matches!(
            self.top(),
            Some(Frame::Paren {
                kind: ParenKind::Pattern,
                ..
            })
        )
    }

    fn start_word(&mut self) {
        if !self.word_started {
            self.word_started = true;
            self.word_command =
                self.at_command_start && !self.expect_redirect && !self.pattern_context();
            self.word_redirect = self.expect_redirect;
            self.expect_redirect = false;
            self.expect_command = false;
            self.expect_function_body = false;
            self.function_paren_pending = false;
        }
    }

    /// Whether a redirect operator here is the suffix
    /// of the compound command just closed, allowing
    /// an fd number word directly before it.
    fn redirect_suffix_ahead(&self) -> bool {
        self.after_compound
            && (!self.word_started
                || (!self.word_complex
                    && !self.word.is_empty()
                    && self.word.bytes().all(|byte| byte.is_ascii_digit())))
    }

    fn saved_word(&self, complex: bool) -> SavedWord {
        SavedWord {
            at_command_start: self.at_command_start,
            word_started: self.word_started,
            word_complex: self.word_complex || complex,
            word_command: self.word_command,
            word_redirect: self.word_redirect,
            expect_command: self.expect_command,
            expect_redirect: self.expect_redirect,
            expect_function_body: self.expect_function_body,
            function_name_pending: self.function_name_pending,
            function_paren_pending: self.function_paren_pending,
            after_compound: self.after_compound,
            redirect_suffix: self.redirect_suffix,
        }
    }

    fn restore_word(&mut self, saved: SavedWord) {
        self.at_command_start = saved.at_command_start;
        self.word.clear();
        self.word_started = saved.word_started;
        self.word_complex = saved.word_complex;
        self.word_command = saved.word_command;
        self.word_redirect = saved.word_redirect;
        self.expect_command = saved.expect_command;
        self.expect_redirect = saved.expect_redirect;
        self.expect_function_body = saved.expect_function_body;
        self.function_name_pending = saved.function_name_pending;
        self.function_paren_pending = saved.function_paren_pending;
        self.after_compound = saved.after_compound;
        self.redirect_suffix = saved.redirect_suffix;
    }

    /// Open a paren group with a fresh inner word and
    /// position; a saved outer word restores on close.
    fn push_paren(&mut self, kind: ParenKind, saved: Option<SavedWord>) {
        self.stack.push(Frame::Paren { kind, saved });
        self.word.clear();
        self.word_started = false;
        self.word_complex = false;
        self.word_command = false;
        self.word_redirect = false;
        self.expect_command = false;
        self.expect_redirect = false;
        self.expect_function_body = false;
        self.function_name_pending = false;
        self.function_paren_pending = false;
        self.after_compound = false;
        self.redirect_suffix = false;
        self.at_command_start = matches!(kind, ParenKind::Command | ParenKind::Function);
    }

    /// Whether the next non-blank text is an empty
    /// paren pair, a function definition's parens.
    fn next_is_empty_paren(&self) -> bool {
        let mut ahead = 0;
        while matches!(self.peek(ahead), Some(' ' | '\t')) {
            ahead += 1;
        }
        if self.peek(ahead) != Some('(') {
            return false;
        }
        ahead += 1;
        while matches!(self.peek(ahead), Some(' ' | '\t' | '\n')) {
            ahead += 1;
        }
        self.peek(ahead) == Some(')')
    }

    /// Whether the `[` at the cursor opens a character
    /// class closing inside this word or test bracket.
    /// A `[` with no such close is literal text, and a
    /// class carrying a substitution is left to the
    /// substitution scan, which judges its own close.
    fn class_ahead(&self) -> bool {
        let mut index = self.index + 1;
        if matches!(self.chars.get(index), Some('^' | '!')) {
            index += 1;
        }
        if self.chars.get(index) == Some(&']') {
            index += 1;
        }
        while index < self.chars.len() {
            if index > self.index + 4096 {
                // A class this long is judged by the
                // class scan itself, which refuses if
                // it never closes, rather than by an
                // unbounded lookahead per `[`.
                return true;
            }
            match self.chars[index] {
                ']' => return true,
                ' ' | '\t' | '\r' | '\n' => return false,
                '\\' => index += 2,
                quote @ ('\'' | '"') => {
                    index += 1;
                    while index < self.chars.len()
                        && index <= self.index + 4096
                        && self.chars[index] != quote
                    {
                        if quote == '"' && self.chars[index] == '\\' {
                            index += 1;
                        }
                        index += 1;
                    }
                    if index > self.index + 4096 {
                        return true;
                    }
                    if index >= self.chars.len() {
                        return false;
                    }
                    index += 1;
                }
                '`' => return false,
                '$' if matches!(self.chars.get(index + 1), Some('(' | '{' | '\'' | '"')) => {
                    return false;
                }
                '[' if matches!(self.chars.get(index + 1), Some(':' | '=' | '.')) => {
                    let kind = self.chars[index + 1];
                    index += 2;
                    while index + 1 < self.chars.len()
                        && index <= self.index + 4096
                        && !(self.chars[index] == kind && self.chars[index + 1] == ']')
                    {
                        index += 1;
                    }
                    if index > self.index + 4096 {
                        return true;
                    }
                    if index + 1 >= self.chars.len() {
                        return false;
                    }
                    index += 2;
                }
                _ => index += 1,
            }
        }
        false
    }

    /// A finished token in a case subject position
    /// moves the case to expecting its `in`.
    fn token_done(&mut self) {
        if let Some(Frame::Case {
            state: state @ CaseState::Subject,
        }) = self.stack.last_mut()
        {
            *state = CaseState::ExpectIn;
        }
    }

    /// Judge a finished word: reserved words act only
    /// in command position, and a complex, assignment,
    /// or redirect command name ends reserved-word
    /// recognition for what follows, so a reserved
    /// spelling after it is a plain argument. A case
    /// subject or `in` advances the case.
    fn finish_word(&mut self) -> Option<&'static str> {
        if !self.word_started {
            return None;
        }
        let word = std::mem::take(&mut self.word);
        let complex = self.word_complex;
        let command = self.word_command;
        let redirect = self.word_redirect;
        self.word_started = false;
        self.word_complex = false;
        self.word_command = false;
        self.word_redirect = false;
        if redirect {
            // A redirect after a compound command is
            // its suffix, so reserved recognition for
            // the enclosing construct survives it; a
            // redirect before a command name ends it.
            self.at_command_start = self.redirect_suffix;
            self.after_compound = self.redirect_suffix;
            self.redirect_suffix = false;
            return None;
        }
        if self.function_name_pending {
            self.function_name_pending = false;
            self.expect_function_body = true;
            self.function_paren_pending = self.next_is_empty_paren();
            self.at_command_start = true;
            self.after_compound = false;
            return None;
        }
        if let Some(Frame::Case { state }) = self.top() {
            match state {
                CaseState::Subject => {
                    self.after_compound = false;
                    self.token_done();
                    return None;
                }
                CaseState::ExpectIn if !complex && word == "in" => {
                    if let Some(Frame::Case { state }) = self.stack.last_mut() {
                        *state = CaseState::Pattern;
                    }
                    self.at_command_start = false;
                    self.after_compound = false;
                    return None;
                }
                CaseState::Pattern => {
                    // `esac` closes the case unless a
                    // pattern paren makes it a pattern.
                    if !complex && word == "esac" && !self.next_is_pattern_paren() {
                        self.stack.pop();
                        self.at_command_start = true;
                        self.after_compound = true;
                    } else {
                        self.after_compound = false;
                    }
                    return None;
                }
                _ => {}
            }
        }
        if self.pattern_context() {
            self.at_command_start = false;
            self.after_compound = false;
            return None;
        }
        if !command || complex {
            if command {
                self.at_command_start = false;
            }
            self.after_compound = false;
            self.token_done();
            return None;
        }
        self.after_compound = false;
        match word.as_str() {
            "if" | "elif" => {
                if word == "elif" {
                    match self.top() {
                        Some(Frame::If { then_seen: true }) => {}
                        _ => return Some(INCOMPLETE),
                    }
                    if let Some(Frame::If { then_seen }) = self.stack.last_mut() {
                        *then_seen = false;
                    }
                } else {
                    self.stack.push(Frame::If { then_seen: false });
                }
                self.at_command_start = true;
            }
            "then" => match self.top() {
                Some(Frame::If { then_seen: false }) => {
                    if let Some(Frame::If { then_seen }) = self.stack.last_mut() {
                        *then_seen = true;
                    }
                    self.at_command_start = true;
                }
                _ => return Some(INCOMPLETE),
            },
            "else" => match self.top() {
                Some(Frame::If { then_seen: true }) => self.at_command_start = true,
                _ => return Some(INCOMPLETE),
            },
            "fi" => match self.top() {
                Some(Frame::If { then_seen: true }) => {
                    self.stack.pop();
                    self.at_command_start = true;
                    self.after_compound = true;
                }
                _ => return Some(INCOMPLETE),
            },
            "for" | "select" => {
                self.stack.push(Frame::Loop { do_seen: false });
                self.at_command_start = false;
            }
            "while" | "until" => {
                self.stack.push(Frame::Loop { do_seen: false });
                self.at_command_start = true;
            }
            "do" => match self.top() {
                Some(Frame::Loop { do_seen: false }) => {
                    if let Some(Frame::Loop { do_seen }) = self.stack.last_mut() {
                        *do_seen = true;
                    }
                    self.at_command_start = true;
                }
                _ => return Some(INCOMPLETE),
            },
            "done" => match self.top() {
                Some(Frame::Loop { do_seen: true }) => {
                    self.stack.pop();
                    self.at_command_start = true;
                    self.after_compound = true;
                }
                _ => return Some(INCOMPLETE),
            },
            "case" => {
                self.stack.push(Frame::Case {
                    state: CaseState::Subject,
                });
                self.at_command_start = false;
            }
            "esac" => match self.top() {
                Some(Frame::Case {
                    state: CaseState::Body,
                }) => {
                    self.stack.pop();
                    self.at_command_start = true;
                    self.after_compound = true;
                }
                _ => return Some(INCOMPLETE),
            },
            "function" => {
                self.function_name_pending = true;
                self.at_command_start = false;
            }
            "time" => self.at_command_start = true,
            "coproc" => {
                self.expect_command = true;
                self.at_command_start = true;
            }
            _ => {
                self.at_command_start = false;
                if is_name(&word) && self.next_is_empty_paren() {
                    self.expect_function_body = true;
                    self.function_paren_pending = true;
                }
            }
        }
        None
    }

    fn next_is_pattern_paren(&self) -> bool {
        let mut ahead = 0;
        while matches!(self.peek(ahead), Some(' ' | '\t')) {
            ahead += 1;
        }
        self.peek(ahead) == Some(')')
    }

    /// Consume the heredoc bodies a newline starts, in
    /// operator order. A delimiter line is exact, with
    /// leading tabs stripped for `<<-`.
    fn consume_heredocs(&mut self) {
        while let Some((delimiter, strip_tabs)) = self.heredocs.pop_front() {
            loop {
                if self.index >= self.chars.len() {
                    // No delimiter before the fragment
                    // ends: keep it pending so the final
                    // judgement refuses.
                    self.heredocs.push_front((delimiter, strip_tabs));
                    return;
                }
                let start = self.index;
                while self.index < self.chars.len() && self.chars[self.index] != '\n' {
                    self.index += 1;
                }
                let line: String = self.chars[start..self.index].iter().collect();
                if self.index < self.chars.len() {
                    self.index += 1;
                }
                let judged = if strip_tabs {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if judged == delimiter {
                    break;
                }
            }
        }
    }

    /// Parse a heredoc delimiter word after `<<` or
    /// `<<-`, queueing its body. Quote removal applies;
    /// no expansion does.
    fn parse_heredoc(&mut self, strip_tabs: bool) -> Option<&'static str> {
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.index += 1;
        }
        let mut delimiter = String::new();
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
                '\\' => {
                    self.index += 1;
                    match self.peek(0) {
                        Some(escaped) if escaped != '\n' => {
                            delimiter.push(escaped);
                            self.index += 1;
                        }
                        _ => return Some(INCOMPLETE),
                    }
                }
                '\'' | '"' => {
                    self.index += 1;
                    loop {
                        match self.peek(0) {
                            Some(closing) if closing == c => {
                                self.index += 1;
                                break;
                            }
                            Some(inner) if inner != '\n' => {
                                delimiter.push(inner);
                                self.index += 1;
                            }
                            _ => return Some(INCOMPLETE),
                        }
                    }
                }
                _ => {
                    delimiter.push(c);
                    self.index += 1;
                }
            }
        }
        if delimiter.is_empty() {
            return Some(INCOMPLETE);
        }
        self.heredocs.push_back((delimiter, strip_tabs));
        self.at_command_start = self.redirect_suffix;
        self.after_compound = self.redirect_suffix;
        self.redirect_suffix = false;
        None
    }

    fn set_class_state(&mut self, next: ClassState) {
        if let Some(Frame::CharClass { state }) = self.stack.last_mut() {
            *state = next;
        }
    }

    fn run(mut self) -> Option<&'static str> {
        while self.index < self.chars.len() {
            let c = self.chars[self.index];
            // Any character after a continuation, blank
            // and comment lines included, ends the
            // command the continuation joined.
            self.dangling_continuation = false;
            match self.top() {
                Some(Frame::Single { ansi }) => {
                    self.index += 1;
                    if ansi && c == '\\' {
                        // An escaped character, the quote
                        // included, stays inside.
                        if self.index < self.chars.len() {
                            self.index += 1;
                        }
                    } else if c == '\'' {
                        self.stack.pop();
                    }
                    continue;
                }
                Some(Frame::Double) => {
                    if c == '"' {
                        self.index += 1;
                        self.stack.pop();
                    } else if c == '\\' {
                        self.index += 1;
                        if self.peek(0) == Some('\n') {
                            self.index += 1;
                            self.dangling_continuation = true;
                        } else if self.index < self.chars.len() {
                            self.index += 1;
                        }
                    } else if c == '`' {
                        self.index += 1;
                        self.stack.push(Frame::Backquote);
                    } else if c == '$' && self.expansion() {
                        continue;
                    } else {
                        self.index += 1;
                    }
                    continue;
                }
                Some(Frame::Backquote) => {
                    if c == '`' {
                        self.index += 1;
                        self.stack.pop();
                    } else if c == '\\' {
                        self.index += 1;
                        if self.index < self.chars.len() {
                            self.index += 1;
                        }
                    } else if c == '$' && self.expansion() {
                        continue;
                    } else {
                        self.index += 1;
                    }
                    continue;
                }
                Some(Frame::Param { .. }) => {
                    if c == '\'' {
                        self.index += 1;
                        self.stack.push(Frame::Single { ansi: false });
                    } else if c == '"' {
                        self.index += 1;
                        self.stack.push(Frame::Double);
                    } else if c == '`' {
                        self.index += 1;
                        self.stack.push(Frame::Backquote);
                    } else if c == '$' && self.expansion() {
                        continue;
                    } else if c == '{' {
                        self.index += 1;
                        if let Some(Frame::Param { brace }) = self.stack.last_mut() {
                            *brace += 1;
                        }
                    } else if c == '}' {
                        self.index += 1;
                        if let Some(Frame::Param { brace }) = self.stack.last_mut() {
                            if *brace == 0 {
                                self.stack.pop();
                            } else {
                                *brace -= 1;
                            }
                        }
                    } else if c == '\\' {
                        self.index += 1;
                        if self.peek(0) == Some('\n') {
                            self.index += 1;
                            self.dangling_continuation = true;
                        } else if self.index < self.chars.len() {
                            self.index += 1;
                        }
                    } else {
                        self.index += 1;
                    }
                    continue;
                }
                Some(Frame::Arith { .. }) => {
                    if c == '\'' {
                        self.index += 1;
                        self.stack.push(Frame::Single { ansi: false });
                    } else if c == '"' {
                        self.index += 1;
                        self.stack.push(Frame::Double);
                    } else if c == '`' {
                        self.index += 1;
                        self.stack.push(Frame::Backquote);
                    } else if c == '$' && self.expansion() {
                        continue;
                    } else if c == '(' {
                        self.index += 1;
                        if let Some(Frame::Arith { paren, .. }) = self.stack.last_mut() {
                            *paren += 1;
                        }
                    } else if c == ')' {
                        let (paren, command) = match self.top() {
                            Some(Frame::Arith { paren, command }) => (paren, command),
                            _ => unreachable!(),
                        };
                        if paren > 0 {
                            self.index += 1;
                            if let Some(Frame::Arith { paren, .. }) = self.stack.last_mut() {
                                *paren -= 1;
                            }
                        } else if self.peek(1) == Some(')') {
                            self.index += 2;
                            self.stack.pop();
                            if command {
                                self.at_command_start = true;
                                self.after_compound = true;
                                self.expect_command = false;
                                self.expect_function_body = false;
                            }
                        } else {
                            return Some(INCOMPLETE);
                        }
                    } else {
                        self.index += 1;
                    }
                    continue;
                }
                Some(Frame::Bracket) => {
                    if c == '\'' {
                        self.index += 1;
                        self.stack.push(Frame::Single { ansi: false });
                    } else if c == '"' {
                        self.index += 1;
                        self.stack.push(Frame::Double);
                    } else if c == '`' {
                        self.index += 1;
                        self.stack.push(Frame::Backquote);
                    } else if c == '\\' {
                        // An escaped character, `]` and
                        // `[` included, is pattern text.
                        self.index += 1;
                        if self.index < self.chars.len() {
                            self.index += 1;
                        }
                    } else if c == '$' && self.expansion() {
                        continue;
                    } else if c == '[' && self.class_ahead() {
                        self.index += 1;
                        self.stack.push(Frame::CharClass {
                            state: ClassState::Start,
                        });
                    } else if c == '(' {
                        let saved = self.saved_word(false);
                        self.index += 1;
                        self.push_paren(ParenKind::Pattern, Some(saved));
                    } else if c == ']' && self.peek(1) == Some(']') {
                        self.index += 2;
                        self.stack.pop();
                        self.at_command_start = true;
                        self.after_compound = true;
                        self.expect_command = false;
                        self.expect_function_body = false;
                        self.function_paren_pending = false;
                    } else {
                        self.index += 1;
                    }
                    continue;
                }
                Some(Frame::CharClass { state }) => {
                    if let ClassState::Posix(kind) = state {
                        if c == kind && self.peek(1) == Some(']') {
                            self.index += 2;
                            self.set_class_state(ClassState::Body);
                        } else {
                            self.index += 1;
                        }
                    } else if matches!(state, ClassState::Start | ClassState::Negated) && c == ']' {
                        // A leading `]`, negated or not,
                        // is a class member.
                        self.index += 1;
                        self.set_class_state(ClassState::Body);
                    } else if state == ClassState::Start && matches!(c, '^' | '!') {
                        self.index += 1;
                        self.set_class_state(ClassState::Negated);
                    } else if c == '\\' {
                        self.index += 1;
                        if self.index < self.chars.len() {
                            self.index += 1;
                        }
                        self.set_class_state(ClassState::Body);
                    } else if c == '\'' {
                        self.set_class_state(ClassState::Body);
                        self.index += 1;
                        self.stack.push(Frame::Single { ansi: false });
                    } else if c == '"' {
                        self.set_class_state(ClassState::Body);
                        self.index += 1;
                        self.stack.push(Frame::Double);
                    } else if c == '`' {
                        self.set_class_state(ClassState::Body);
                        self.index += 1;
                        self.stack.push(Frame::Backquote);
                    } else if c == '$' {
                        self.set_class_state(ClassState::Body);
                        if self.expansion() {
                            continue;
                        }
                        self.index += 1;
                    } else if c == '[' && matches!(self.peek(1), Some(':' | '=' | '.')) {
                        let kind = self.peek(1).unwrap();
                        self.index += 2;
                        self.set_class_state(ClassState::Posix(kind));
                    } else if state == ClassState::Body && c == ']' {
                        self.index += 1;
                        self.stack.pop();
                    } else {
                        self.index += 1;
                        self.set_class_state(ClassState::Body);
                    }
                    continue;
                }
                _ => {}
            }
            // Plain command text from here.
            if c == '\\' {
                if self.peek(1) == Some('\n') {
                    // A line continuation joins the next
                    // line; only the fragment ending
                    // right after it merges onward.
                    self.index += 2;
                    self.dangling_continuation = true;
                } else if self.peek(1).is_none() {
                    return Some(CONTINUATION);
                } else {
                    self.start_word();
                    self.word_complex = true;
                    self.index += 2;
                }
                continue;
            }
            if c == '#' && !self.word_started && !self.in_case_pattern() && !self.in_pattern_group()
            {
                // A comment runs to the newline; a
                // backslash in it continues nothing.
                while self.index < self.chars.len() && self.chars[self.index] != '\n' {
                    self.index += 1;
                }
                continue;
            }
            if c == '\n' {
                if let Some(reason) = self.finish_word() {
                    return Some(reason);
                }
                if self.expect_redirect {
                    return Some(INCOMPLETE);
                }
                self.index += 1;
                if !self.heredocs.is_empty() {
                    self.consume_heredocs();
                }
                if !self.expect_command && !self.in_case_pattern() {
                    self.at_command_start = true;
                }
                self.after_compound = false;
                continue;
            }
            if c == ' ' || c == '\t' || c == '\r' {
                if let Some(reason) = self.finish_word() {
                    return Some(reason);
                }
                self.index += 1;
                continue;
            }
            if c == '\'' {
                self.start_word();
                self.word_complex = true;
                self.index += 1;
                self.stack.push(Frame::Single { ansi: false });
                continue;
            }
            if c == '"' {
                self.start_word();
                self.word_complex = true;
                self.index += 1;
                self.stack.push(Frame::Double);
                continue;
            }
            if c == '`' {
                self.start_word();
                self.word_complex = true;
                self.index += 1;
                self.stack.push(Frame::Backquote);
                continue;
            }
            if c == '$' {
                self.start_word();
                self.word_complex = true;
                if self.expansion() {
                    continue;
                }
                // A plain `$name` is word text.
                self.index += 1;
                continue;
            }
            if self.in_case_pattern() {
                if c == ')' {
                    if let Some(reason) = self.finish_word() {
                        return Some(reason);
                    }
                    self.index += 1;
                    if let Some(Frame::Case { state }) = self.stack.last_mut() {
                        *state = CaseState::Body;
                    }
                    self.at_command_start = true;
                    self.after_compound = false;
                    continue;
                }
                if c == '(' && !self.word_started {
                    // The optional pattern-opening paren,
                    // or an extglob group after a prefix.
                    self.index += 1;
                    continue;
                }
                if c == '|' || c == '*' || c == '?' {
                    self.start_word();
                    self.word_complex = true;
                    self.index += 1;
                    continue;
                }
            }
            match c {
                ';' => {
                    if let Some(reason) = self.finish_word() {
                        return Some(reason);
                    }
                    if self.peek(1) == Some(';') || self.peek(1) == Some('&') {
                        // A case terminator: `;;`, `;&`,
                        // or `;;&`.
                        let width = if self.peek(1) == Some(';') && self.peek(2) == Some('&') {
                            3
                        } else {
                            2
                        };
                        match self.top() {
                            Some(Frame::Case {
                                state: CaseState::Body,
                            }) => {
                                self.index += width;
                                if let Some(Frame::Case { state }) = self.stack.last_mut() {
                                    *state = CaseState::Pattern;
                                }
                                self.at_command_start = false;
                                self.after_compound = false;
                            }
                            _ => return Some(INCOMPLETE),
                        }
                    } else {
                        self.index += 1;
                        self.at_command_start = true;
                        self.expect_command = false;
                        self.after_compound = false;
                    }
                }
                '&' => {
                    let suffix = self.redirect_suffix_ahead();
                    if let Some(reason) = self.finish_word() {
                        return Some(reason);
                    }
                    if self.peek(1) == Some('&') {
                        self.index += 2;
                        self.at_command_start = true;
                        self.expect_command = true;
                        self.after_compound = false;
                    } else if self.peek(1) == Some('>') {
                        self.index += 2;
                        if self.peek(0) == Some('>') {
                            self.index += 1;
                        }
                        self.expect_redirect = true;
                        self.redirect_suffix = suffix;
                        self.after_compound = false;
                    } else {
                        self.index += 1;
                        self.at_command_start = true;
                        self.expect_command = false;
                        self.after_compound = false;
                    }
                }
                '|' => {
                    if let Some(reason) = self.finish_word() {
                        return Some(reason);
                    }
                    if self.peek(1) == Some('|') || self.peek(1) == Some('&') {
                        self.index += 2;
                    } else {
                        self.index += 1;
                    }
                    self.at_command_start = true;
                    self.expect_command = true;
                    self.after_compound = false;
                }
                '<' | '>' if !self.in_pattern_group() => {
                    let suffix = self.redirect_suffix_ahead();
                    if let Some(reason) = self.finish_word() {
                        return Some(reason);
                    }
                    if self.peek(1) == Some('(') {
                        // Process substitution is a word;
                        // its inner position restores to
                        // this word when it closes.
                        self.start_word();
                        self.word_complex = true;
                        let saved = self.saved_word(true);
                        self.index += 2;
                        self.push_paren(ParenKind::Command, Some(saved));
                    } else if c == '<' && self.peek(1) == Some('<') {
                        self.redirect_suffix = suffix;
                        self.after_compound = false;
                        if self.peek(2) == Some('<') {
                            self.index += 3;
                            self.expect_redirect = true;
                        } else {
                            let strip_tabs = self.peek(2) == Some('-');
                            self.index += if strip_tabs { 3 } else { 2 };
                            if let Some(reason) = self.parse_heredoc(strip_tabs) {
                                return Some(reason);
                            }
                        }
                    } else {
                        self.index += 1;
                        if matches!(self.peek(0), Some('>' | '<' | '&' | '|')) {
                            self.index += 1;
                        }
                        self.expect_redirect = true;
                        self.redirect_suffix = suffix;
                        self.after_compound = false;
                    }
                }
                '(' => {
                    // A name before an empty paren pair
                    // in command position opens a function
                    // definition; `((` opens arithmetic;
                    // a paren after a word is an extglob
                    // or array group interrupting that
                    // word; a paren in command position
                    // is a subshell; anything else is a
                    // pattern group. Word-part groups save
                    // the outer word and restore it, so an
                    // empty or operator-ending group cannot
                    // leak its inner position outward.
                    let function = self.next_is_empty_paren()
                        && ((self.word_started
                            && !self.word_complex
                            && is_name(&self.word)
                            && (self.word_command || self.function_name_pending))
                            || (!self.word_started && self.function_paren_pending));
                    let for_loop = matches!(self.top(), Some(Frame::Loop { do_seen: false }));
                    if self.peek(1) == Some('(')
                        && !self.word_started
                        && !self.pattern_context()
                        && (self.at_command_start || self.expect_function_body || for_loop)
                    {
                        self.index += 2;
                        self.stack.push(Frame::Arith {
                            paren: 0,
                            command: true,
                        });
                        self.expect_command = false;
                        self.expect_function_body = false;
                        self.function_paren_pending = false;
                        self.after_compound = false;
                    } else if function {
                        if self.word_started
                            && let Some(reason) = self.finish_word()
                        {
                            return Some(reason);
                        }
                        self.index += 1;
                        self.push_paren(ParenKind::Function, None);
                    } else if self.word_started {
                        let kind = if self.word.ends_with('=') {
                            ParenKind::Array
                        } else {
                            ParenKind::Pattern
                        };
                        let saved = self.saved_word(true);
                        self.index += 1;
                        self.push_paren(kind, Some(saved));
                    } else if self.pattern_context()
                        || !(self.at_command_start || self.expect_function_body)
                    {
                        let saved = self.saved_word(false);
                        self.index += 1;
                        self.push_paren(ParenKind::Pattern, Some(saved));
                    } else {
                        self.index += 1;
                        self.push_paren(ParenKind::Command, None);
                    }
                }
                ')' => {
                    if let Some(reason) = self.finish_word() {
                        return Some(reason);
                    }
                    match self.top() {
                        Some(Frame::Paren { kind, saved }) => {
                            self.index += 1;
                            self.stack.pop();
                            match (kind, saved) {
                                (_, Some(saved)) => self.restore_word(saved),
                                (ParenKind::Function, None) => {
                                    self.expect_function_body = true;
                                    self.at_command_start = true;
                                    self.expect_command = false;
                                    self.after_compound = false;
                                }
                                _ => {
                                    self.at_command_start = true;
                                    self.after_compound = true;
                                    self.expect_command = false;
                                    self.expect_function_body = false;
                                    self.function_paren_pending = false;
                                }
                            }
                        }
                        _ => return Some(INCOMPLETE),
                    }
                }
                '{' if !self.word_started
                    && !self.pattern_context()
                    && (self.at_command_start || self.expect_function_body)
                    && matches!(self.peek(1), Some(' ' | '\t' | '\n' | ';' | '(' | '{')) =>
                {
                    self.index += 1;
                    self.stack.push(Frame::BraceGroup);
                    self.at_command_start = true;
                    self.expect_command = false;
                    self.expect_function_body = false;
                    self.function_paren_pending = false;
                    self.after_compound = false;
                }
                '}' if !self.word_started
                    && !self.pattern_context()
                    && self.at_command_start
                    && matches!(
                        self.peek(1),
                        None | Some(' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | ')')
                    ) =>
                {
                    match self.top() {
                        Some(Frame::BraceGroup) => {
                            self.index += 1;
                            self.stack.pop();
                            self.at_command_start = true;
                            self.after_compound = true;
                        }
                        _ => return Some(INCOMPLETE),
                    }
                }
                '[' if !self.word_started
                    && !self.pattern_context()
                    && self.at_command_start
                    && self.peek(1) == Some('[')
                    && matches!(self.peek(2), Some(' ' | '\t' | '\n' | '(' | '!')) =>
                {
                    self.index += 2;
                    self.stack.push(Frame::Bracket);
                    self.expect_command = false;
                    self.expect_function_body = false;
                    self.function_paren_pending = false;
                    self.after_compound = false;
                }
                '[' if self.class_ahead() => {
                    // A character class is part of the
                    // word it sits in, command, argument,
                    // pattern, subscript, or redirect;
                    // operators inside it are members.
                    self.start_word();
                    self.word_complex = true;
                    self.index += 1;
                    self.stack.push(Frame::CharClass {
                        state: ClassState::Start,
                    });
                }
                '!' if !self.word_started && !self.pattern_context() && self.at_command_start => {
                    self.index += 1;
                    self.expect_command = true;
                    self.after_compound = false;
                }
                _ => {
                    self.start_word();
                    if !self.word_complex {
                        self.word.push(c);
                    }
                    self.index += 1;
                }
            }
        }
        if let Some(reason) = self.finish_word() {
            return Some(reason);
        }
        if self.dangling_continuation {
            return Some(CONTINUATION);
        }
        if !self.stack.is_empty()
            || !self.heredocs.is_empty()
            || self.expect_command
            || self.expect_redirect
            || self.expect_function_body
            || self.function_name_pending
            || self.function_paren_pending
        {
            return Some(INCOMPLETE);
        }
        None
    }

    /// Consume a `$` expansion opener at the cursor:
    /// `$(`, `$((`, `${`, `$'`, or `$"`. Returns false
    /// for a plain `$name`, leaving the cursor put.
    fn expansion(&mut self) -> bool {
        match self.peek(1) {
            Some('(') if self.peek(2) == Some('(') => {
                self.index += 3;
                self.stack.push(Frame::Arith {
                    paren: 0,
                    command: false,
                });
                true
            }
            Some('(') => {
                // A substitution interrupts the word it
                // sits in; the outer word and position
                // restore when it closes, empty or not.
                let saved = self.saved_word(true);
                self.index += 2;
                self.push_paren(ParenKind::Command, Some(saved));
                true
            }
            Some('{') => {
                self.index += 2;
                self.stack.push(Frame::Param { brace: 0 });
                true
            }
            Some('\'') if self.plain() => {
                self.index += 2;
                self.stack.push(Frame::Single { ansi: true });
                true
            }
            Some('"') if self.plain() => {
                self.index += 2;
                self.stack.push(Frame::Double);
                true
            }
            _ => false,
        }
    }
}

fn is_name(word: &str) -> bool {
    let mut chars = word.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether the shell ran or the engine refused it. A shell
/// exit code is data under `ran`, never an engine failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShellOutcome {
    Ran,
    Refused,
}

impl ShellOutcome {
    /// Stable lowercase name; the serialized form matches.
    pub fn name(self) -> &'static str {
        match self {
            ShellOutcome::Ran => "ran",
            ShellOutcome::Refused => "refused",
        }
    }
}

/// The structured result of one shell invocation. Exactly
/// one shape holds: `ran` carries the exit code or signal
/// (or `timed_out`) with captured stdout/stderr and no
/// diagnostic; `refused` carries the error kind and
/// diagnostic and no exit, output, or timeout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawShellResult")]
pub struct ShellResult {
    contract_version: u32,
    supported_contract_versions: ContractRange,
    engine_version: String,
    outcome: ShellOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<i32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    timed_out: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    stdout: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<ErrorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShellResult {
    contract_version: u32,
    supported_contract_versions: ContractRange,
    engine_version: String,
    outcome: ShellOutcome,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    signal: Option<i32>,
    #[serde(default)]
    timed_out: bool,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    error_kind: Option<ErrorKind>,
    #[serde(default)]
    diagnostic: Option<String>,
}

impl TryFrom<RawShellResult> for ShellResult {
    type Error = ContractError;

    fn try_from(raw: RawShellResult) -> Result<Self, ContractError> {
        let result = ShellResult {
            contract_version: raw.contract_version,
            supported_contract_versions: raw.supported_contract_versions,
            engine_version: raw.engine_version,
            outcome: raw.outcome,
            exit_code: raw.exit_code,
            signal: raw.signal,
            timed_out: raw.timed_out,
            stdout: raw.stdout,
            stderr: raw.stderr,
            error_kind: raw.error_kind,
            diagnostic: raw.diagnostic,
        };
        result.validate()?;
        Ok(result)
    }
}

impl ShellResult {
    fn validate(&self) -> Result<(), ContractError> {
        let invalid = |reason: &'static str| ContractError::InvalidField {
            field: "shell_result",
            reason,
        };
        if self.contract_version == 0
            || !self
                .supported_contract_versions
                .contains(self.contract_version)
        {
            return Err(invalid("contract_version is outside the supported range"));
        }
        if self.engine_version.trim().is_empty() {
            return Err(ContractError::EmptyField {
                field: "engine_version",
            });
        }
        match self.outcome {
            ShellOutcome::Ran => {
                if self.error_kind.is_some() || self.diagnostic.is_some() {
                    return Err(invalid("a ran shell carries no refusal diagnostic"));
                }
                let endings = usize::from(self.exit_code.is_some())
                    + usize::from(self.signal.is_some())
                    + usize::from(self.timed_out);
                if endings != 1 {
                    return Err(invalid(
                        "a ran shell carries exactly one of exit_code, signal, timed_out",
                    ));
                }
            }
            ShellOutcome::Refused => {
                if self.error_kind.is_none()
                    || self
                        .diagnostic
                        .as_deref()
                        .is_none_or(|d| d.trim().is_empty())
                {
                    return Err(invalid(
                        "a refused shell names its error kind and diagnostic",
                    ));
                }
                if self.exit_code.is_some()
                    || self.signal.is_some()
                    || self.timed_out
                    || !self.stdout.is_empty()
                    || !self.stderr.is_empty()
                {
                    return Err(invalid("a refused shell carries no exit or output"));
                }
            }
        }
        Ok(())
    }

    /// A refusal with the stable shape, before or instead
    /// of entering the root.
    pub fn refused(
        engine_version: impl Into<String>,
        error_kind: ErrorKind,
        diagnostic: impl Into<String>,
    ) -> Self {
        ShellResult {
            contract_version: BuildRequest::CONTRACT_VERSION,
            supported_contract_versions: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
            engine_version: engine_version.into(),
            outcome: ShellOutcome::Refused,
            exit_code: None,
            signal: None,
            timed_out: false,
            stdout: String::new(),
            stderr: String::new(),
            error_kind: Some(error_kind),
            diagnostic: Some(diagnostic.into()),
        }
    }

    /// Whether the shell ran (its exit code is data).
    pub fn ran(&self) -> bool {
        self.outcome == ShellOutcome::Ran
    }

    /// Outcome.
    pub fn outcome(&self) -> ShellOutcome {
        self.outcome
    }

    /// Engine version that produced the result.
    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    /// Shell exit code, when it exited.
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Signal that ended the shell, when one did.
    pub fn signal(&self) -> Option<i32> {
        self.signal
    }

    /// Whether the timeout killed the shell.
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }

    /// Captured stdout, bounded as step output is.
    pub fn stdout(&self) -> &str {
        &self.stdout
    }

    /// Captured stderr, bounded as step output is.
    pub fn stderr(&self) -> &str {
        &self.stderr
    }

    /// Refusal kind, when refused.
    pub fn error_kind(&self) -> Option<ErrorKind> {
        self.error_kind
    }

    /// Refusal diagnostic, when refused.
    pub fn diagnostic(&self) -> Option<&str> {
        self.diagnostic.as_deref()
    }
}

/// Parse a shell request with version negotiation, as
/// [`crate::contract::parse_request`] does for builds: a
/// malformed or version-mismatched request refuses with
/// the stable result shape, naming no refused value (a
/// fragment may carry a pasted secret).
pub fn parse_shell_request(
    json: &str,
    engine_version: &str,
) -> Result<ShellRequest, Box<ShellResult>> {
    #[derive(Deserialize)]
    struct VersionProbe {
        contract_version: Option<serde_json::Value>,
    }
    let refuse = |kind: ErrorKind, diagnostic: String| {
        Box::new(ShellResult::refused(
            engine_version.to_owned(),
            kind,
            diagnostic,
        ))
    };
    let probe: VersionProbe = serde_json::from_str(json).map_err(|error| {
        refuse(
            ErrorKind::InvalidRequest,
            format!(
                "shell request is not a JSON object (line {} column {})",
                error.line(),
                error.column()
            ),
        )
    })?;
    let Some(version) = probe
        .contract_version
        .as_ref()
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| *v != 0)
    else {
        return Err(refuse(
            ErrorKind::InvalidRequest,
            "shell request contract_version must be a positive integer".into(),
        ));
    };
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
        refuse(
            ErrorKind::InvalidRequest,
            format!(
                "shell request does not match contract version {version} \
                 (line {} column {})",
                error.line(),
                error.column()
            ),
        )
    })
}

/// Run one shell invocation. `helper` is the engine binary
/// re-executed as the identity-drop helper; `None` uses
/// this process's own executable, which an embedder must
/// route through the dispatch (geectl does).
pub fn run_shell(
    request: &ShellRequest,
    engine_version: &str,
    helper: Option<PathBuf>,
) -> ShellResult {
    let refused = |kind: ErrorKind, diagnostic: String| {
        ShellResult::refused(engine_version.to_owned(), kind, diagnostic)
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (request, helper);
        refused(
            ErrorKind::Unsupported,
            "unsupported: shell into a prepared root needs Linux chroot and \
             identity switching; refusing instead of running outside the root"
                .into(),
        )
    }
    #[cfg(target_os = "linux")]
    {
        run_shell_linux(request, engine_version, helper)
            .unwrap_or_else(|(kind, diagnostic)| refused(kind, diagnostic))
    }
}

#[cfg(target_os = "linux")]
fn run_shell_linux(
    request: &ShellRequest,
    engine_version: &str,
    helper: Option<PathBuf>,
) -> Result<ShellResult, (ErrorKind, String)> {
    let layout = request.root_layout();
    let root = layout.root();
    // The root must be the caller's dedicated directory
    // itself: a symlinked root would enter the link target
    // under the layout's name.
    match std::fs::symlink_metadata(root) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Ok(_) => {
            return Err((
                ErrorKind::InvalidRequest,
                format!(
                    "shell root {} is not a real directory; refusing to enter it",
                    root.display()
                ),
            ));
        }
        Err(error) => {
            return Err((
                ErrorKind::InvalidRequest,
                format!(
                    "shell root {} cannot be read: {error}; build first, \
                     then shell into the preserved root",
                    root.display()
                ),
            ));
        }
    }
    // The root's own shell, judged inside the root: an
    // absent or broken shell refuses by name instead of
    // substituting a host shell. The shell path is the
    // build user's typed shell, never a second spelling.
    let (uid, gid) = match request.build_user() {
        Some(user) => (user.uid(), user.gid()),
        None => (DEFAULT_BUILD_UID, DEFAULT_BUILD_GID),
    };
    let build_user = BuildUser::abuild(uid, gid).map_err(|error| {
        (
            ErrorKind::Unsupported,
            format!(
                "unsupported: shell build user {uid}:{gid} refuses: {error}; \
                 refusing instead of running at a downgraded identity"
            ),
        )
    })?;
    let shell_path = build_user.shell.as_str().to_owned();
    match classify_program_path_in_root(&root.join(shell_path.trim_start_matches('/')), Some(root))
    {
        ProgramState::Present => {}
        ProgramState::Absent => {
            return Err((
                ErrorKind::Unsupported,
                format!(
                    "unsupported: shell root {} carries no {shell_path}; \
                     refusing instead of substituting a host shell",
                    root.display()
                ),
            ));
        }
        ProgramState::Broken(reason) => {
            return Err((
                ErrorKind::Unsupported,
                format!(
                    "unsupported: shell root {} {shell_path} is broken: {reason}",
                    root.display()
                ),
            ));
        }
    }
    let workdir =
        shell_workdir(request).map_err(|diagnostic| (ErrorKind::InvalidRequest, diagnostic))?;
    // Layout directories and the build home are created
    // through plain components only, then handed to the
    // build user exactly as before a build step: a root
    // whose build failed early still enters, and a planted
    // symlink refuses instead of redirecting the hand-over.
    for relative in [
        layout.sources(),
        layout.build(),
        layout.other(),
        layout.rpms(),
        layout.srpms(),
        layout.home(),
    ] {
        crate::fsutil::ensure_dir_no_symlink(
            root,
            relative,
            crate::fsutil::EnsureDirWording::Layout,
        )
        .map_err(|error| {
            (
                ErrorKind::Engine,
                format!("shell root layout refuses: {error}"),
            )
        })?;
    }
    let mut executor = RootExecutor::new(root.to_owned(), layout.home_dir(), uid, gid)
        .with_chroot_build_steps(vec![
            layout.sources_dir(),
            layout.build_dir(),
            layout.other_dir(),
            layout.rpms_dir(),
            layout.srpms_dir(),
        ]);
    if let Some(helper) = helper {
        executor = executor.with_helper_program(helper);
    }
    executor.prepare_build_steps().map_err(|error| {
        (
            ErrorKind::Engine,
            format!("shell root preparation refuses: {error}"),
        )
    })?;
    // One build step through the executor: it owns the
    // identity-drop handoff, the chroot entry, the
    // process group and cgroup containment, the timeout
    // kill, the bounded output readers, and the stdin
    // writer. The fragments ride the step's stdin, never
    // argv; the executor sets PATH and HOME as for a
    // build step, and USER/LOGNAME/SHELL name the build
    // user without sourcing a login profile.
    let env = [
        ("USER", build_user.name.as_str()),
        ("LOGNAME", build_user.name.as_str()),
        ("SHELL", shell_path.as_str()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), crate::runner::StepText::literal(value)))
    .collect();
    let command = crate::backend::BuildCommand::new(shell_path, Vec::new())
        .map_err(|error| (ErrorKind::Engine, format!("shell command refuses: {error}")))?;
    let step = Step::build("shell", command)
        .with_workdir(workdir)
        .with_env(env)
        .with_stdin(join_fragments(request.commands()));
    let outcome = executor
        .run_step(
            &step,
            Some(std::time::Duration::from_secs(request.timeout_secs().get())),
        )
        .map_err(|error| {
            // The executor distinguishes a denied identity
            // sequence (unsupported) from a spawn or engine
            // failure; the refusal kind keeps that judgement
            // instead of flattening every helper report.
            let kind = match error.kind {
                ExecutorErrorKind::Unsupported => ErrorKind::Unsupported,
                _ => ErrorKind::Engine,
            };
            (kind, error.message)
        })?;
    shell_result_from_outcome(engine_version, outcome)
}

/// The shell result one executor outcome fills. The
/// in-root executor captures the streams apart; an
/// outcome without them cannot fill the result's
/// separate stdout/stderr and refuses instead of
/// reporting empty streams that never were captured.
/// A captured empty stdout is a ran result, distinct
/// from that refusal.
#[cfg(any(target_os = "linux", test))]
fn shell_result_from_outcome(
    engine_version: &str,
    outcome: StepOutcome,
) -> Result<ShellResult, (ErrorKind, String)> {
    let Some(streams) = outcome.streams else {
        return Err((
            ErrorKind::Engine,
            "shell executor captured no separate stdout/stderr".into(),
        ));
    };
    Ok(ShellResult {
        contract_version: BuildRequest::CONTRACT_VERSION,
        supported_contract_versions: BuildRequest::SUPPORTED_CONTRACT_VERSIONS,
        engine_version: engine_version.to_owned(),
        outcome: ShellOutcome::Ran,
        exit_code: if outcome.timed_out {
            None
        } else {
            outcome.exit_code
        },
        signal: if outcome.timed_out {
            None
        } else {
            outcome.signal
        },
        timed_out: outcome.timed_out,
        stdout: streams.stdout,
        stderr: streams.stderr,
        error_kind: None,
        diagnostic: None,
    })
}

/// The root a shell request names, for caller diagnostics
/// that must not echo fragments.
pub fn shell_root(request: &ShellRequest) -> &Path {
    request.root_layout().root()
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::time::{Duration, Instant};

    use super::*;

    fn layout(root: &Path) -> RootLayout {
        RootLayout::new(root.to_owned()).unwrap()
    }

    #[test]
    fn request_validation_refuses_empty_blank_and_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for commands in [
            vec![],
            vec!["  ".to_owned()],
            vec!["echo a\0b".to_owned()],
            vec!["# only a comment".to_owned()],
            vec!["  # note\n# another".to_owned()],
            vec!["echo a \\".to_owned()],
            vec!["x".repeat(MAX_SHELL_COMMAND_BYTES + 1)],
            vec!["true".to_owned(); MAX_SHELL_COMMANDS + 1],
        ] {
            assert!(
                ShellRequest::new(layout(&root), commands, NonZeroU64::new(30).unwrap()).is_err()
            );
        }
        assert!(
            ShellRequest::new(
                layout(&root),
                vec!["true".into()],
                NonZeroU64::new(MAX_SHELL_TIMEOUT_SECS + 1).unwrap()
            )
            .is_err()
        );
        let request = ShellRequest::new(
            layout(&root),
            vec!["echo hi".into()],
            NonZeroU64::new(30).unwrap(),
        )
        .unwrap();
        assert!(request.clone().with_workdir("relative").is_err());
        assert!(request.clone().with_workdir("/BUILD").is_ok());
        // Spellings naming the same directory store as
        // the one canonical path; dot, parent, and
        // colon spellings refuse.
        assert_eq!(
            request.clone().with_workdir("/BUILD/").unwrap().workdir(),
            Some("/BUILD")
        );
        assert_eq!(
            request
                .clone()
                .with_workdir("//BUILD//sub/")
                .unwrap()
                .workdir(),
            Some("/BUILD/sub")
        );
        assert_eq!(
            request.clone().with_workdir("/").unwrap().workdir(),
            Some("/")
        );
        for spelling in ["/BUILD/../SOURCES", "/BUILD/./sub", "/BUILD:old"] {
            assert!(
                request.clone().with_workdir(spelling).is_err(),
                "accepted {spelling}"
            );
        }
    }

    #[test]
    fn fragment_validation_refuses_split_constructs() {
        // A fragment ending inside a quote, heredoc, or
        // compound construct would merge with the group
        // join and the next fragment instead of running
        // as written, so each refuses at validation,
        // including a construct split across fragments.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let refused = |commands: Vec<String>| {
            ShellRequest::new(layout(&root), commands, NonZeroU64::new(30).unwrap())
                .unwrap_err()
                .to_string()
        };
        for fragment in [
            "echo 'a",
            "echo \"a",
            "echo `a",
            "echo $'a",
            "echo $\"a",
            "echo $(echo 'a",
            "cat <<EOF\nbody",
            "cat <<EOF",
            "cat <<",
            "cat <<-EOF\nbody\n EOF",
            "{ echo a;",
            "(echo a;",
            "echo $(echo a",
            "echo ${x:-a",
            "echo $((1 + 2)",
            "((x = 1",
            "[[ -n $x",
            "if true; then echo a",
            "if true; echo a; fi",
            "for i in 1; do echo $i",
            "while true; do echo a",
            "case $x in a) echo a;;",
            "case $x in a) echo a",
            "f()",
            "function f",
            "echo a &&",
            "echo a ||\n",
            "echo a |",
            "echo a >",
            "echo a >\n",
            "!",
            "echo a \\",
            "echo a \\\n",
            "fi",
            "done",
            "esac",
            "}",
            "echo a ;;",
            "if \"true\" then echo a; fi",
            "while 'true' do echo a; done",
            "case $x in a) \"echo\" esac",
            "if $BIN then echo; fi",
            "if x=\"a\" then echo; fi",
            "if >file then echo; fi",
            "if <(echo) then echo; fi",
            "if $() then echo; fi",
            "if echo @(a) then echo; fi",
            "if cat <(echo;) then echo; fi",
            "[[ $x =~ ^[]]$",
            "[[ $x =~ ^[^]]$",
            "[[ $x == [!]]",
            "[[ $x =~ ^[a]]$",
            "[[ $x =~ ^[[:alpha:]]+$",
            "[[ $x =~ ^[\\]]$",
            "[[ $x == a\\]\\]",
            "echo $(if true; then echo)",
            "echo $(done)",
            "f ()",
            "echo ()",
            "[[ $x =~ ^[]a]$",
            "[[ $x =~ [^[:alpha:]]",
            "{ echo; } done",
            "(echo) done",
            "[[ -n $x ]] done",
            "((x = 1)) done",
        ] {
            let error = refused(vec![fragment.to_owned()]);
            assert!(
                error.contains("complete command fragments") || error.contains("line continuation"),
                "accepted or misnamed {fragment:?}: {error}"
            );
        }
        // Split across fragments: neither half runs.
        for commands in [
            vec!["echo 'a".to_owned(), "b' ; echo c".to_owned()],
            vec!["echo \"a".to_owned(), "b\"".to_owned()],
            vec!["cat <<EOF\nbody".to_owned(), "EOF\necho b".to_owned()],
            vec!["echo `echo a".to_owned(), "b`".to_owned()],
        ] {
            assert!(refused(commands).contains("complete command fragments"));
        }
    }

    #[test]
    fn fragment_validation_accepts_complete_constructs() {
        // Complete forms of the same constructs pass,
        // including a backslash in a comment (it
        // continues nothing) and a continuation followed
        // by a blank or comment line (the command ends
        // there), which a trailing-backslash count
        // refused.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for fragment in [
            "echo hi # comment \\",
            "echo hi # comment \\\n",
            "echo a \\\n\n",
            "echo a \\\n   ",
            "echo a \\\n# note\n",
            "echo a \\\\",
            "echo 'a b' \"c $(echo d) e\" `echo f`",
            "echo $'a\\'b' $\"c\" 'd'\\''e'",
            "echo \"$(echo \"inner\")\"",
            "echo $((1 + (2 * 3))) ${x:-default} ${#x}",
            "echo ${x:-{a,b}} ${x:-(}",
            "cat <<EOF\nbody ' quote\nEOF",
            "cat <<-'E OF'\n\tbody\n\tE OF",
            "cat <<A <<B\nbody-a\nA\nbody-b\nB",
            "x=$(cat <<EOF\nbody\nEOF\n); echo \"$x\"",
            "if true; then echo yes; else echo no; fi",
            "if false; then echo a; elif true; then echo b; fi",
            "for i in 1 2; do echo $i; done",
            "for i; do echo $i; done",
            "while read -r line; do echo \"$line\"; done <<EOF\nhi\nEOF",
            "case $x in a) echo a;; *) echo other;; esac",
            "case $x in (a|b) echo ab;; esac",
            "case $x in esac",
            "{ echo a; echo b; }",
            "(echo a; echo b)",
            "f() { echo hi; }; f",
            "function g { echo hi; }; g",
            "echo {a,b} } { if done esac",
            "echo a#b # comment with ' quote and $(",
            "printf '%s\\n' \"a#b\"",
            "[[ -n $x && $x == a* ]] && echo yes",
            "((x = 1 << 2)); echo $((x >> 1))",
            "a=(1 2); echo ${a[0]}",
            "echo hi >file 2>&1",
            "exec 3<>file",
            "! false",
            "time true",
            "echo a | grep a && echo b || echo c",
            "echo a; echo b &",
            "cd /tmp && pwd",
            "x=1; echo $x",
            "cat <<EOF >file\nbody\nEOF",
            "cat >file <<EOF\nbody\nEOF",
            "cat <<EOF # comment\nbody\nEOF",
            "cat <<EOF; echo done\nbody\nEOF",
            "if cat <<EOF; then echo yes; fi\nbody\nEOF",
            "case $x in a) cat <<EOF;; esac\nbody\nEOF",
            "echo $(echo $(echo hi)) ${x:-$(echo hi)}",
            "x=$((1 << 2)); echo $x $((16#ff))",
            "[[ $x =~ ^a+$ ]] && echo yes",
            "[[ ( -n $x || -z $y ) && $z == a* ]]",
            "select x in a b; do echo $x; break; done",
            "until false; do echo a; break; done",
            "function f() { echo hi; }; f",
            "f() (echo hi); f",
            "{ echo a; } >file; (echo b) | cat",
            "echo a && { echo b; } || { echo c; }",
            "! { false; }",
            "diff <(echo a) <(echo b)",
            "declare -A m=([k]=v); echo ${m[k]}",
            "echo ${!prefix*} ${#arr[@]} ${arr[@]:1:2}",
            "case $x in [a-z]) echo lower;; [0-9]) echo digit;; esac",
            "case $x in @(a|b)) echo ab;; *(c)) echo c;; esac",
            "case $x in a) echo a ;& b) echo b;;& c) echo c;; esac",
            "[[ $x == @(a|b) ]] && echo yes",
            "echo ${x/@(a|b)/c}",
            "(cat <<EOF\nbody\nEOF\n)",
            "{ cat <<EOF\nbody\nEOF\n}",
            "echo a && # comment\necho b",
            "read -r a b <<<\"x y\"",
            "while IFS= read -r line; do echo \"$line\"; done <file",
            "trap 'echo hi' EXIT",
            "echo a\\ b \\\"hi\\\"",
            "for ((i = 0; i < 3; i++)); do echo $i; done",
            "\"echo\" done",
            "'echo' fi",
            "$BIN done",
            "x=1 done",
            "x=\"a\" done",
            ">file done",
            ">\"f\" done",
            "<(echo) done",
            "cat <(echo;) done",
            "$() done",
            "echo $() done",
            "$(echo;) done",
            "echo @(a|b) done",
            "echo @() done",
            "@(a|b) done",
            "echo @(done|fi)",
            "[[ $x == @(done|fi) ]]",
            "case $x in @(done|fi)) echo;; esac",
            "echo ${x} done",
            "echo $((1)) done",
            "echo `echo` done",
            "x=(done fi) echo hi",
            "x=(1 2) done",
            "echo $(if true; then echo hi; fi) done",
            "\"echo $(echo;)\" done",
            "if \"true\"; then echo; fi",
            "while 'true'; do echo; done",
            "case $x in a) \"echo\" esac;; esac",
            "for i in \"a\" done; do echo; done",
            "[[ $x =~ ^[]]$ ]]",
            "[[ $x =~ ^[^]]$ ]]",
            "[[ $x == [!]] ]]",
            "[[ $x =~ ^[a]]$ ]]",
            "[[ $x =~ ^[[:alpha:]]+$ ]]",
            "[[ $x =~ ^[\\]]$ ]]",
            "[[ $x == a\\]\\] ]]",
            "[[ $x == [a ]]",
            "[[ $x == [] ]]",
            "[[ $x =~ ^[][:alpha:]]$ ]]",
            "[[ $x == [\"]\"] ]]",
            "case $x in []]) echo;; esac",
            "case $x in [\\)]) echo;; esac",
            "echo [;] done",
            "echo [|] done",
            "echo []a] done",
            "echo [[:alpha:]] done",
            "[ -n \"$x\" ] && echo hi",
            "[[ -v arr[0] ]]",
            "[[ $x =~ ^([a-z]+)$ ]]",
            "[[ $x =~ ^(done|fi)$ ]]",
            "<() done",
            "case \"x\" in a) echo;; esac",
            "f () { echo hi; }; f",
            "function f () { echo hi; }; f",
            "function f (echo hi); f",
            "f() if true; then echo hi; fi; f",
            "time \"echo\" done",
            "! \"echo\" done",
            "coproc { echo hi; }",
            "for ((i = 0; i < 3; i++)) do echo $i; done",
            "[[ $x =~ ^[]a]$ ]]",
            "[[ $x =~ [^[:alpha:]] ]]",
            "[[ $x == @([]]) ]]",
            "[[ ($x =~ ^[]]$) ]]",
            "[a-z] done",
            "if { true; } then echo; fi",
            "if (true) then echo; fi",
            "if [[ -n $x ]] then echo; fi",
            "while ((x)) do echo; done",
            "if ((x)) then echo; fi",
            "while { true; } do echo; done",
            "case $x in a) { echo; } esac",
            "if true; then { echo; } else echo; fi",
            "if { true; } >file then echo; fi",
            "if { true; } 2>file then echo; fi",
            "if case $x in esac then echo; fi",
        ] {
            assert!(
                ShellRequest::new(
                    layout(&root),
                    vec![fragment.to_owned()],
                    NonZeroU64::new(30).unwrap()
                )
                .is_ok(),
                "refused complete fragment {fragment:?}"
            );
        }
    }

    #[test]
    fn shell_outcome_without_streams_refuses() {
        // No separate capture refuses as an engine
        // failure instead of reporting empty streams;
        // a captured empty stdout is a ran result.
        let (kind, diagnostic) =
            shell_result_from_outcome("0.0.0", StepOutcome::exited(0)).unwrap_err();
        assert_eq!(kind, ErrorKind::Engine);
        assert!(
            diagnostic.contains("no separate stdout/stderr"),
            "{diagnostic}"
        );
        let mut outcome = StepOutcome::exited(0);
        outcome.streams = Some(crate::install::SeparateStreams::empty());
        let result = shell_result_from_outcome("0.0.0", outcome).unwrap();
        assert_eq!(result.outcome(), ShellOutcome::Ran);
        assert_eq!(result.stdout(), "");
        assert_eq!(result.stderr(), "");
    }

    #[test]
    fn workdir_derives_from_layout_components_not_spelling() {
        // A noncanonical layout spelling names the
        // directory the layout created; the shell
        // workdir derives from its components instead
        // of refusing on the spelling. A colon layout
        // directory no step workdir can name refuses
        // by name.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let request = ShellRequest::new(
            layout(&root).with_build("work//build/").unwrap(),
            vec!["true".into()],
            NonZeroU64::new(30).unwrap(),
        )
        .unwrap();
        assert_eq!(shell_workdir(&request).unwrap().as_str(), "/work/build");
        let request = ShellRequest::new(
            layout(&root).with_build("work:build").unwrap(),
            vec!["true".into()],
            NonZeroU64::new(30).unwrap(),
        )
        .unwrap();
        let error = shell_workdir(&request).unwrap_err();
        assert!(error.contains("shell workdir refuses"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fragment_join_comment_and_heredoc_do_not_drop_later_fragments() {
        // A fragment ending in a comment and a heredoc
        // fragment each keep the fragments after them:
        // the group join puts the `&&` where neither
        // can swallow it, and the group redirect keeps
        // a stdin-reading fragment off the payload. Run
        // through the step executor on stdin, as the
        // shell step runs it.
        let dir = tempfile::tempdir().unwrap();
        let run = |fragments: &[&str]| {
            let payload = join_fragments(
                &fragments
                    .iter()
                    .map(|fragment| (*fragment).to_owned())
                    .collect::<Vec<_>>(),
            );
            let (uid, gid) = (
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw(),
            );
            let mut executor = RootExecutor::new(
                dir.path().to_owned(),
                dir.path().join("home/abuild"),
                uid,
                gid,
            );
            // The build user's typed shell, as production
            // names it.
            let shell = BuildUser::abuild(uid, gid).unwrap().shell;
            let step = Step::build(
                "shell",
                crate::backend::BuildCommand::new(shell.as_str(), Vec::new()).unwrap(),
            )
            .with_stdin(payload);
            executor.run_step(&step, None).unwrap()
        };
        let outcome = run(&[
            "echo one # trailing comment",
            "cat <<EOF\nheredoc-body\nEOF",
            "echo three",
        ]);
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("one\nheredoc-body\nthree\n")
        );
        // A stdin-reading fragment reads the group's
        // /dev/null, not the payload: the fragments
        // after `cat` and `read` still run, and a
        // heredoc, explicit redirect, or pipe in the
        // fragment overrides the guard for that command.
        let outcome = run(&["cat", "read x; echo read-done", "echo three"]);
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("read-done\nthree\n")
        );
        let outcome = run(&[
            "cat <<EOF\nheredoc-body\nEOF",
            "printf 'piped\\n' | cat",
            "read x <<EOF\nredirected\nEOF\necho \"$x\"",
            "echo four",
        ]);
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("heredoc-body\npiped\nredirected\nfour\n")
        );
        std::fs::write(dir.path().join("stdin-file"), "from-file\n").unwrap();
        let explicit = format!("cat < {}", dir.path().join("stdin-file").display());
        let outcome = run(&[explicit.as_str(), "echo five"]);
        assert_eq!(outcome.exit_code, Some(0), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("from-file\nfive\n")
        );
        // The guard is in the payload shape itself.
        assert_eq!(
            join_fragments(&["cat".to_owned(), "echo two".to_owned()]),
            "{\ncat\n} </dev/null && {\necho two\n} </dev/null\n"
        );
        // A failing fragment still stops the rest.
        let outcome = run(&["false", "echo never"]);
        assert_eq!(outcome.exit_code, Some(1), "{}", outcome.output);
        assert_eq!(
            outcome.streams.as_ref().map(|s| s.stdout.as_str()),
            Some("")
        );
    }

    #[test]
    fn parse_refuses_without_echoing_fragments() {
        let secret = "echo hunter2-secret";
        let json = format!(
            "{{\"contract_version\":99,\"root_layout\":{{\"root\":\"/tmp/x/root\"}},\
             \"commands\":[\"{secret}\"],\"timeout_secs\":30}}"
        );
        let refused = parse_shell_request(&json, "0.0.0").unwrap_err();
        assert_eq!(refused.error_kind(), Some(ErrorKind::ContractMismatch));
        assert!(!refused.diagnostic().unwrap().contains("hunter2"));
        let refused = parse_shell_request("{not json", "0.0.0").unwrap_err();
        assert_eq!(refused.error_kind(), Some(ErrorKind::InvalidRequest));
    }

    #[test]
    fn result_shapes_validate() {
        let refused = ShellResult::refused("0.0.0", ErrorKind::Unsupported, "no shell");
        let text = serde_json::to_string(&refused).unwrap();
        let back: ShellResult = serde_json::from_str(&text).unwrap();
        assert_eq!(back, refused);
        // A refused shape carrying an exit code is invalid.
        let mut value = serde_json::to_value(&refused).unwrap();
        value["exit_code"] = serde_json::json!(0);
        assert!(serde_json::from_value::<ShellResult>(value).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_root_and_missing_shell_refuse_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("preserved-root");
        let request = ShellRequest::new(
            layout(&root),
            vec!["echo hi".into()],
            NonZeroU64::new(30).unwrap(),
        )
        .unwrap();
        let result = run_shell(&request, "0.0.0", None);
        assert_eq!(result.outcome(), ShellOutcome::Refused);
        assert!(
            result.diagnostic().unwrap().contains("shell root"),
            "{result:?}"
        );
        std::fs::create_dir_all(&root).unwrap();
        let result = run_shell(&request, "0.0.0", None);
        assert_eq!(result.outcome(), ShellOutcome::Refused);
        assert!(
            result.diagnostic().unwrap().contains("/bin/sh"),
            "{result:?}"
        );
    }

    /// Fake helper: records the helper argv and stdin it
    /// receives, proving the contract reaches the chroot
    /// helper with fragments on stdin, never in argv.
    #[cfg(target_os = "linux")]
    #[test]
    fn fake_helper_receives_chroot_argv_and_stdin_fragments() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("preserved-root");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let sh = root.join("bin/sh");
        std::fs::write(&sh, "").unwrap();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            dir.path(),
            "shell-record-helper",
        );
        let request = ShellRequest::new(
            layout(&root),
            vec!["echo one".into(), "echo two".into()],
            NonZeroU64::new(30).unwrap(),
        )
        .unwrap();
        let result = run_shell(&request, "0.0.0", Some(helper));
        assert_eq!(result.outcome(), ShellOutcome::Ran, "{result:?}");
        assert_eq!(result.exit_code(), Some(7));
        assert_eq!(result.stderr(), "fake-err\n");
        let stdout = result.stdout();
        assert!(stdout.contains("[--chroot]"), "{stdout}");
        assert!(
            stdout.contains(&format!("[{}]", root.display())),
            "{stdout}"
        );
        assert!(stdout.contains("[/BUILD]"), "{stdout}");
        assert!(stdout.contains("[--] [/bin/sh]"), "{stdout}");
        assert!(
            stdout.contains("stdin:{\necho one\n} </dev/null && {\necho two\n} </dev/null\n"),
            "{stdout}"
        );
        // Fragments ride stdin only: the argv line is clean.
        let argv_line = stdout.lines().next().unwrap();
        assert!(!argv_line.contains("echo one"), "{argv_line}");
    }

    /// A helper spawn refusal is an engine failure, not
    /// an unsupported identity sequence: the refusal
    /// kind keeps the executor's judgement.
    #[cfg(target_os = "linux")]
    #[test]
    fn fake_helper_spawn_refusal_maps_to_engine_kind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("preserved-root");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let sh = root.join("bin/sh");
        std::fs::write(&sh, "").unwrap();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            dir.path(),
            "shell-exec-refuse-helper",
        );
        let request = ShellRequest::new(
            layout(&root),
            vec!["echo hi".into()],
            NonZeroU64::new(30).unwrap(),
        )
        .unwrap();
        let result = run_shell(&request, "0.0.0", Some(helper));
        assert_eq!(result.outcome(), ShellOutcome::Refused, "{result:?}");
        assert_eq!(result.error_kind(), Some(ErrorKind::Engine), "{result:?}");
        assert!(
            result.diagnostic().unwrap().contains("cannot exec"),
            "{result:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fake_helper_timeout_kills_the_shell() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("preserved-root");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let sh = root.join("bin/sh");
        std::fs::write(&sh, "").unwrap();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let helper = crate::test_helper::install_fake_helper(
            "buildcrab-core-fake-exec-helper",
            dir.path(),
            "shell-sleep-helper",
        );
        let request = ShellRequest::new(
            layout(&root),
            vec!["sleep 30".into()],
            NonZeroU64::new(1).unwrap(),
        )
        .unwrap();
        let started = Instant::now();
        let result = run_shell(&request, "0.0.0", Some(helper));
        assert!(result.timed_out(), "{result:?}");
        assert_eq!(result.exit_code(), None);
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
