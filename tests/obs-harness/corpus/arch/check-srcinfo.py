#!/usr/bin/env python3
"""Check the arch corpus PKGBUILD/.SRCINFO pairs for drift.

Each corpus/arch/<package>/ holds a PKGBUILD (what makepkg
builds from) and a .SRCINFO (what the OBS scheduler reads
deps/arch from). Editing one without the other provisions
scheduler metadata that does not match the reviewed recipe,
the same stale-pair shape make-dsc.py --check catches for
deb. This compares every field the corpus relies on --
pkgbase, pkgname, pkgver, pkgrel, arch, makedepends,
install, backup, and any other assignment either file
carries -- without executing the PKGBUILD.

Makepkg sources the whole PKGBUILD, so the parser reads
the whole file: top-level assignments after a function
override the header exactly as sourcing would, and a
plain whole-line metadata assignment directly inside
package()/package_<name>() is the split-package override
.SRCINFO carries in that package's section (depends and
friends), compared against that section; a redefined
package function replaces the earlier body whole, as
sourcing does. Function bodies are read through one
allowlist model (below): a shape it does not model -- a
constructed command word, flag or assignment target, a
metadata assignment in build() or nested in a compound,
dynamic execution (eval/source/.), a nameref, an
arithmetic assignment to metadata, deferred text it
cannot parse, a top-level command, a per-package section
with no matching override -- fails closed naming the
piece instead of passing unchecked.

Usage: check-srcinfo.py [--check] [package ...]
With no packages, every corpus/arch/buildcrab-* directory.
Exit 0 when every pair agrees, 1 naming each drift.
"""

import re
import shlex
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKAGE_RE = re.compile(r"buildcrab-[a-z0-9-]+")
# Every assignment key that is package metadata, wherever
# it appears. An assignment to one of these is never mere
# recipe code: top-level it is header metadata, inside
# package()/package_<name>() it is a per-package override
# for the overridable subset, and anywhere else it is a
# shape this check cannot model and refuses by name.
METADATA_KEYS = {
    "pkgbase", "pkgname", "pkgver", "pkgrel", "epoch",
    "pkgdesc", "arch", "url", "license", "groups",
    "depends", "optdepends", "makedepends", "checkdepends",
    "provides", "conflicts", "replaces", "backup",
    "options", "install", "changelog", "source",
    "noextract", "validpgpkeys", "md5sums", "sha1sums",
    "sha224sums", "sha256sums", "sha384sums", "sha512sums",
    "b2sums",
}
# The keys makepkg lets package()/package_<name>()
# override per split package; .SRCINFO carries them in
# the package's own section.
OVERRIDABLE_KEYS = {
    "pkgdesc", "arch", "url", "license", "groups",
    "depends", "optdepends", "provides", "conflicts",
    "replaces", "backup", "options", "install", "changelog",
}
ASSIGNMENT_RE = re.compile(r"([a-z_][a-z0-9_]*)(\+?)=([\s\S]*)")
# A definition is name() or function name, immediately:
# depends=() is an assignment, never a function named
# depends, so the () must follow the name with nothing
# but whitespace between, and no = may intervene.
FUNCTION_RE = re.compile(
    r"(?:function\s+([A-Za-z_][A-Za-z0-9_-]*)\s*"
    r"(?:\(\s*\))?|([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\))"
    r"\s*(\{)?\s*([\s\S]*)"
)
# A heredoc opener, never a herestring (<<<word) or an
# arithmetic shift-assign (<<=): neither starts a heredoc
# body, and reading one as an opener hides the command
# behind an unterminated-heredoc refusal.
HEREDOC_RE = re.compile(
    r"(?<!<)<<(?![<=])(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2"
)


# A # starts a comment only where a word can start: line
# start or after whitespace or a metacharacter, as in
# bash. `echo a#b; depends=(evil)` keeps its # inside
# the word, and the depends assignment after the ;
# executes; truncating at any # would hide it.
COMMENT_BOUNDARY = " \t;|&()<>"


def scrub(line):
    """Line with quoted spans and comments blanked.

    Brace counting and heredoc search must not see braces
    inside a string or comment. Single-quoted spans have
    no escapes; double-quoted spans honour backslash; a
    backslash outside quotes escapes the next character
    (an escaped space does not make the # after it a
    comment). An unterminated quote blanks the rest of
    the line, which the assignment parser then refuses
    as a shape it cannot read. A heredoc delimiter word
    normalizes whole (quote concatenation included) to
    one quoted name; a constructed delimiter poisons
    the operator so no body is skipped unseen.
    """
    out = []
    index = 0
    while index < len(line):
        if line.startswith("<<", index) and not line.startswith(
            ("<<<", "<<="), index
        ):
            # A heredoc delimiter word is quote removal
            # whole: 'E'OF, E'OF', "E"OF, E''OF, $'E'OF
            # and E\OF all name EOF, and the body ends at
            # EOF, never at the first fragment. Normalize
            # the word to one quoted name here so the
            # caller skips to the line bash stops at. A
            # constructed or non-name delimiter poisons
            # the operator instead: no heredoc is
            # recognized, the following lines read as
            # body code, and the body model refuses the
            # target word itself.
            pos = index + 2
            strip_tabs = pos < len(line) and line[pos] == "-"
            if strip_tabs:
                pos += 1
            while pos < len(line) and line[pos] in " \t":
                pos += 1
            delimiter = []
            poison = False
            while pos < len(line) and line[pos] not in (
                " \t;|&()<>[]{}"
            ):
                char = line[pos]
                if char.isalnum() or char == "_":
                    delimiter.append(char)
                    pos += 1
                elif char in ("'", '"'):
                    end = line.find(char, pos + 1)
                    if end < 0:
                        poison = True
                        pos = len(line)
                        break
                    content = line[pos + 1:end]
                    if char == '"':
                        content = _dquote_literal(content)
                    if content is None or not all(
                        c.isalnum() or c == "_" for c in content
                    ):
                        poison = True
                    else:
                        delimiter.append(content)
                    pos = end + 1
                elif char == "$" and pos + 1 < len(line) and (
                    line[pos + 1] in ("'", '"')
                ):
                    quote = line[pos + 1]
                    end = pos + 2
                    while end < len(line):
                        if quote == "'" and line[end] == "\\":
                            end += 2
                            continue
                        if line[end] == quote:
                            break
                        end += 1
                    if end >= len(line):
                        poison = True
                        pos = len(line)
                        break
                    content = line[pos + 2:end]
                    content = (
                        _ansi_literal(content)
                        if quote == "'"
                        else _dquote_literal(content)
                    )
                    if content is None or not all(
                        c.isalnum() or c == "_" for c in content
                    ):
                        poison = True
                    else:
                        delimiter.append(content)
                    pos = end + 1
                elif char == "\\" and pos + 1 < len(line):
                    escaped = line[pos + 1]
                    if escaped.isalnum() or escaped == "_":
                        delimiter.append(escaped)
                    else:
                        poison = True
                    pos += 2
                else:
                    poison = True
                    pos += 1
            if pos == index + 2 or (
                not delimiter and not poison
            ):
                # No delimiter word stands here (an
                # arithmetic shift before a parenthesis):
                # leave the operator for the caller's own
                # span blanking.
                out.append("<<")
                index += 2
                continue
            name = "".join(delimiter)
            if poison or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*", name
            ):
                out.append("<<$")
            else:
                out.append(
                    "<<" + ("-" if strip_tabs else "")
                    + "'" + name + "'"
                )
            index = pos
            continue
        char = line[index]
        if char == "\\" and index + 1 < len(line):
            # Placeholder, not the escaped character: an
            # escaped brace is not a brace, and the pair
            # is not a comment boundary.
            out.append("xx")
            index += 2
            continue
        if char == "#" and (
            not out or out[-1][-1] in COMMENT_BOUNDARY
        ):
            break
        if char in ("'", '"'):
            quote = char
            start = index
            index += 1
            while index < len(line):
                if quote == '"' and line[index] == "\\":
                    index += 2
                    continue
                if line[index] == quote:
                    index += 1
                    break
                index += 1
            content = line[start + 1:index - 1]
            # A heredoc delimiter survives scrubbing so the
            # caller can skip the heredoc body; every other
            # quoted span blanks.
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", content) and (
                "".join(out).rstrip().endswith("<<")
                or "".join(out).rstrip().endswith("<<-")
            ):
                out.append(quote + content + quote)
            else:
                out.append("''")
            continue
        out.append(char)
        index += 1
    return "".join(out)


def strip_comment(line):
    """Line without its trailing comment, quotes honoured.

    A # starts a comment only at a word boundary (see
    COMMENT_BOUNDARY), as in bash: a value like a#b
    keeps its #, and an escaped space before a # keeps
    it inside the word. Quoted spans keep theirs.
    """
    index = 0
    boundary = True
    while index < len(line):
        char = line[index]
        if char == "\\" and index + 1 < len(line):
            index += 2
            boundary = False
            continue
        if char in ("'", '"'):
            quote = char
            index += 1
            while index < len(line):
                if quote == '"' and line[index] == "\\":
                    index += 2
                    continue
                if line[index] == quote:
                    index += 1
                    break
                index += 1
            boundary = False
            continue
        if char == "#" and boundary:
            return line[:index].rstrip()
        boundary = char in COMMENT_BOUNDARY
        index += 1
    return line


def _heredoc_match(scrubbed):
    """Heredoc opener on a scrubbed line, if any.

    Arithmetic and expansion spans are blanked first:
    `(( x = 1 << y ))`, `$((1 << y))`, `$[1<<y]`,
    `${v:(1<<y)}` and the subscript in `arr[1<<y]=z`
    shift, they do not open a heredoc named y, and the
    line after a legit shift is code the allowlist model
    judges, never heredoc body. A heredoc inside a
    subshell span blanks with it and its body then reads
    as body text, which the model judges -- fail closed,
    never skipped. An unquoted `let x=1<<y` is a real
    heredoc in bash and stays one here.
    """
    out = []
    index = 0
    while index < len(scrubbed):
        span = None
        if scrubbed.startswith("((", index):
            span = ("(", ")")
        elif scrubbed.startswith("$[", index):
            index += 1
            span = ("[", "]")
        elif scrubbed.startswith("${", index):
            index += 1
            span = ("{", "}")
        elif scrubbed[index] == "[":
            span = ("[", "]")
        if span is not None:
            opening, closing = span
            depth = 0
            start = index
            while index < len(scrubbed):
                if scrubbed[index] == opening:
                    depth += 1
                elif scrubbed[index] == closing:
                    depth -= 1
                    if depth == 0:
                        index += 1
                        break
                index += 1
            else:
                index = start
            if index != start:
                out.append(" ")
                continue
        out.append(scrubbed[index])
        index += 1
    return HEREDOC_RE.search("".join(out))


def assignment_values(key, raw, where):
    """Literal values of one assignment right-hand side.

    Scalar or parenthesised array, possibly spanning the
    lines the caller joined. A `$` expansion cannot be
    checked without executing bash, so it refuses by name.
    """
    if raw[:1] in (" ", "\t"):
        # Whitespace after = ends the assignment in bash:
        # pkgver= 2.0 runs 2.0 as a command with pkgver=
        # as a temporary assignment, and arch= ('x86_64')
        # is a syntax error -- neither records the value
        # a stripped read would store.
        raise ValueError(
            f"PKGBUILD {where} {key} carries whitespace "
            f"after = the drift check cannot model: {raw!r}"
        )
    raw = raw.strip()
    # An unquoted shell operator outside the modelled
    # assignment grammar executes when makepkg sources
    # the file: pkgver=1.0;depends=(evil) is two
    # assignments to bash but one literal scalar to a
    # plain shlex read, so the drift gate would bless a
    # depends it never recorded. Scrubbing blanks quoted
    # spans and escaped pairs, so a quoted or escaped
    # operator stays the literal value it is; anything
    # left is an operator (;, &&, |, redirect, background)
    # the model refuses by name. Parentheses are the
    # array grammar only: a scalar carrying one, or an
    # array with nested/trailing parentheses, is a
    # subshell or a second assignment in disguise.
    scrubbed = scrub(raw)
    if any(char in scrubbed for char in ";&|<>"):
        raise ValueError(
            f"PKGBUILD {where} {key} carries an unquoted "
            f"shell operator the drift check cannot model: "
            f"{raw!r}"
        )
    if raw.startswith("("):
        if not raw.endswith(")") or "(" in scrubbed[1:] \
                or ")" in scrubbed[:-1]:
            raise ValueError(
                f"PKGBUILD {where} {key} array is not closed: {raw!r}"
            )
        # Array elements brace-expand and glob in bash:
        # arch=({x86_64,any}) is two values to makepkg
        # but one literal to a plain shlex read, the same
        # disguise class as the operator above. Scalar
        # assignments expand neither, so this refusal is
        # array-only; quoted/escaped spellings scrub away
        # and stay literal.
        if any(char in scrubbed for char in "{}*?["):
            raise ValueError(
                f"PKGBUILD {where} {key} carries an unquoted "
                f"brace/glob expansion the drift check "
                f"cannot model: {raw!r}"
            )
        values = shlex.split(raw[1:-1], comments=False)
    elif "(" in scrubbed or ")" in scrubbed:
        raise ValueError(
            f"PKGBUILD {where} {key} carries an unquoted "
            f"shell operator the drift check cannot model: "
            f"{raw!r}"
        )
    elif ":~" in scrubbed:
        # Bash tilde-expands after a colon in a scalar
        # assignment too (pkgver=1:~/foo records
        # 1:$HOME/foo when makepkg sources the file), not
        # only at the value start the check below refuses.
        # Array elements do not colon-tilde-expand, so
        # this is scalar-only; quoted/escaped spellings
        # scrub away and stay literal.
        raise ValueError(
            f"PKGBUILD {where} {key} carries an unquoted "
            f"tilde expansion the drift check cannot "
            f"model: {raw!r}"
        )
    else:
        values = shlex.split(raw, comments=False)
        if len(values) != 1:
            raise ValueError(
                f"PKGBUILD {where} {key} is not a scalar or array: "
                f"{raw!r}"
            )
    if any(
        "$" in value or "`" in value or value.startswith("~")
        for value in values
    ):
        raise ValueError(
            f"PKGBUILD {where} {key} carries a variable expansion "
            f"the drift check cannot evaluate: {raw!r}"
        )
    return values


def _continuation(line):
    """A backslash-newline ends the line, joining the next.

    Only an odd run of trailing backslashes outside a
    comment continues: an escaped backslash or a comment
    ending in one does not.
    """
    if not line.endswith("\\"):
        return False
    trailing = len(line) - len(line.rstrip("\\"))
    return trailing % 2 == 1 and strip_comment(line).endswith(
        "\\"
    )


def join_assignment(joined, lines, index):
    """(joined line, next index) for a possibly multi-line array.

    An assignment whose array parentheses do not balance on
    one line continues until they do; running off the end
    of the file is a shape the parser cannot read. The
    caller passes the first logical line already read and
    the index of the next physical line.
    """
    # Comments strip per physical line before balancing:
    # scrubbing the joined text stops at the first # and
    # loses every later line's parentheses, and a trailing
    # comment after a closed array is not part of the
    # assignment.
    while True:
        scrubbed = scrub(joined)
        if scrubbed.count("(") <= scrubbed.count(")"):
            return joined, index
        if index >= len(lines):
            raise ValueError(
                f"PKGBUILD assignment array is not closed: {joined!r}"
            )
        following = strip_comment(lines[index])
        index += 1
        if _continuation(joined):
            joined = joined[:-1] + following
        else:
            joined += "\n" + following



# Function bodies are read through one allowlist model,
# whichever spelling defines the function (name(),
# function name, one-line or multi-line): the body is
# tokenized whole -- unterminated quotes, arithmetic,
# substitutions, case and brace constructs join across
# physical lines in the token stream, never parsed as
# split halves -- and each word is classified by the
# position it stands in. A word whose value is
# statically literal (plain, quoted, ANSI-C or locale
# quoted, escaped, with no expansion) is classified by
# that literal value everywhere -- command word, flag
# and assignment target alike, so a quoted "-v" is the
# -v flag and a quoted 'depends' is the depends target.
# A constructed word in any of those positions
# (expansion, substitution, glob, brace expansion)
# refuses by name whatever prefix shape precedes it
# (redirections, --, exec -a, command/builtin/time/!/
# env), and a modelled builtin in an unmodelled flag
# form refuses rather than passing as a value. Dynamic
# words pass only in modelled value positions: plain
# assignment values, command arguments, redirection
# targets, case subjects and patterns, for/select
# lists, array values, and the value flags of the
# assignment builtins. Every builtin that writes a
# variable or runs a command or callback is modelled
# by position (printf -v, read, mapfile/readarray with
# its -C callback, wait -p, getopts, for/select,
# coproc, the declare family, unset, compgen/complete/
# enable refused whole, bind -x/-X, trap, alias, fc,
# let, test, exec/command/builtin/env prefixes,
# eval/source/. refused); a callback word must be a
# plain non-builtin function name. Whole classes bash
# semantics would otherwise need modelling refuse
# outright instead: writing a special variable (the
# one set below, every write path), a declare-family
# case/integer/nameref attribute or any attribute
# removal, and an append or element write to a
# deferred variable. Only a whole-value literal
# PROMPT_COMMAND/PS0-PS4 assignment stays modelled:
# PROMPT_COMMAND text (trap, alias and bind -x text
# likewise) is parsed as the command line it will
# run, a PS literal's expansions are validated, and
# a constructed value refuses, while BASH_ENV/ENV
# (read at shell startup, not by a body write),
# CDPATH (a cd search path) and TIMEFORMAT (no shell
# expansion) cause no later execution in the modelled
# run and stay value positions. Arithmetic reads a
# name only when it was assigned a literal numeric
# value earlier in the same body scope, since the
# evaluator parses a read value as an expression:
# unknown, constructed, non-numeric and transitive
# values, metadata and special names refuse there,
# as do assignment and ++/-- targets naming them.
# Parser state (numeric names, associative names)
# survives only straight-line literal simple
# statements: any compound, brace group, chain
# (&&/||, negation, time), branch, loop, case,
# helper definition or call, trap, alias, bind, fc,
# hash, mapfile callback or special-variable write
# invalidates it whole, and an arithmetic read then
# refuses until a literal numeric assignment in
# straight line proves the name again. No join of
# intermediate paths is modelled. Only a scope bash
# runs in a subshell -- a subshell, a pipeline
# element, a coproc, a background statement, a
# command or process substitution -- restores the
# prior state, since it cannot write this shell.
# set and shopt refuse whole: shell options change
# the semantics this model reads (posix mode makes
# a prefix assignment persist, lastpipe makes a
# pipeline element write here, expand_aliases
# rewrites deferred text), and no corpus recipe
# needs them. Metadata itself is assigned only by
# a plain
# whole-line assignment directly in
# package()/package_<name>(), compared against
# .SRCINFO; every other shape naming or constructing
# a metadata key, and nameref creation, refuses.

import collections

_Token = collections.namedtuple(
    "_Token", ["kind", "raw", "plain", "literal", "extra"],
    defaults=[False, None, None],
)

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SEPARATOR_OPS = {";", "&", ";;", ";&", ";;&"}
_DYNAMIC_WORDS = {"eval", "source", "."}
_UNMODELLED_WORDS = {"enable", "complete", "compgen", "compopt"}
_DECLARE_WORDS = {"declare", "local", "typeset", "export", "readonly"}
# Variables whose value this shell later executes or
# expands: PROMPT_COMMAND runs as a command line, the
# PS0-PS4 prompt strings expand in this shell (a
# parameter assignment inside one assigns here, unlike
# a command substitution, which runs in a subshell).
# A whole-value literal assignment to one of these is
# modelled; append and element forms refuse outright.
_DEFERRED_COMMAND_VARS = {"PROMPT_COMMAND"}
_DEFERRED_EXPANSION_VARS = {"PS0", "PS1", "PS2", "PS3", "PS4"}
_DEFERRED_VARS = _DEFERRED_COMMAND_VARS | _DEFERRED_EXPANSION_VARS
# Special variables whose write bash evaluates,
# transforms, or later acts on -- arithmetic seeding
# (RANDOM and friends), deferred execution, word
# splitting (IFS), completion state (COMP_*) -- are
# not modelled at all: one refuse-write set, consulted
# by every write path (scalar, array, append, element,
# declare family, printf, read, for/select, mapfile,
# getopts, wait, descriptor, coproc, parameter and
# arithmetic assignment). Reading one in a value
# position passes; reading one in arithmetic refuses,
# since the evaluator parses its value. REPLY and
# MAPFILE stay modelled: the read/select/mapfile
# default writes are tracked as non-numeric values,
# and an explicit write is an ordinary assignment.
_SPECIAL_VARS = _DEFERRED_VARS | {
    "RANDOM", "SRANDOM", "HISTCMD", "OPTIND", "OPTARG",
    "BASH_REMATCH", "BASH_COMMAND", "FUNCNAME",
    "PIPESTATUS", "LINENO", "SECONDS", "EPOCHSECONDS",
    "EPOCHREALTIME", "BASHPID", "PPID", "UID", "EUID",
    "GROUPS", "DIRSTACK", "BASH_SOURCE", "BASH_LINENO",
    "BASH_ARGC", "BASH_ARGV", "BASH_VERSINFO",
    "HOSTNAME", "MACHTYPE", "OSTYPE", "SHELLOPTS",
    "BASHOPTS", "IFS", "POSIXLY_CORRECT",
    "BASH_ALIASES", "BASH_CMDS",
}


def _is_special(name):
    return name in _SPECIAL_VARS or name.startswith("COMP_")
# Every bash builtin: a mapfile -C callback naming one
# runs that builtin with the index and line as its
# arguments, which is an assignment shape for the
# declare family, let, eval and friends, so only a
# plain non-builtin function name is modelled there.
_BUILTIN_WORDS = {
    "alias", "bg", "bind", "break", "builtin", "caller",
    "cd", "command", "compgen", "complete", "compopt",
    "continue", "declare", "dirs", "disown", "echo",
    "enable", "eval", "exec", "exit", "export", "false",
    "fc", "fg", "getopts", "hash", "help", "history",
    "jobs", "kill", "let", "local", "logout", "mapfile",
    "popd", "printf", "pushd", "pwd", "read",
    "readarray", "readonly", "return", "set", "shift",
    "shopt", "source", "suspend", "test", "times",
    "trap", "true", "type", "typeset", "ulimit",
    "umask", "unalias", "unset", "wait", ".", ":", "[",
    "[[", "env", "time", "function", "coproc", "select",
    "for", "while", "until", "if", "case",
}


class _Refuse(Exception):
    """A body shape the allowlist does not model."""

    def __init__(self, what):
        super().__init__(what)
        self.what = what


def _balanced(text, index, opening, closing):
    """Index past the closing bracket matching text[index].

    Quotes, escapes and nested expansions are honoured so
    a bracket inside them does not close the construct.
    Returns None when the construct never closes.
    """
    depth = 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "'":
            end = text.find("'", index + 1)
            if end < 0:
                return None
            index = end + 1
            continue
        if char == '"':
            end = _double_quote_end(text, index)
            if end is None:
                return None
            index = end
            continue
        if char == "`":
            end = _backtick_end(text, index)
            if end is None:
                return None
            index = end
            continue
        if char == "$" and index + 1 < len(text) and (
            text[index + 1] in "({"
        ):
            pair = {"(": ")", "{": "}"}[text[index + 1]]
            end = _balanced(text, index + 1, text[index + 1], pair)
            if end is None:
                return None
            index = end
            continue
        if char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return None


def _double_quote_end(text, index):
    """Index past the double quote opening at index."""
    index += 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        if char == "`":
            end = _backtick_end(text, index)
            if end is None:
                return None
            index = end
            continue
        if char == "$" and index + 1 < len(text) and (
            text[index + 1] in "({"
        ):
            pair = {"(": ")", "{": "}"}[text[index + 1]]
            end = _balanced(text, index + 1, text[index + 1], pair)
            if end is None:
                return None
            index = end
            continue
        index += 1
    return None


def _backtick_end(text, index):
    index += 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "`":
            return index + 1
        index += 1
    return None


def _dquote_literal(content):
    """Decoded value of a double-quoted span, or None.

    An unescaped $ or backtick expands, so the value is
    constructed; a backslash keeps its literal meaning
    except before $, `, ", \\ or a newline.
    """
    out = []
    index = 0
    while index < len(content):
        char = content[index]
        if char == "\\" and index + 1 < len(content):
            following = content[index + 1]
            if following in '$`"\\':
                out.append(following)
            elif following == "\n":
                pass
            else:
                out.append(char + following)
            index += 2
            continue
        if char in "$`":
            return None
        out.append(char)
        index += 1
    return "".join(out)


def _ansi_literal(content):
    """Decoded value of an ANSI-C $'...' span.

    Every escape bash decodes is decoded here, so
    $'\\x2d\\x76' is the literal flag -v; an escape
    bash does not decode keeps its backslash.
    """
    escapes = {
        "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
        "f": "\f", "n": "\n", "r": "\r", "t": "\t",
        "v": "\v", "\\": "\\", "'": "'", '"': '"',
        "?": "?",
    }
    out = []
    index = 0
    while index < len(content):
        char = content[index]
        if char != "\\" or index + 1 >= len(content):
            out.append(char)
            index += 1
            continue
        following = content[index + 1]
        if following in escapes:
            out.append(escapes[following])
            index += 2
        elif following == "x":
            digits = re.match(r"[0-9A-Fa-f]{1,2}",
                              content[index + 2:])
            if digits is None:
                out.append("\\x")
                index += 2
            else:
                out.append(chr(int(digits.group(0), 16)))
                index += 2 + digits.end()
        elif following in "uU":
            width = 4 if following == "u" else 8
            digits = re.match(
                r"[0-9A-Fa-f]{1,%d}" % width,
                content[index + 2:],
            )
            if digits is None:
                out.append("\\" + following)
                index += 2
            else:
                out.append(chr(int(digits.group(0), 16)))
                index += 2 + digits.end()
        elif following == "c" and index + 2 < len(content):
            out.append(chr(ord(content[index + 2].upper()) & 31))
            index += 3
        elif following in "01234567":
            digits = re.match(r"[0-7]{1,3}", content[index + 1:])
            out.append(chr(int(digits.group(0), 8) & 255))
            index += 1 + digits.end()
        else:
            out.append("\\" + following)
            index += 2
    return "".join(out)


def _scan_word(text, index):
    """(end, plain, literal, segments) of the word at index.

    plain: the word is one unquoted, unescaped, unexpanded
    literal (a backslash-newline join still spells one
    plain word). literal: the decoded value when every
    segment is literal, else None. segments records the
    dynamic pieces (command/arithmetic/parameter/process
    substitution, quoted spans, glob, brace, extglob) for
    value-position validation.
    """
    start = index
    plain = True
    literal = []
    literal_ok = True
    segments = []
    while index < len(text):
        char = text[index]
        if char in " \t\r\n;|&()<>":
            if (
                char in "<>"
                and index + 1 < len(text)
                and text[index + 1] == "("
                and (index == start or text[start:index].endswith("="))
            ):
                end = _balanced(text, index + 1, "(", ")")
                if end is None:
                    raise _Refuse("unterminated process substitution")
                segments.append(("cmdsub", text[index + 2:end - 1]))
                plain = False
                literal_ok = False
                index = end
                continue
            break
        if char == "\\":
            if index + 1 < len(text) and text[index + 1] == "\n":
                index += 2
                continue
            if index + 1 >= len(text):
                raise _Refuse("unterminated escape")
            plain = False
            literal.append(text[index + 1])
            index += 2
            continue
        if char == "'":
            end = text.find("'", index + 1)
            if end < 0:
                raise _Refuse("unterminated quote")
            plain = False
            literal.append(text[index + 1:end])
            segments.append(("squote", text[index + 1:end]))
            index = end + 1
            continue
        if char == '"':
            end = _double_quote_end(text, index)
            if end is None:
                raise _Refuse("unterminated quote")
            plain = False
            content = text[index + 1:end - 1]
            segments.append(("dquote", content))
            decoded = _dquote_literal(content)
            if decoded is None:
                literal_ok = False
            else:
                literal.append(decoded)
            index = end
            continue
        if char == "`":
            end = _backtick_end(text, index)
            if end is None:
                raise _Refuse("unterminated command substitution")
            plain = False
            literal_ok = False
            inner = re.sub(
                r"\\([`$\\])", r"\1", text[index + 1:end - 1]
            )
            segments.append(("cmdsub", inner))
            index = end
            continue
        if char == "$":
            following = text[index + 1] if index + 1 < len(text) else ""
            if following == "'":
                end = index + 2
                while end < len(text):
                    if text[end] == "\\":
                        end += 2
                        continue
                    if text[end] == "'":
                        break
                    end += 1
                if end >= len(text):
                    raise _Refuse("unterminated quote")
                plain = False
                literal.append(
                    _ansi_literal(text[index + 2:end])
                )
                segments.append(("ansi", text[index + 2:end]))
                index = end + 1
                continue
            if following == '"':
                end = _double_quote_end(text, index + 1)
                if end is None:
                    raise _Refuse("unterminated quote")
                plain = False
                content = text[index + 2:end - 1]
                segments.append(("dquote", content))
                decoded = _dquote_literal(content)
                if decoded is None:
                    literal_ok = False
                else:
                    literal.append(decoded)
                index = end
                continue
            if following == "(":
                if text[index + 2:index + 3] == "(":
                    end = _balanced(text, index + 1, "(", ")")
                    if end is None or text[end - 2:end] != "))":
                        raise _Refuse("unterminated arithmetic")
                    plain = False
                    literal_ok = False
                    segments.append(("arith", text[index + 3:end - 2]))
                    index = end
                    continue
                end = _balanced(text, index + 1, "(", ")")
                if end is None:
                    raise _Refuse("unterminated command substitution")
                plain = False
                literal_ok = False
                segments.append(("cmdsub", text[index + 2:end - 1]))
                index = end
                continue
            if following == "{":
                end = _balanced(text, index + 1, "{", "}")
                if end is None:
                    raise _Refuse("unterminated parameter expansion")
                plain = False
                literal_ok = False
                segments.append(("param", text[index + 2:end - 1]))
                index = end
                continue
            if following == "[":
                end = _balanced(text, index + 1, "[", "]")
                if end is None:
                    raise _Refuse("unterminated arithmetic")
                plain = False
                literal_ok = False
                segments.append(("arith", text[index + 2:end - 1]))
                index = end
                continue
            match = _NAME_RE.match(text, index + 1)
            if match is not None:
                plain = False
                literal_ok = False
                segments.append(("var", match.group(0)))
                index = match.end()
                continue
            if following and following in "@*#?$!-_0123456789":
                plain = False
                literal_ok = False
                segments.append(("var", following))
                index += 2
                continue
            plain = False
            literal.append("$")
            index += 1
            continue
        if char in "*?+@!" and index + 1 < len(text) and (
            text[index + 1] == "("
        ):
            # Extglob: ?( +( *( @( !( pattern list. A plain
            # word ending in one of these before a subshell
            # is not valid bash either, so consuming the
            # parenthesised part as pattern fails closed.
            if char in "+@!" and index > start and (
                text[index - 1] not in "=|"
            ) and not any(
                seg[0] == "extglob" for seg in segments
            ) and literal and literal[-1][-1:] not in "=|":
                # a+b(c) is not extglob; leave + literal and
                # let the ( end the word.
                plain = False
                literal.append(char)
                index += 1
                continue
            end = _balanced(text, index + 1, "(", ")")
            if end is None:
                raise _Refuse("unterminated extglob")
            plain = False
            literal_ok = False
            segments.append(("extglob", text[index + 2:end - 1]))
            index = end
            continue
        if char in "*?":
            plain = False
            literal_ok = False
            segments.append(("glob", char))
            index += 1
            continue
        if char == "[":
            # A subscript after a name is one word even
            # when its arithmetic carries < or >:
            # arr[1<<y]=z assigns an element, it does not
            # redirect. Only where an assignment or a
            # target word can stand (the ] ends the word
            # or an = follows); a[b]c stays a glob.
            end = _balanced(text, index, "[", "]")
            if _NAME_RE.fullmatch(text[start:index]) and (
                end is not None
            ) and (
                end >= len(text)
                or text[end] in " \t\r\n;|&()<>=+"
            ):
                content = text[index + 1:end - 1]
                plain = False
                if any(c in content for c in "$`'\"*?"):
                    literal_ok = False
                    segments.append(("glob", content))
                else:
                    literal.append(text[index:end])
                index = end
                continue
            end = index + 1
            if end < len(text) and text[end] in "!^":
                end += 1
            if end < len(text) and text[end] == "]":
                end += 1
            while end < len(text) and text[end] != "]" and (
                text[end] not in " \t\r\n;|&()<>"
            ):
                if text[end:end + 2] == "[:":
                    close = text.find(":]", end + 2)
                    if close < 0:
                        break
                    end = close + 2
                    continue
                end += 1
            if end < len(text) and text[end] == "]" and end > index + 1:
                plain = False
                literal_ok = False
                segments.append(("glob", text[index:end + 1]))
                index = end + 1
                continue
            # A lone [ is the test command word or literal.
            literal.append(char)
            index += 1
            continue
        if char == "{":
            end = _balanced(text, index, "{", "}")
            if end is not None and (
                "," in text[index:end] or ".." in text[index:end]
            ) and not any(
                char in text[index:end] for char in " \t\r\n;|&()<>"
            ):
                plain = False
                literal_ok = False
                segments.append(("brace", text[index + 1:end - 1]))
                index = end
                continue
            plain = False
            literal.append(char)
            index += 1
            continue
        if char == "}":
            if index == start:
                break
            plain = False
            literal.append(char)
            index += 1
            continue
        if char == "~" and index == start:
            plain = False
            literal_ok = False
            segments.append(("tilde", char))
            index += 1
            continue
        literal.append(char)
        index += 1
    if index == start:
        raise _Refuse("dynamic command")
    return (
        index,
        plain,
        "".join(literal) if literal_ok else None,
        segments,
    )


_REDIR_RE = re.compile(
    r"(?:([0-9]+))?(<<<|<<-|<<|<&|<>|<|>>|>&|>\||>)"
)
# A descriptor allocation is one word in braces
# immediately before the operator: {fd}>file. A brace
# group { echo hi; }>file carries spaces and a
# separator inside its braces and is the compound
# command with a trailing redirection, never a
# descriptor name. Operators are longest-first, as in
# _REDIR_RE: a <<<? alternative would consume the <<
# of <<- and leave -EOF as the redirection target.
_DESCRIPTOR_RE = re.compile(
    r"\{([^{} \t\r\n;|&()<>]+)\}"
    r"(>>|>\||>&|<<<|<<-|<<|<&|<>|>|<)"
)


def _digit_redirection(text):
    """A digit-prefixed redirection operator stands here:
    the } or ]] before it closes its compound, and the
    redirection trails it, as a bare < or > would."""
    match = _REDIR_RE.match(text)
    return match is not None and match.group(1) is not None


def _tokenize(text):
    index = 0
    # Adjacency is semantics for an assignment array:
    # depends=('foo') assigns, depends= ('foo') is a
    # syntax error at the parenthesis. The '(' token
    # carries whether it directly followed the previous
    # token (no space, comment, continuation, newline).
    prev_end = [0]

    class _Tokens(list):
        def append(self, token):
            if token.kind == "OP" and token.raw == "(":
                token = token._replace(
                    extra=(index == prev_end[0]))
            prev_end[0] = index + len(token.raw)
            super().append(token)

    tokens = _Tokens()
    while index < len(text):
        char = text[index]
        if char in " \t\r":
            index += 1
            continue
        if char == "\n":
            tokens.append(_Token("NL", "\n"))
            index += 1
            continue
        if char == "#":
            end = text.find("\n", index)
            index = len(text) if end < 0 else end
            continue
        if char == "\\" and text[index + 1:index + 2] == "\n":
            index += 2
            continue
        rest = text[index:]
        descriptor = _DESCRIPTOR_RE.match(rest)
        if descriptor is not None and (
            "," not in descriptor.group(1)
            and ".." not in descriptor.group(1)
        ):
            tokens.append(_Token(
                "REDIR", descriptor.group(0),
                extra=(descriptor.group(2), descriptor.group(1)),
            ))
            index += descriptor.end()
            continue
        if rest.startswith((";;&", ";;", ";&", "&&", "||", "|&")):
            operator = next(
                op for op in (";;&", ";;", ";&", "&&", "||", "|&")
                if rest.startswith(op)
            )
            tokens.append(_Token("OP", operator))
            index += len(operator)
            continue
        if rest.startswith("(("):
            tokens.append(_Token("OP", "(("))
            index += 2
            continue
        if rest.startswith("))"):
            tokens.append(_Token("OP", "))"))
            index += 2
            continue
        if rest.startswith("[[") and (
            len(rest) == 2 or rest[2] in " \t\n(!-"
        ):
            tokens.append(_Token("OP", "[["))
            index += 2
            continue
        if rest.startswith("]]") and (
            len(rest) == 2 or rest[2] in " \t\n;&|)<>"
            or _digit_redirection(rest[2:])
        ):
            tokens.append(_Token("OP", "]]"))
            index += 2
            continue
        if char in ";&|()":
            tokens.append(_Token("OP", char))
            index += 1
            continue
        if char == "{" and (
            len(rest) == 1 or rest[1] in " \t\n;&|"
        ):
            tokens.append(_Token("OP", "{"))
            index += 1
            continue
        if char == "}" and (
            len(rest) == 1 or rest[1] in " \t\n;&|)<>"
            or _digit_redirection(rest[1:])
        ):
            tokens.append(_Token("OP", "}"))
            index += 1
            continue
        if rest.startswith(("&>>", "&>")) and not rest.startswith(
            "&>("
        ):
            operator = "&>>" if rest.startswith("&>>") else "&>"
            tokens.append(_Token(
                "REDIR", operator, extra=(operator, None)
            ))
            index += len(operator)
            continue
        if char in "<>" and rest[1:2] == "(":
            pass  # process substitution word, scanned below
        else:
            redir = _REDIR_RE.match(rest)
            if redir is not None and (
                redir.group(1) is not None or char in "<>"
            ):
                tokens.append(_Token(
                    "REDIR", redir.group(0),
                    extra=(redir.group(2), None),
                ))
                index += redir.end()
                continue
        end, plain, literal, segments = _scan_word(text, index)
        tokens.append(_Token(
            "WORD", text[index:end], plain, literal, segments
        ))
        index = end
    tokens.append(_Token("EOF", ""))
    return tokens


def _subscript_literal(text):
    """Arithmetic subscript text that cannot assign: a
    read-only spelling with bare names. An expansion
    there is text arithmetic then evaluates, so it
    refuses; assignment and ++/-- refuse."""
    if any(char in text for char in "$`'\";\\"):
        return False
    if "++" in text or "--" in text:
        return False
    if re.search(r"\+=|-=|\*=|/=|%=|<<=|>>=|=(?!=)", text):
        return False
    return bool(text.strip()) and all(
        char.isalnum() or char in "_./:+-@% <>=!~&^|?:(),*"
        for char in text
    )


def _subscript_arithmetic(text):
    """Quote-removed arithmetic text of a subscript, or
    None when a segment is constructed.

    One classification for every spelling: a
    double-quoted segment (the $"..." spelling
    included) quote-removes into the arithmetic text
    bash then evaluates for an indexed array, so
    "depends=1" and "depends"=1 are the assignment
    they spell; an expansion or command substitution
    segment is a value arithmetic would parse, so it
    refuses whole. A single-quoted segment stays
    visible and refuses in _subscript_literal: bash
    reads it as an arithmetic syntax error, never a
    literal key, outside an associative array.
    """
    out = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "$" and text[index + 1:index + 2] == '"':
            end = _double_quote_end(text, index + 1)
            if end is None:
                return None
            decoded = _dquote_literal(text[index + 2:end - 1])
            if decoded is None:
                return None
            out.append(decoded)
            index = end
            continue
        if char == '"':
            end = _double_quote_end(text, index)
            if end is None:
                return None
            decoded = _dquote_literal(text[index + 1:end - 1])
            if decoded is None:
                return None
            out.append(decoded)
            index = end
            continue
        if char in "$`":
            return None
        out.append(char)
        index += 1
    return "".join(out)


_NUMERIC_RE = re.compile(
    r"[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+"
    r"|[0-9]{1,2}#[0-9a-zA-Z@_]+)"
)


def _arithmetic(text, numeric=()):
    """Validate arithmetic text; refuse unmodelled reads.

    Only literal names, numbers and operators are
    modelled: an expansion is text the arithmetic
    evaluator then parses, so it refuses whole. The
    evaluator also parses a read variable's value as
    an expression, recursively, so a name reads here
    only when numeric holds it -- assigned a literal
    numeric value earlier in the same body scope --
    or an unconditional plain assignment earlier in
    this same text made it numeric. Unknown,
    constructed, non-numeric and transitive values,
    metadata keys and special variables refuse, as do
    assignment and ++/-- targets naming metadata or
    a special variable; a compound assignment and
    ++/-- read their target, so it must already be
    numeric. An assignment behind a ternary or
    short-circuit operator is conditional and proves
    nothing for a later read. Returns (plain-assigned
    names, element-assigned base names): the former
    are numeric afterwards, the latter are not.
    """
    if any(char in text for char in "$`'\""):
        raise _Refuse("indirect assignment")
    # The body tokenizer reads <<= as a redirection plus
    # an = word; in arithmetic text it is one operator.
    text = re.sub(r"<<\s*=(?!=)", "<<=", text)
    text = re.sub(r">>\s*=(?!=)", ">>=", text)
    tokens = re.findall(
        r"[A-Za-z_][A-Za-z0-9_]*|[0-9][A-Za-z0-9_]*"
        r"|\+\+|--|<<=|>>=|\+=|-=|\*=|/=|%=|&=|\^=|\|="
        r"|==|!=|<=|>=|&&|\|\||<<|>>|\*\*|.",
        text,
    )
    tokens = [token for token in tokens if not token.isspace()]
    if any(
        not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*|[0-9][A-Za-z0-9_]*"
            r"|\+\+|--|<<=|>>=|\+=|-=|\*=|/=|%=|&=|\^=|\|="
            r"|==|!=|<=|>=|&&|\|\||<<|>>|\*\*"
            r"|[-+*/%<>=!~&^|?:,()\[\]]",
            token,
        )
        for token in tokens
    ):
        raise _Refuse("indirect assignment")
    assign_ops = {
        "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=",
        "&=", "^=", "|=",
    }
    known = set(numeric)
    assigned = set()
    element_assigned = set()
    targets = set()
    for position, token in enumerate(tokens):
        if token in ("++", "--"):
            for neighbour in (position - 1, position + 1):
                if 0 <= neighbour < len(tokens) and (
                    _NAME_RE.fullmatch(tokens[neighbour])
                ):
                    targets.add(neighbour)
        if token in assign_ops and position:
            previous = tokens[position - 1]
            if _NAME_RE.fullmatch(previous):
                targets.add(position - 1)
            elif previous == "]":
                level = 0
                start = position - 1
                while start >= 0:
                    if tokens[start] == "]":
                        level += 1
                    elif tokens[start] == "[":
                        level -= 1
                        if level == 0:
                            break
                    start -= 1
                if start > 0 and _NAME_RE.fullmatch(
                    tokens[start - 1]
                ):
                    targets.add(start - 1)
    # Conditionality is a stack of the parenthesis
    # depths at which a ternary or short-circuit
    # operator opened: it ends at the comma of its
    # own depth or shallower, or at the closing
    # parenthesis below its depth, never leaking
    # onto an unconditional assignment after it.
    conditional_depths = []
    paren_depth = 0
    depth = 0
    for position, token in enumerate(tokens):
        if token == "[":
            depth += 1
        elif token == "]":
            depth -= 1
        if token == "(":
            paren_depth += 1
        elif token == ")":
            paren_depth -= 1
            conditional_depths = [
                opened for opened in conditional_depths
                if opened <= paren_depth
            ]
        elif token == ",":
            conditional_depths = [
                opened for opened in conditional_depths
                if opened < paren_depth
            ]
        if token in ("?", "&&", "||"):
            conditional_depths.append(paren_depth)
        conditional = bool(conditional_depths)
        if token in ("++", "--"):
            names = [
                (neighbour, tokens[neighbour])
                for neighbour in (position - 1, position + 1)
                if 0 <= neighbour < len(tokens)
                and _NAME_RE.fullmatch(tokens[neighbour])
            ]
            if not names:
                # ++/-- on an element reads its value as
                # an expression; no element value is
                # modelled numeric, so it refuses.
                raise _Refuse("indirect assignment")
            for neighbour_pos, name in names:
                if name in METADATA_KEYS:
                    raise _Refuse(f"{name} assignment")
                if _is_special(name) or name not in known:
                    raise _Refuse("indirect assignment")
                if not conditional:
                    assigned.add(name)
        if token in assign_ops:
            if depth > 0:
                raise _Refuse("indirect assignment")
            previous = tokens[position - 1] if position else None
            if previous is not None and _NAME_RE.fullmatch(previous):
                if previous in METADATA_KEYS:
                    raise _Refuse(f"{previous} assignment")
                if _is_special(previous):
                    raise _Refuse("indirect assignment")
                if token != "=" and previous not in known:
                    raise _Refuse("indirect assignment")
                if not conditional:
                    known.add(previous)
                    assigned.add(previous)
            elif previous == "]":
                level = 0
                start = position - 1
                while start >= 0:
                    if tokens[start] == "]":
                        level += 1
                    elif tokens[start] == "[":
                        level -= 1
                        if level == 0:
                            break
                    start -= 1
                base = tokens[start - 1] if start > 0 else None
                if base is None or not _NAME_RE.fullmatch(base):
                    raise _Refuse("indirect assignment")
                if base in METADATA_KEYS:
                    raise _Refuse(f"{base} assignment")
                if _is_special(base):
                    raise _Refuse("indirect assignment")
                if token != "=":
                    # A compound element assignment reads
                    # the element value as an expression;
                    # no element value is modelled
                    # numeric, so it refuses.
                    raise _Refuse("indirect assignment")
                if not conditional:
                    element_assigned.add(base)
            else:
                raise _Refuse("indirect assignment")
        if (
            position not in targets
            and _NAME_RE.fullmatch(token)
        ):
            # A read, judged against the names numeric
            # at this point in the text: an assignment
            # target stands before its operator and is
            # not a read, every other name is.
            if token in METADATA_KEYS:
                raise _Refuse(f"{token} assignment")
            if _is_special(token) or token not in known:
                raise _Refuse("indirect assignment")
    return assigned, element_assigned


class _Body:
    """Allowlist parser for one function body text."""

    def __init__(self, text, function, direct, fragment=False,
                 numeric_vars=None, associative_vars=None,
                 defined_functions=None, aliased_names=None,
                 trap_armed=False, depth=0):
        self.tokens = _tokenize(text)
        self.pos = 0
        self.function = function
        self.direct = direct
        self.fragment = fragment
        # Names assigned a literal numeric value earlier
        # in this body scope: the only names arithmetic
        # may read, since the evaluator parses a read
        # value as an expression.
        self.numeric_vars = set(numeric_vars or ())
        # Names declared associative: their subscript is
        # a literal key, not an arithmetic position.
        self.associative_vars = set(associative_vars or ())
        # Function names defined at PKGBUILD top level
        # or in this body: calling one runs its body
        # here, so all tracked state is unknown
        # afterwards and a trap it may set is armed.
        self.defined_functions = set(defined_functions or ())
        # Alias names defined in this body: invoking
        # one runs its deferred text here, likewise.
        self.aliased_names = set(aliased_names or ())
        # A trap action is set: its text may run in
        # this shell between any two statements, so no
        # numeric or associative state survives a
        # statement while it stands. The model never
        # disarms it; trap - only invalidates.
        self.trap_armed = trap_armed
        # Names written in this shell, and whether an
        # unmodelled in-shell execution may have
        # written any name: a for-arithmetic condition
        # or step re-reads its names after the body.
        self.mutated_names = set()
        self.mutated_all = False
        self._herestring = None
        self.depth = depth
        self.overrides = {}

    # -- parser state scopes -----------------------------
    def _snapshot(self):
        return (
            set(self.numeric_vars),
            set(self.associative_vars),
            set(self.defined_functions),
            set(self.aliased_names),
            self.trap_armed,
            set(self.mutated_names),
            self.mutated_all,
        )

    def _restore(self, snapshot):
        # A scope that does not run in this shell
        # (subshell, pipeline element, coproc,
        # background statement): mutations are
        # discarded whole on exit and the prior state
        # stands exactly as it was.
        (self.numeric_vars, self.associative_vars,
         self.defined_functions, self.aliased_names,
         self.trap_armed, self.mutated_names,
         self.mutated_all) = (
            set(snapshot[0]), set(snapshot[1]),
            set(snapshot[2]), set(snapshot[3]),
            snapshot[4], set(snapshot[5]), snapshot[6],
        )

    def _join(self, before, ends):
        # A re-entry state (loop second iteration, case
        # fallthrough): a name stays numeric or
        # associative only when it was before and is at
        # the end of every path, the not-taken path
        # included; a function or alias defined, a trap
        # armed or a name written on any path may stand
        # afterwards. Compound exit itself invalidates
        # instead of joining (see _invalidate).
        numeric = set(before[0])
        associative = set(before[1])
        defined = set(before[2])
        aliased = set(before[3])
        trap_armed = before[4]
        mutated = set(before[5])
        mutated_all = before[6]
        for end in ends:
            numeric &= end[0]
            associative &= end[1]
            defined |= end[2]
            aliased |= end[3]
            trap_armed = trap_armed or end[4]
            mutated |= end[5]
            mutated_all = mutated_all or end[6]
        self.numeric_vars = numeric
        self.associative_vars = associative
        self.defined_functions = defined
        self.aliased_names = aliased
        self.trap_armed = trap_armed
        self.mutated_names = mutated
        self.mutated_all = mutated_all

    def _invalidate(self):
        # The systemic rule: tracked numeric and
        # associative state is unknown after anything
        # but a straight-line literal simple statement.
        # Defined and aliased names and an armed trap
        # are may-exist facts and stand.
        self.numeric_vars.clear()
        self.associative_vars.clear()

    def _union_may_exist(self, snapshots):
        for snapshot in snapshots:
            self.defined_functions |= snapshot[2]
            self.aliased_names |= snapshot[3]
            self.trap_armed = self.trap_armed or snapshot[4]
            self.mutated_names |= snapshot[5]
            self.mutated_all = (
                self.mutated_all or snapshot[6]
            )

    # -- token stream ------------------------------------
    def peek(self, ahead=0):
        return self.tokens[min(self.pos + ahead, len(self.tokens) - 1)]

    def advance(self):
        token = self.peek()
        self.pos += 1
        return token

    def at_op(self, *operators):
        token = self.peek()
        return token.kind == "OP" and token.raw in operators

    def at_word(self, *words):
        token = self.peek()
        return (
            token.kind == "WORD" and token.plain
            and token.literal in words
        )

    def expect_op(self, operator, what):
        if not self.at_op(operator):
            raise _Refuse(what)
        self.advance()

    # -- entry points ------------------------------------
    def parse(self):
        self.sequence(stop={"}", "EOF"}, outer=True)
        if self.fragment:
            if self.peek().kind != "EOF":
                raise _Refuse("dynamic command")
            return self.overrides
        self.expect_op("}", "unterminated brace")
        while self.peek().kind == "NL" or self.at_op(";"):
            self.advance()
        if self.peek().kind != "EOF":
            raise _Refuse("trailing text after function")
        return self.overrides

    def fragment_parse(self, text, deferred=False):
        if self.depth > 20:
            raise _Refuse("dynamic command")
        # A command substitution runs now and inherits
        # this state; deferred text (trap, alias, bind,
        # PROMPT_COMMAND) runs later, when no numeric or
        # associative value assigned here is modelled.
        sub = _Body(
            text, self.function, direct=False, fragment=True,
            numeric_vars=() if deferred else self.numeric_vars,
            associative_vars=(
                () if deferred else self.associative_vars
            ),
            defined_functions=self.defined_functions,
            aliased_names=self.aliased_names,
            trap_armed=(
                False if deferred else self.trap_armed
            ),
            depth=self.depth + 1,
        )
        sub.parse()

    def deferred_expansions(self, literal):
        """Validate a PS literal's expansions as the
        prompt will expand them later, in unknown
        state."""
        before = self._snapshot()
        self.numeric_vars.clear()
        self.associative_vars.clear()
        try:
            self.expansions_in(literal)
        finally:
            self._restore(before)

    def arithmetic(self, text):
        assigned, element_assigned = _arithmetic(
            text, numeric=self.numeric_vars
        )
        self.numeric_vars.difference_update(element_assigned)
        self.numeric_vars.update(assigned)
        self.mutated_names |= assigned | element_assigned
        return assigned

    def note_value(self, name, literal):
        """Track whether arithmetic may read name's value.

        Only a literal numeric value proves the read:
        anything constructed, non-numeric, or carrying
        a bare name is expression text the evaluator
        would parse recursively at read time, however
        the named variable stands at assignment time.
        """
        if literal is not None and _NUMERIC_RE.fullmatch(
            literal
        ):
            self.numeric_vars.add(name)
        else:
            self.numeric_vars.discard(name)

    def check_subscript(self, text, name=None):
        """A subscript is an arithmetic position: reading
        a name there evaluates its value, an assignment
        there assigns. Only a name proven associative
        reads its subscript as a literal key instead,
        quoted or not, unless it carries an expansion,
        which is a value this check cannot read as a
        key; a whole single-quoted subscript is that
        literal key, and an arithmetic syntax error
        assigning nothing on an indexed array. Every
        other spelling -- double-quoted, mixed quoting,
        constructed -- goes through the one arithmetic
        classification, so a quoted assignment spelling
        refuses exactly as the unquoted one does."""
        if re.fullmatch(r"'[^']*'", text.strip()):
            return
        if name is not None and name in self.associative_vars:
            if any(char in text for char in "$`"):
                raise _Refuse("indirect assignment")
            return
        arithmetic = _subscript_arithmetic(text)
        if arithmetic is None or not _subscript_literal(
            arithmetic
        ):
            raise _Refuse("indirect assignment")
        self.arithmetic(arithmetic)

    # -- value positions ---------------------------------
    def value_word(self, token):
        for kind, inner in token.extra or ():
            if kind == "cmdsub":
                self.fragment_parse(inner)
            elif kind == "arith":
                self.arithmetic(inner)
            elif kind == "param":
                self.parameter(inner)
            elif kind in ("dquote", "brace", "extglob", "glob"):
                self.expansions_in(inner)

    def value_raw(self, raw):
        if not raw:
            return
        _, _, _, segments = _scan_word(raw, 0)
        for kind, inner in segments:
            if kind == "cmdsub":
                self.fragment_parse(inner)
            elif kind == "arith":
                self.arithmetic(inner)
            elif kind == "param":
                self.parameter(inner)
            elif kind in ("dquote", "brace", "extglob", "glob"):
                self.expansions_in(inner)

    def expansions_in(self, text):
        """Validate expansions embedded in quoted/pattern text."""
        index = 0
        while index < len(text):
            char = text[index]
            if char == "\\":
                index += 2
                continue
            if char == "'":
                end = text.find("'", index + 1)
                index = len(text) if end < 0 else end + 1
                continue
            if char == "`":
                end = _backtick_end(text, index)
                if end is None:
                    raise _Refuse("unterminated command substitution")
                inner = re.sub(
                    r"\\([`$\\])", r"\1", text[index + 1:end - 1]
                )
                self.fragment_parse(inner)
                index = end
                continue
            if char == "$" and index + 1 < len(text):
                following = text[index + 1]
                if following == "(":
                    end = _balanced(text, index + 1, "(", ")")
                    if end is None:
                        raise _Refuse(
                            "unterminated command substitution"
                        )
                    if text[index + 2:index + 3] == "(":
                        if text[end - 2:end] != "))":
                            raise _Refuse("unterminated arithmetic")
                        self.arithmetic(text[index + 3:end - 2])
                    else:
                        self.fragment_parse(text[index + 2:end - 1])
                    index = end
                    continue
                if following == "{":
                    end = _balanced(text, index + 1, "{", "}")
                    if end is None:
                        raise _Refuse(
                            "unterminated parameter expansion"
                        )
                    self.parameter(text[index + 2:end - 1])
                    index = end
                    continue
                if following == "[":
                    end = _balanced(text, index + 1, "[", "]")
                    if end is None:
                        raise _Refuse("unterminated arithmetic")
                    self.arithmetic(text[index + 2:end - 1])
                    index = end
                    continue
            index += 1

    def literal_text(self, raw):
        """Quote-removed literal text of a value, or None.

        A parameter default word undergoes quote removal,
        so ${x:='depends=evil'} assigns the unquoted
        text; shlex reads that spelling. An expansion in
        the raw word stays visible in the decoded text
        for the caller's own check.
        """
        try:
            parts = shlex.split(raw, comments=False)
        except ValueError:
            return None
        return " ".join(parts)

    def parameter(self, inner):
        """${name...}: reading passes; assigning metadata
        or a special variable, an append or element
        write to a deferred variable, or a constructed
        name refuses. A whole-value literal deferred
        assignment is modelled as elsewhere. Subscript
        and substring offset/length are arithmetic
        positions."""
        text = inner.strip()
        if text.startswith("!"):
            rest = text[1:]
            if re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*(\[[@*]\])?[@*]?", rest
            ):
                return
            raise _Refuse("indirect assignment")
        if text.startswith("#"):
            match = re.fullmatch(
                r"#([A-Za-z_][A-Za-z0-9_]*)(\[([^]]*)\])?"
                r"|#[@*#?$!-_0-9]",
                text,
            )
            if match is None:
                raise _Refuse("indirect assignment")
            if match.group(3) is not None and (
                match.group(3) not in ("@", "*")
            ):
                self.check_subscript(
                    match.group(3), match.group(1)
                )
            return
        match = _NAME_RE.match(text)
        if match is not None:
            name = match.group(0)
            rest = text[match.end():]
        elif text and text[0] in "@*#?$!-_0123456789":
            name = text[0]
            rest = text[1:]
            if name.isdigit():
                digits = re.match(r"[0-9]+", text)
                name = digits.group(0)
                rest = text[digits.end():]
        else:
            raise _Refuse("indirect assignment")
        subscript = None
        if rest.startswith("["):
            end = _balanced(rest, 0, "[", "]")
            if end is None:
                raise _Refuse("indirect assignment")
            subscript = rest[1:end - 1]
            if subscript not in ("@", "*"):
                self.check_subscript(subscript, name)
            rest = rest[end:]
        if not rest:
            return
        # The first = is the assignment operator:
        # ${depends==evil} assigns =evil when depends
        # is unset, it is not a comparison.
        assign = re.match(r"(:?\+=|:=|=)", rest)
        if assign is not None:
            if name in METADATA_KEYS:
                raise _Refuse(f"{name} assignment")
            raw_value = rest[assign.end():]
            append = "+=" in assign.group(1)
            if name in _DEFERRED_VARS:
                if append or subscript is not None:
                    raise _Refuse("trap")
                literal = self.literal_text(raw_value)
                if literal is None:
                    raise _Refuse("trap")
                if name in _DEFERRED_COMMAND_VARS:
                    if literal:
                        self.fragment_parse(
                            literal, deferred=True
                        )
                else:
                    self.deferred_expansions(literal)
                self.mutated_names.add(name)
                self._invalidate()
                return
            if _is_special(name):
                raise _Refuse("indirect assignment")
            self.expansions_in(raw_value)
            # A parameter assignment is conditional on
            # the prior value, so it proves no numeric
            # value for a later arithmetic read.
            self.numeric_vars.discard(name)
            self.mutated_names.add(name)
            return
        if re.match(r":\s*[-+0-9A-Za-z_(]", rest) and not (
            re.match(r":[-+=?]", rest)
        ):
            # Substring offset[:length]: arithmetic text,
            # evaluated with the variable values it names.
            segments = rest[1:].split(":")
            if len(segments) > 2:
                raise _Refuse("indirect assignment")
            for segment in segments:
                if "$" in segment or "`" in segment:
                    raise _Refuse("indirect assignment")
                if segment.strip():
                    self.arithmetic(segment)
            return
        self.expansions_in(rest)

    # -- assignments -------------------------------------
    def assignment_shape(self, token):
        """Assignment info for a word, or None.

        The name must be spelled plain at the word start;
        a constructed name is not an assignment shape and
        refuses in command/target position instead.
        """
        if token.kind != "WORD":
            return None
        match = _NAME_RE.match(token.raw)
        if match is None:
            return None
        name = match.group(0)
        rest = token.raw[match.end():]
        subscript = None
        if rest.startswith("["):
            end = _balanced(rest, 0, "[", "]")
            if end is None:
                return None
            subscript = rest[1:end - 1]
            rest = rest[end:]
        append = False
        if rest.startswith("+="):
            append = True
            value = rest[2:]
        elif rest.startswith("="):
            # depends==evil assigns =evil: the first =
            # is the delimiter, the rest is the value.
            value = rest[1:]
        else:
            return None
        return {
            "name": name, "subscript": subscript,
            "append": append, "value": value, "array": None,
        }

    def element_literal(self, token, name=None):
        """Literal value of one array element, or None.

        A [key]=value element's subscript is checked as
        the arithmetic position it is (a literal key
        for an associative array); the value's literal
        is what a deferred array would execute.
        """
        match = re.match(r"\[([^\]]*)\]\+?=", token.raw)
        if match is not None:
            self.check_subscript(match.group(1), name)
            return self.literal_raw(token.raw[match.end():])
        return token.literal

    def check_assignment(self, info, modelled=False, env=False,
                         prefix=False):
        """Validate one assignment's subscript and value.

        modelled: the plain whole-line metadata override,
        whose literal values the caller compares; its
        value is checked by assignment_values instead.
        env: an env prefix assignment, which sets the
        child's environment and writes no shell variable,
        so special-variable semantics do not apply.
        prefix: an assignment before a command word,
        which writes no lasting shell value, so it
        proves no numeric state. Every other write path
        -- scalar, array, append, element, declare
        family -- is judged here by the one
        special-variable classification: a deferred
        variable only as a whole-value literal, every
        other special write refused outright.
        """
        name = info["name"]
        if info["subscript"] is not None:
            self.check_subscript(info["subscript"], name)
        if modelled:
            return
        if env:
            if info["array"] is not None:
                for element in info["array"]:
                    self.array_element(element, name)
            else:
                self.value_raw(info["value"])
            return
        if name in _DEFERRED_VARS:
            if info["append"] or info["subscript"] is not None:
                raise _Refuse("trap")
            if info["array"] is not None:
                for element in info["array"]:
                    literal = self.element_literal(element, name)
                    if literal is None:
                        raise _Refuse("trap")
                    if name in _DEFERRED_COMMAND_VARS:
                        if literal:
                            self.fragment_parse(
                                literal, deferred=True
                            )
                    else:
                        self.deferred_expansions(literal)
                self.mutated_names.add(name)
                self._invalidate()
                return
            literal = info.get("literal_value")
            if literal is None:
                literal = self.literal_raw(info["value"])
            if literal is None:
                raise _Refuse("trap")
            if name in _DEFERRED_COMMAND_VARS:
                if literal:
                    self.fragment_parse(
                        literal, deferred=True
                    )
            else:
                self.deferred_expansions(literal)
            self.mutated_names.add(name)
            self._invalidate()
            return
        if _is_special(name):
            raise _Refuse("indirect assignment")
        if not prefix:
            self.mutated_names.add(name)
        if info["array"] is not None:
            for element in info["array"]:
                self.array_element(element, name)
            if not prefix:
                self.numeric_vars.discard(name)
            return
        if info.get("literal_value") is not None:
            if not prefix:
                if info["append"] or (
                    info["subscript"] is not None
                ):
                    self.numeric_vars.discard(name)
                else:
                    self.note_value(name, info["literal_value"])
            return
        self.value_raw(info["value"])
        if not prefix:
            if info["append"] or info["subscript"] is not None:
                self.numeric_vars.discard(name)
            else:
                self.note_value(
                    name, self.literal_raw(info["value"])
                )

    def literal_raw(self, raw):
        if not raw:
            return ""
        end, _, literal, _ = _scan_word(raw, 0)
        if end != len(raw):
            return None
        return literal

    def array_element(self, token, name=None):
        match = re.match(r"\[([^\]]*)\]\+?=", token.raw)
        if match is not None:
            self.check_subscript(match.group(1), name)
            self.value_raw(token.raw[match.end():])
            return
        self.value_word(token)

    def consume_array(self):
        """Array elements after an assignment word's '('."""
        if self.peek().extra is False:
            # Whitespace (or a comment/continuation)
            # between = and ( is a bash syntax error, not
            # an array assignment; recording the override
            # would bless a file makepkg cannot source.
            raise _Refuse("whitespace after = assignment")
        self.expect_op("(", "dynamic command")
        elements = []
        while True:
            while self.peek().kind == "NL":
                self.advance()
            if self.at_op(")"):
                self.advance()
                return elements
            if self.peek().kind != "WORD":
                if self.peek().kind == "EOF":
                    raise _Refuse("unterminated array")
                raise _Refuse("dynamic command")
            elements.append(self.advance())

    def target(self, value, purpose="write"):
        """A variable name a builtin writes, by literal value.

        value is a token or an already-literal string (an
        attached flag value); a constructed word there
        refuses. Metadata never passes. A special
        variable refuses every write purpose -- printf,
        read, for/select, mapfile, getopts, wait,
        descriptor, coproc and a bare declare name
        alike; unset writes nothing and passes. A
        callback name must be a non-builtin function.
        Numeric proof is recorded only for the exact
        target written: a scalar wait -p target proves
        numeric and replaces the name whole, so its
        associative state goes with it, while an
        element target proves nothing for the base
        name arithmetic reads (element 0) and keeps an
        associative array associative. An allocating
        descriptor proves numeric as the scalar write
        it is, keeping associative state like printf,
        read, for, getopts and parameter scalar writes
        do; a coproc name replaces its array whole and
        clears both states; every other write discards
        numeric proof and keeps associative state. A
        validate target (a descriptor close, which
        writes nothing) changes no state at all.
        """
        literal = value.literal if hasattr(value, "literal") \
            else value
        if literal is not None:
            match = _NAME_RE.match(literal)
            if match is not None:
                name = match.group(0)
                rest = literal[match.end():]
                subscript = None
                if rest.startswith("[") and rest.endswith("]"):
                    end = _balanced(rest, 0, "[", "]")
                    if end == len(rest):
                        subscript = rest[1:-1]
                        rest = ""
                if not rest:
                    if name in METADATA_KEYS:
                        raise _Refuse(f"{name} assignment")
                    if subscript is not None:
                        self.check_subscript(subscript, name)
                    if purpose == "callback":
                        if subscript is not None or (
                            name in _BUILTIN_WORDS
                            or _is_special(name)
                        ):
                            raise _Refuse("indirect assignment")
                        return name
                    if purpose == "unset":
                        self.numeric_vars.discard(name)
                        if subscript is None:
                            self.associative_vars.discard(name)
                        self.mutated_names.add(name)
                        return name
                    if _is_special(name):
                        raise _Refuse(
                            "trap"
                            if name in _DEFERRED_VARS
                            else "indirect assignment"
                        )
                    if purpose == "validate":
                        return name
                    if purpose == "replace":
                        if subscript is not None:
                            raise _Refuse(
                                "indirect assignment"
                            )
                        self.numeric_vars.discard(name)
                        self.associative_vars.discard(name)
                    elif purpose == "numeric":
                        if subscript is None:
                            self.numeric_vars.add(name)
                            self.associative_vars.discard(
                                name
                            )
                        else:
                            self.numeric_vars.discard(name)
                    elif purpose == "descriptor":
                        if subscript is not None:
                            raise _Refuse(
                                "indirect assignment"
                            )
                        self.numeric_vars.add(name)
                    else:
                        self.numeric_vars.discard(name)
                    self.mutated_names.add(name)
                    return name
        raise _Refuse("indirect assignment")

    # -- redirections ------------------------------------
    def redirection(self):
        token = self.advance()  # REDIR
        operator, descriptor = token.extra
        target = self.peek()
        if target.kind != "WORD":
            raise _Refuse("redirection")
        if descriptor is not None:
            if not _NAME_RE.fullmatch(descriptor):
                raise _Refuse("indirect assignment")
            # Only an allocating form writes the
            # descriptor number: opening a file or
            # herestring, or duplicating/moving a
            # literal descriptor with >&/<&. The close
            # form {fd}>&- reads the number stored in
            # fd and writes nothing, an ambiguous word
            # target allocates nothing, and a
            # constructed >&/<& target may be either,
            # so none of those proves a numeric value;
            # the state the name already carried stands
            # exactly as it was.
            allocating = operator not in (">&", "<&") or (
                target.literal is not None
                and re.fullmatch(
                    r"[0-9]+-?", target.literal
                ) is not None
            )
            self.target(
                descriptor,
                purpose=(
                    "descriptor" if allocating else "validate"
                ),
            )
        self.advance()
        if operator in ("<<", "<<-"):
            if target.literal is None or not _NAME_RE.fullmatch(
                target.literal
            ):
                raise _Refuse("indirect assignment")
            self._herestring = None
            return
        if operator == "<<<":
            # The last stdin redirection wins; a literal
            # herestring is what a read target receives.
            self._herestring = target.literal
        elif operator in ("<", "<>", "<&"):
            self._herestring = None
        self.value_word(target)

    def trailing_redirections(self):
        while self.peek().kind == "REDIR":
            self.redirection()

    def collect_args(self):
        """Argument words of a simple command, redirections
        interspersed consumed and validated."""
        args = []
        while True:
            token = self.peek()
            if token.kind == "REDIR":
                self.redirection()
                continue
            if token.kind == "WORD":
                args.append(self.advance())
                continue
            if token.kind == "OP" and token.raw in ("{", "}", "[[", "]]"):
                args.append(_Token(
                    "WORD", token.raw, True, token.raw, []
                ))
                self.advance()
                continue
            return args

    # -- statement sequence ------------------------------
    def sequence(self, stop, outer=False):
        while True:
            separator = "start"
            while self.peek().kind == "NL" or self.at_op(
                ";", "&"
            ):
                if self.peek().kind == "NL":
                    separator = "nl"
                elif separator == "start":
                    separator = "semi"
                self.advance()
            token = self.peek()
            if token.kind == "EOF" or (
                token.kind == "OP" and token.raw in stop
            ) or (
                token.kind == "WORD" and token.plain
                and token.literal in stop
            ):
                return
            before = self._snapshot()
            info = self.statement()
            if self.at_op("&"):
                # A background statement runs in a
                # subshell: it writes nothing here, and
                # a plain metadata assignment there is
                # never the direct override shape.
                plain_bg = info.get("plain") if info else None
                if plain_bg is not None and (
                    plain_bg["name"] in METADATA_KEYS
                ):
                    raise _Refuse(
                        f"{plain_bg['name']} assignment"
                    )
                self._restore(before)
                if info is not None:
                    info["compound"] = True
            following = self.peek()
            if (
                following.kind == "OP"
                and following.raw in ("(", "((", "{", "[[")
            ) or (
                following.kind == "WORD"
                and not (
                    following.plain
                    and following.literal in stop
                )
            ):
                # A compound or word directly after a
                # statement with no separator is a bash
                # syntax error (echo hi ('foo'), { :; }
                # echo); a simple command would have
                # consumed a following word as an argument,
                # so one standing here follows a compound.
                raise _Refuse("missing separator")
            if following.kind == "NL":
                after = "nl"
            elif following.kind == "EOF":
                after = "eof"
            else:
                after = "semi"
            plain = info.get("plain") if info else None
            if plain is not None and plain["name"] in METADATA_KEYS:
                key = plain["name"]
                if (
                    outer and self.direct and not info.get("compound")
                    and separator == "nl" and after in ("nl", "eof")
                    and plain["subscript"] is None
                    and not plain["append"]
                    and key in OVERRIDABLE_KEYS
                ):
                    if plain["array"] is not None:
                        raw = "(" + " ".join(
                            element.raw
                            for element in plain["array"]
                        ) + ")"
                    else:
                        raw = plain["value"]
                    self.overrides[key] = assignment_values(
                        key, raw, f"{self.function}()"
                    )
                else:
                    raise _Refuse(f"{key} assignment")

    def _time_negation(self):
        """Consume !/time prefixes; True when any stood."""
        prefixed = False
        while True:
            if self.at_word("!"):
                self.advance()
                prefixed = True
                continue
            if self.at_word("time"):
                following = self.peek(1)
                if following.kind not in ("NL", "EOF") and not (
                    following.kind == "OP"
                    and following.raw
                    in _SEPARATOR_OPS | {")", "}"}
                ):
                    self.advance()
                    prefixed = True
                    if self.at_word("-p"):
                        self.advance()
                    continue
            return prefixed

    def statement(self):
        # One statement: a command, a pipeline, or a
        # short-circuit chain of those. Tracked state
        # survives only a single straight-line command
        # or a pipeline alone (every element a
        # subshell, the prior state restored whole).
        # A chain, a negation or a time prefix
        # invalidates it whole at the statement end:
        # an intermediate element may have run while
        # the renumericizing one was skipped, and no
        # join of those paths is modelled. Inside the
        # chain each element still reads the state the
        # elements before it left, an armed trap
        # clearing it before each element it precedes.
        prefixed = self._time_negation()
        before = self._snapshot()
        unit_before = before
        info = self.command()
        infos = [info]
        chained = False
        pipelined = False
        while self.at_op("|", "|&", "&&", "||"):
            operator = self.advance().raw
            while self.peek().kind == "NL":
                self.advance()
            if self._time_negation():
                prefixed = True
            if operator in ("|", "|&"):
                # A pipeline element runs in a subshell:
                # the next element starts from the state
                # before the pipeline unit, never from a
                # sibling element's mutations.
                self._restore(unit_before)
                pipelined = True
            else:
                chained = True
                if pipelined:
                    # The pipeline unit is done; its
                    # elements wrote nothing here, so the
                    # next element sees the unit's entry
                    # state.
                    self._restore(unit_before)
                    pipelined = False
                if self.trap_armed:
                    self._invalidate()
                unit_before = self._snapshot()
            infos.append(self.command())
        if pipelined and not chained and not prefixed:
            self._restore(before)
        elif chained or pipelined or prefixed:
            self._union_may_exist([before])
            self._invalidate()
        if self.trap_armed:
            self._invalidate()
        if prefixed or chained or pipelined:
            for component in infos:
                plain = component.get("plain") if component else None
                if plain is not None and (
                    plain["name"] in METADATA_KEYS
                ):
                    raise _Refuse(f"{plain['name']} assignment")
            if info is not None:
                info["compound"] = True
        return info

    def command(self):
        token = self.peek()
        if token.kind == "OP":
            if token.raw == "{":
                self.advance()
                self.sequence(stop={"}", "EOF"})
                self.expect_op("}", "unterminated brace")
                self._invalidate()
                self.trailing_redirections()
                return {}
            if token.raw == "(":
                self.advance()
                before = self._snapshot()
                self.sequence(stop={")", "EOF"})
                self.expect_op(")", "unterminated subshell")
                self._restore(before)
                self.trailing_redirections()
                return {}
            if token.raw == "((":
                self.arithmetic_command()
                self.trailing_redirections()
                return {}
            if token.raw == "[[":
                self.conditional()
                self.trailing_redirections()
                return {}
            raise _Refuse("dynamic command")
        if token.kind == "WORD" and token.plain:
            word = token.literal
            if word in ("if", "while", "until"):
                return self.conditional_command(word)
            if word in ("for", "select"):
                return self.loop_command(word)
            if word == "case":
                return self.case_command()
            if word == "function":
                return self.function_definition(keyword=True)
            if word == "coproc":
                return self.coproc_command()
            if word in (
                "then", "do", "else", "elif", "fi", "done",
                "esac", "in",
            ):
                raise _Refuse(word)
            following = self.peek(1)
            if (
                following.kind == "OP" and following.raw == "("
                and self.peek(2).kind == "OP"
                and self.peek(2).raw == ")"
                and re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_-]*", word or ""
                )
            ):
                # A name carrying '=' is an empty-array
                # assignment (depends=()), never a function
                # definition; it reaches simple() and the
                # adjacency refusal there.
                return self.function_definition(keyword=False)
        return self.simple()

    def arithmetic_command(self):
        self.expect_op("((", "arithmetic")
        parts = []
        depth = 0
        while True:
            token = self.peek()
            if token.kind == "EOF":
                raise _Refuse("unterminated arithmetic")
            if token.kind == "OP" and token.raw == "))" and depth <= 1:
                self.advance()
                break
            if token.kind == "OP" and token.raw == "(":
                depth += 1
            elif token.kind == "OP" and token.raw == ")":
                depth -= 1
            elif token.kind == "OP" and token.raw == "))":
                depth -= 2
            parts.append(token.raw)
            self.advance()
        self.arithmetic(" ".join(parts))

    def conditional(self):
        self.expect_op("[[", "conditional")
        words = []
        while True:
            token = self.peek()
            if token.kind == "EOF":
                raise _Refuse("unterminated conditional")
            if token.kind == "OP" and token.raw == "]]":
                self.advance()
                break
            if token.kind == "WORD":
                self.value_word(token)
                words.append(token)
            self.advance()
        # [[ a -eq b ]] evaluates both operands as
        # arithmetic, variable values included; a
        # constructed operand is expression text there.
        for position, token in enumerate(words):
            if token.literal in (
                "-eq", "-ne", "-lt", "-le", "-gt", "-ge",
            ):
                for neighbour in (position - 1, position + 1):
                    if 0 <= neighbour < len(words):
                        operand = words[neighbour]
                        if operand.literal is None:
                            raise _Refuse(
                                "indirect assignment"
                            )
                        self.arithmetic(operand.literal)

    def conditional_command(self, word):
        self.advance()  # if/while/until
        if word == "if":
            # A branch reads the state its condition
            # left; an elif condition and the else branch
            # read the state the conditions before them
            # left, the untaken branches excluded. The
            # compound exit invalidates whole: which
            # branch ran is not modelled, and an
            # intermediate condition path is exactly the
            # path a join would have to enumerate.
            ends = []
            self.sequence(stop={"then", "EOF"})
            if not self.at_word("then"):
                raise _Refuse("if")
            self.advance()
            condition_end = self._snapshot()
            ends.append(condition_end)
            self.sequence(stop={"elif", "else", "fi", "EOF"})
            ends.append(self._snapshot())
            while self.at_word("elif"):
                self._restore(condition_end)
                self.advance()
                self.sequence(stop={"then", "EOF"})
                if not self.at_word("then"):
                    raise _Refuse("if")
                self.advance()
                condition_end = self._snapshot()
                ends.append(condition_end)
                self.sequence(
                    stop={"elif", "else", "fi", "EOF"}
                )
                ends.append(self._snapshot())
            if self.at_word("else"):
                self._restore(condition_end)
                self.advance()
                self.sequence(stop={"fi", "EOF"})
                ends.append(self._snapshot())
            if not self.at_word("fi"):
                raise _Refuse("if")
            self.advance()
            self._union_may_exist(ends)
            self._invalidate()
        else:
            before = self._snapshot()
            start = self.pos
            for _ in range(2):
                self.pos = start
                self.sequence(stop={"do", "EOF"})
                if not self.at_word("do"):
                    raise _Refuse(word)
                self.advance()
                self.sequence(stop={"done", "EOF"})
                if not self.at_word("done"):
                    raise _Refuse(word)
                self.advance()
                end = self._snapshot()
                # A second iteration evaluates the
                # condition in the state the body left:
                # reparse from the joined entry state.
                self._join(before, [end])
            self._union_may_exist([before, end])
            self._invalidate()
        self.trailing_redirections()
        return {}

    def loop_command(self, word):
        before = self._snapshot()
        start = self.pos
        for _ in range(2):
            self.pos = start
            self._loop_once(word)
            end = self._snapshot()
            # A second iteration runs the body in the
            # state the first left: reparse from the
            # joined entry state.
            self._join(before, [end])
        self._union_may_exist([before, end])
        self._invalidate()
        self.trailing_redirections()
        return {}

    def _loop_once(self, word):
        self.advance()  # for/select
        header_segments = None
        if word == "for" and self.at_op("(("):
            # for ((init; cond; step)): arithmetic segments.
            self.advance()
            parts = []
            depth = 0
            while True:
                token = self.peek()
                if token.kind == "EOF":
                    raise _Refuse("unterminated arithmetic")
                if token.kind == "OP" and token.raw == "))" and (
                    depth <= 1
                ):
                    self.advance()
                    break
                if token.kind == "OP" and token.raw == "(":
                    depth += 1
                elif token.kind == "OP" and token.raw == ")":
                    depth -= 1
                elif token.kind == "OP" and token.raw == "))":
                    depth -= 2
                parts.append(token.raw)
                self.advance()
            header_segments = " ".join(parts).split(";")
            for segment in header_segments:
                if segment.strip():
                    self.arithmetic(segment)
        else:
            token = self.peek()
            if token.kind != "WORD" or not token.plain:
                raise _Refuse("indirect assignment")
            self.advance()
            self.target(token)
            if word == "select":
                self.numeric_vars.discard("REPLY")
                self.mutated_names.add("REPLY")
            while self.peek().kind == "NL":
                self.advance()
            if self.at_word("in"):
                self.advance()
                while True:
                    token = self.peek()
                    if token.kind == "REDIR":
                        self.redirection()
                        continue
                    if token.kind == "WORD" and not (
                        token.plain and token.literal == "do"
                    ):
                        self.value_word(token)
                        self.advance()
                        continue
                    break
        while self.peek().kind == "NL" or self.at_op(";"):
            self.advance()
        if not self.at_word("do"):
            raise _Refuse(word)
        self.advance()
        reread = set()
        if header_segments is not None and (
            len(header_segments) > 1
        ):
            reread = set(_NAME_RE.findall(
                " ".join(header_segments[1:])
            ))
            # The header itself wrote these names; only
            # a body write counts against the re-read.
            self.mutated_names -= reread
        mutated_before = set(self.mutated_names)
        mutated_all_before = self.mutated_all
        self.sequence(stop={"done", "EOF"})
        if not self.at_word("done"):
            raise _Refuse(word)
        self.advance()
        if header_segments is not None and (
            len(header_segments) > 1
        ):
            # The condition and step re-read their names
            # after the body: a name the body wrote and
            # did not prove numeric again, an unmodelled
            # in-shell execution in the body, or an armed
            # trap makes that read an expression read.
            written = self.mutated_names - mutated_before
            if reread and self.trap_armed:
                raise _Refuse("indirect assignment")
            if any(
                name not in self.numeric_vars and (
                    name in written or (
                        self.mutated_all
                        and not mutated_all_before
                    )
                )
                for name in reread
            ):
                raise _Refuse("indirect assignment")

    def case_command(self):
        self.advance()  # case
        token = self.peek()
        if token.kind != "WORD":
            raise _Refuse("case")
        self.value_word(token)
        self.advance()
        while self.peek().kind == "NL":
            self.advance()
        if self.at_word("in"):
            self.advance()
        before = self._snapshot()
        ends = []
        entry = before
        while True:
            while self.peek().kind == "NL" or self.at_op(";"):
                self.advance()
            if self.at_word("esac"):
                self.advance()
                break
            if self.peek().kind == "EOF":
                raise _Refuse("unterminated case")
            self._restore(entry)
            if self.at_op("("):
                self.advance()
            # Pattern list: value words and | up to the ).
            while True:
                token = self.peek()
                if token.kind == "OP" and token.raw == ")":
                    self.advance()
                    break
                if token.kind == "EOF":
                    raise _Refuse("unterminated case")
                if token.kind == "WORD":
                    self.value_word(token)
                self.advance()
            self.sequence(stop={";;", ";&", ";;&", "esac", "EOF"})
            ends.append(self._snapshot())
            if self.at_op(";&", ";;&"):
                # Fallthrough runs the next arm after
                # this one: its mutations carry, joined
                # conservatively with the entry state.
                self.advance()
                self._join(before, [ends[-1]])
                entry = self._snapshot()
            elif self.at_op(";;"):
                self.advance()
                entry = before
            else:
                entry = before
        self._union_may_exist([before] + ends)
        self._invalidate()
        self.trailing_redirections()
        return {}

    def function_definition(self, keyword):
        if keyword:
            self.advance()  # function
            token = self.peek()
            if token.kind != "WORD" or not token.plain or not (
                re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_-]*", token.literal or ""
                )
            ):
                raise _Refuse("dynamic command")
            name = token.literal
            self.advance()
            if self.at_op("("):
                self.advance()
                self.expect_op(")", "dynamic command")
        else:
            name = self.peek().literal
            self.advance()  # name
            self.advance()  # (
            self.advance()  # )
        while self.peek().kind == "NL":
            self.advance()
        # A definition does not run its body: parse it
        # in unknown state (metadata assigned inside a
        # nested definition is never the direct override
        # shape) and discard its mutations on exit. The
        # defined name itself may exist afterwards, a
        # recursive call inside the body is a call, and
        # the definition invalidates tracked state.
        before = self._snapshot()
        self.defined_functions.add(name)
        self.numeric_vars.clear()
        self.associative_vars.clear()
        info = self.command()
        defined = set(self.defined_functions)
        aliased = set(self.aliased_names)
        plain = info.get("plain") if info else None
        if plain is not None and plain["name"] in METADATA_KEYS:
            raise _Refuse(f"{plain['name']} assignment")
        self._restore(before)
        self.defined_functions = defined | {name}
        self.aliased_names = aliased
        self._invalidate()
        # Definition redirections apply at call time,
        # not now: a descriptor name there proves no
        # numeric value in this shell yet.
        numeric = set(self.numeric_vars)
        self.trailing_redirections()
        self.numeric_vars = numeric
        return {}

    def coproc_command(self):
        self.advance()  # coproc
        token = self.peek()
        following = self.peek(1)
        if token.kind == "WORD" and following.kind == "OP" and (
            following.raw in ("{", "(")
        ):
            # coproc NAME { ...; }: NAME is written by
            # bash, with NAME_PID beside it. A simple
            # command after coproc is the command itself,
            # modelled as one, builtin spellings included.
            if not token.plain:
                raise _Refuse("indirect assignment")
            name = self.target(token, purpose="replace")
            # NAME_PID is an ordinary scalar write beside
            # it: numeric proof goes, associative state
            # (element 0) stands.
            self.numeric_vars.discard(name + "_PID")
            self.mutated_names.add(name + "_PID")
            self.advance()
            before = self._snapshot()
            info = self.command()
            plain = info.get("plain") if info else None
            if plain is not None and plain["name"] in METADATA_KEYS:
                raise _Refuse(f"{plain['name']} assignment")
            self._restore(before)
            return {}
        # An unnamed coproc writes COPROC (an indexed
        # array replacing any associative one whole)
        # and COPROC_PID (a scalar write beside it),
        # compound and simple-command spellings alike.
        self.target("COPROC", purpose="replace")
        self.numeric_vars.discard("COPROC_PID")
        self.mutated_names.add("COPROC_PID")
        if token.kind == "OP" and token.raw in ("{", "("):
            before = self._snapshot()
            self.command()
            self._restore(before)
            return {}
        before = self._snapshot()
        info = self.simple()
        plain = info.get("plain") if info else None
        if plain is not None and plain["name"] in METADATA_KEYS:
            raise _Refuse(f"{plain['name']} assignment")
        self._restore(before)
        return {}

    # -- simple commands ---------------------------------
    def simple(self):
        self._herestring = None
        assignments = []
        redirections = 0
        while True:
            token = self.peek()
            if token.kind == "REDIR":
                self.redirection()
                redirections += 1
                continue
            info = self.assignment_shape(token)
            if info is None:
                break
            self.advance()
            if info["value"] == "" and self.at_op("("):
                info["array"] = self.consume_array()
            assignments.append(info)
        token = self.peek()
        if token.kind != "WORD":
            # Plain assignment(s) or redirections only. A
            # single plain assignment is returned for the
            # sequence to model or refuse; metadata in any
            # other assignment shape refuses here.
            for info in assignments:
                modelled = (
                    len(assignments) == 1 and redirections == 0
                    and info["name"] in METADATA_KEYS
                )
                self.check_assignment(info, modelled=modelled)
                if info["name"] in METADATA_KEYS and not modelled:
                    raise _Refuse(f"{info['name']} assignment")
            if len(assignments) == 1 and redirections == 0:
                return {"plain": assignments[0]}
            return {}
        for info in assignments:
            self.check_assignment(info, prefix=True)
            if info["name"] in METADATA_KEYS:
                raise _Refuse(f"{info['name']} assignment")
        if token.literal is None or not token.literal or any(
            char.isspace() or ord(char) < 32
            for char in token.literal
        ):
            raise _Refuse("dynamic command")
        name = token.literal
        self.advance()
        if name in _DYNAMIC_WORDS:
            raise _Refuse(name)
        if name in _UNMODELLED_WORDS:
            raise _Refuse(name)
        if name in ("set", "shopt"):
            # Shell options change the semantics this
            # model reads whole; no corpus recipe needs
            # them, so the class refuses by name.
            raise _Refuse(name)
        if name in _DECLARE_WORDS:
            self.declare_command(name)
        elif name == "printf":
            self.printf_command()
        elif name in ("read", "mapfile", "readarray"):
            self.read_command(name)
        elif name == "wait":
            self.wait_command()
        elif name == "unset":
            self.unset_command()
        elif name == "getopts":
            self.getopts_command()
        elif name == "let":
            self.let_command()
        elif name in ("alias", "unalias"):
            self.alias_command(name)
        elif name == "trap":
            self.trap_command()
        elif name == "bind":
            self.bind_command()
        elif name == "fc":
            self.fc_command()
        elif name == "hash":
            self.hash_command()
        elif name in ("command", "builtin", "exec", "env"):
            self.prefix_command(name)
        else:
            for arg in self.collect_args():
                self.value_word(arg)
            # Generic builtins that still write a variable
            # arithmetic must not then read.
            for written in {
                "cd": ("PWD", "OLDPWD"),
                "pushd": ("DIRSTACK",),
                "popd": ("DIRSTACK",),
            }.get(name, ()):
                self.numeric_vars.discard(written)
                self.mutated_names.add(written)
        if name in self.defined_functions or (
            name in self.aliased_names
        ):
            # A function defined at top level or in this
            # body, or an alias defined in this body,
            # runs here when called and may assign any
            # variable or set a trap; its text was judged
            # at definition, but no tracked state
            # survives the call modelled.
            self._invalidate()
            self.trap_armed = True
            self.mutated_all = True
        return {}

    def flag_args(self, args, value_flags, allowed, what,
                  strict=True):
        """(positional, {flag: [literal values]}, flags).

        A flag word is classified by its literal value,
        quoted or not: '-v' is -v. A constructed word in
        flag position refuses (strict), except a plain
        flag cluster carrying a constructed attached
        value (read -p$prompt), whose value expansions
        are validated as a value position. A value flag
        takes the rest of its cluster or the next
        argument; the recorded value is its literal, or
        None when constructed, for the caller to judge
        as target, callback or deferred text.
        """
        positional = []
        values = {}
        flags = set()
        index = 0
        flags_done = False
        while index < len(args):
            arg = args[index]
            index += 1
            if flags_done:
                if arg.literal is None:
                    self.value_word(arg)
                positional.append(arg)
                continue
            literal = arg.literal
            if literal is None:
                match = re.match(
                    r"([-+])([A-Za-z]+)([\s\S]+)", arg.raw
                ) if strict else None
                if match is not None and any(
                    flag in value_flags for flag in match.group(2)
                ):
                    sign, cluster, rest = match.groups()
                    for position, flag in enumerate(cluster):
                        if flag not in allowed:
                            raise _Refuse(what)
                        flags.add(sign + flag)
                        if flag in value_flags:
                            attached = (
                                cluster[position + 1:] + rest
                            )
                            self.value_raw(attached)
                            values.setdefault(flag, []).append(
                                self.literal_raw(attached)
                            )
                            break
                    continue
                if strict and arg.raw[:1] in ("-", "+") and (
                    len(arg.raw) > 1
                ):
                    raise _Refuse(what)
                if strict and index < len(args) and (
                    args[index].literal is not None
                    and re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?",
                        args[index].literal,
                    )
                ):
                    # A constructed word that could spell a
                    # value flag, with a target-shaped word
                    # behind it, is an unmodelled flag; a
                    # lone constructed operand (wait $!)
                    # is a value position.
                    raise _Refuse(what)
                self.value_word(arg)
                positional.append(arg)
                continue
            if literal == "--":
                flags_done = True
                continue
            if not literal.startswith(("-", "+")) or (
                literal in ("-", "+")
            ):
                positional.append(arg)
                continue
            match = re.match(r"([-+])([A-Za-z]+)([\s\S]*)", literal)
            if match is None:
                raise _Refuse(what)
            sign, cluster, rest = match.groups()
            for position, flag in enumerate(cluster):
                if flag not in allowed:
                    raise _Refuse(what)
                flags.add(sign + flag)
                if flag in value_flags:
                    attached = cluster[position + 1:] + rest
                    if attached:
                        values.setdefault(flag, []).append(
                            attached
                        )
                    elif index < len(args):
                        values.setdefault(flag, []).append(
                            args[index].literal
                        )
                        self.value_word(args[index])
                        index += 1
                    else:
                        values.setdefault(flag, []).append("")
                    break
            else:
                if rest:
                    raise _Refuse(what)
        return positional, values, flags

    def declare_command(self, name):
        # Arguments token by token: an array assignment
        # value is parenthesised elements, not commands.
        args = []
        while True:
            token = self.peek()
            if token.kind == "REDIR":
                self.redirection()
                continue
            if token.kind != "WORD":
                break
            self.advance()
            info = self.assignment_shape(token)
            if (
                info is not None and info["value"] == ""
                and self.at_op("(")
            ):
                info["array"] = self.consume_array()
            args.append((token, info))
        associative = False
        indexed = False
        global_flag = False
        flags_done = False
        for token, info in args:
            if info is None and not flags_done and (
                token.literal is not None
                and token.literal.startswith(("-", "+"))
                and token.literal not in ("-", "+")
            ):
                if token.literal == "--":
                    flags_done = True
                    continue
                match = re.fullmatch(
                    r"([-+])([A-Za-z]+)", token.literal
                )
                if match is None:
                    raise _Refuse("indirect assignment")
                sign, cluster = match.groups()
                if sign == "+":
                    # Attribute removal is not modelled:
                    # declare +x and every other + cluster
                    # refuse whole.
                    raise _Refuse("indirect assignment")
                for flag in cluster:
                    if flag in "lucin":
                        # Case, integer and nameref
                        # attributes transform or evaluate
                        # every later assignment; the whole
                        # class refuses by name.
                        raise _Refuse("indirect assignment")
                    if flag not in "aAfgprtx":
                        raise _Refuse("indirect assignment")
                    if flag == "A":
                        associative = True
                        indexed = False
                    elif flag == "a":
                        indexed = True
                        associative = False
                    elif flag == "g":
                        global_flag = True
                continue
            if info is not None:
                if info["name"] in METADATA_KEYS:
                    raise _Refuse(f"{info['name']} assignment")
                if associative:
                    self.associative_vars.add(info["name"])
                elif indexed or (
                    name in ("declare", "local", "typeset")
                    and not global_flag
                ):
                    # A local declaration shadows any
                    # associative global of the name: its
                    # subscript is arithmetic again.
                    self.associative_vars.discard(info["name"])
                self.check_assignment(info)
                continue
            # A bare or quoted assignment argument:
            # declare 'x=evil' assigns, declare "$x=evil"
            # constructs the name. Only a literal
            # name=value spelling is modelled, judged by
            # the same assignment classification.
            literal = token.literal
            match = None
            if literal is not None:
                match = re.match(
                    r"([A-Za-z_][A-Za-z0-9_]*)"
                    r"(\[[^\]]*\])?(\+?)=",
                    literal,
                )
            if match is not None:
                var = match.group(1)
                if var in METADATA_KEYS:
                    raise _Refuse(f"{var} assignment")
                if associative:
                    self.associative_vars.add(var)
                elif indexed or (
                    name in ("declare", "local", "typeset")
                    and not global_flag
                ):
                    self.associative_vars.discard(var)
                self.check_assignment({
                    "name": var,
                    "subscript": (
                        match.group(2)[1:-1]
                        if match.group(2) else None
                    ),
                    "append": match.group(3) == "+",
                    "value": "",
                    "literal_value": literal[match.end():],
                    "array": None,
                })
                continue
            bare = token.literal
            bare_name = None
            if bare is not None:
                bare_match = _NAME_RE.match(bare)
                if bare_match is not None:
                    bare_name = bare_match.group(0)
            if bare_name is not None:
                if associative:
                    self.associative_vars.add(bare_name)
                elif indexed or (
                    name in ("declare", "local", "typeset")
                    and not global_flag
                ):
                    self.associative_vars.discard(bare_name)
            self.target(token, purpose="declare")

    def printf_command(self):
        args = self.collect_args()
        targets = []
        format_arg = None
        index = 0
        while index < len(args):
            arg = args[index]
            index += 1
            if arg.literal == "--":
                break
            if arg.literal is not None and (
                arg.literal.startswith("-")
                and arg.literal != "-"
            ):
                match = re.match(
                    r"-([A-Za-z]+)([\s\S]*)", arg.literal
                )
                if match is None or match.group(1)[0] != "v":
                    raise _Refuse("indirect assignment")
                cluster, rest = match.groups()
                target_value = cluster[1:] + rest
                if not target_value:
                    if index >= len(args):
                        raise _Refuse("indirect assignment")
                    target_value = args[index].literal
                    index += 1
                target_name = None
                if target_value is not None:
                    name_match = _NAME_RE.match(target_value)
                    if name_match is not None:
                        target_name = name_match.group(0)
                if target_name in _DEFERRED_COMMAND_VARS:
                    # Only a whole-value literal format
                    # with no conversion and no further
                    # argument is modelled deferred text;
                    # an element target refuses outright.
                    if target_value != target_name or (
                        index >= len(args)
                        or args[index].literal is None
                        or "%" in args[index].literal
                        or index + 1 != len(args)
                    ):
                        raise _Refuse("trap")
                    literal = args[index].literal
                    index += 1
                    if literal:
                        self.fragment_parse(
                            literal, deferred=True
                        )
                    self.mutated_names.add(target_name)
                    self._invalidate()
                    return
                targets.append(
                    (self.target(target_value), target_value)
                )
                continue
            if arg.literal is None and (
                arg.raw.startswith("-") and arg.raw != "-"
            ):
                raise _Refuse("indirect assignment")
            if arg.literal is None and index + 1 < len(args) and (
                args[index].literal is not None
                and re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?",
                    args[index].literal,
                )
            ):
                # A constructed word where -v or the
                # format stands, with a target-shaped
                # word behind it, is an unmodelled flag.
                raise _Refuse("indirect assignment")
            self.value_word(arg)
            format_arg = arg
            break
        rest = args[index:]
        for arg in rest:
            self.value_word(arg)
        # A literal numeric format, or one numeric
        # conversion of a literal numeric argument,
        # assigns a literal numeric value in straight
        # line: arithmetic may read the target after.
        if len(targets) == 1 and format_arg is not None:
            target_name, target_value = targets[0]
            if target_value == target_name and (
                format_arg.literal is not None
            ):
                if not rest and _NUMERIC_RE.fullmatch(
                    format_arg.literal
                ):
                    self.numeric_vars.add(target_name)
                elif format_arg.literal in (
                    "%d", "%i", "%s",
                ) and len(rest) == 1 and (
                    rest[0].literal is not None
                    and _NUMERIC_RE.fullmatch(rest[0].literal)
                ):
                    self.numeric_vars.add(target_name)

    def read_command(self, name):
        args = self.collect_args()
        if name == "read":
            value_flags = "aiNdnptu"
            allowed = "aeiNdnprstu"
        else:
            value_flags = "CcdnOsu"
            allowed = "CcdnOstu"
        positional, values, flags = self.flag_args(
            args, value_flags, set(allowed), "indirect assignment"
        )
        targets = [self.target(target) for target in positional]
        for target in values.get("a", []):
            self.target(target)
        for callback in values.get("C", []):
            # The callback runs per quantum with the
            # index and line as arguments, in this shell,
            # whether it is a top-level helper, a nested
            # definition or a name this file does not
            # define: no tracked state survives it.
            self.target(callback, purpose="callback")
            self._invalidate()
            self.trap_armed = True
            self.mutated_all = True
        if name == "read" and not positional and (
            "a" not in values
        ):
            self.numeric_vars.discard("REPLY")
            self.mutated_names.add("REPLY")
        if name != "read" and not positional:
            self.numeric_vars.discard("MAPFILE")
            self.mutated_names.add("MAPFILE")
        # A literal numeric herestring assigns a literal
        # numeric value in straight line, one word per
        # target (REPLY when no target stands): the
        # arithmetic read after it is proven for the
        # exact scalar target written. An element
        # target proves nothing for the base name
        # arithmetic reads (element 0), however numeric
        # its word is. Any flag that reshapes the
        # input (read -u included) voids the proof.
        if name == "read" and "a" not in values and (
            flags <= {"-r", "-s", "-e"}
            and self._herestring is not None
        ):
            words = self._herestring.split()
            if targets:
                scalar = [
                    target_name
                    if (
                        target_token.literal is not None
                        and _NAME_RE.fullmatch(
                            target_token.literal
                        )
                    )
                    else None
                    for target_name, target_token in zip(
                        targets, positional
                    )
                ]
            else:
                scalar = ["REPLY"]
            if len(words) == len(scalar):
                self.numeric_vars.update(
                    target_name
                    for target_name, word in zip(scalar, words)
                    if target_name is not None
                    and _NUMERIC_RE.fullmatch(word)
                )

    def wait_command(self):
        args = self.collect_args()
        positional, values, _ = self.flag_args(
            args, "p", set("fnp"), "indirect assignment"
        )
        for target in values.get("p", []):
            self.target(target, purpose="numeric")
        for arg in positional:
            self.value_word(arg)

    def unset_command(self):
        args = self.collect_args()
        positional, _, _ = self.flag_args(
            args, "", set("fvn"), "indirect assignment"
        )
        for target in positional:
            self.target(target, purpose="unset")

    def getopts_command(self):
        args = self.collect_args()
        if not args:
            return
        self.value_word(args[0])
        if len(args) > 1:
            self.target(args[1])
        for arg in args[2:]:
            self.value_word(arg)
        self.numeric_vars.discard("OPTARG")
        self.mutated_names.add("OPTARG")

    def let_command(self):
        for arg in self.collect_args():
            if arg.literal is None:
                raise _Refuse("indirect assignment")
            self.arithmetic(arg.literal)

    def alias_command(self, name):
        args = self.collect_args()
        positional, _, _ = self.flag_args(
            args, "", set("p" if name == "alias" else "a"), name
        )
        for arg in positional:
            if arg.literal is None:
                raise _Refuse(name)
            if name == "unalias":
                if not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_-]*", arg.literal
                ):
                    raise _Refuse(name)
                continue
            match = re.match(
                r"([A-Za-z_][A-Za-z0-9_-]*)=", arg.literal
            )
            if match is None:
                if not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_-]*", arg.literal
                ):
                    raise _Refuse(name)
                continue
            # The alias value runs later in this shell:
            # literal text parsed as a command line.
            literal = arg.literal[match.end():]
            if literal:
                self.fragment_parse(literal, deferred=True)
            self.aliased_names.add(match.group(1))
        self._invalidate()

    def trap_command(self):
        args = self.collect_args()
        index = 0
        printing = False
        while index < len(args):
            arg = args[index]
            if arg.literal == "--":
                index += 1
                break
            if arg.literal is None or not (
                arg.literal.startswith("-")
                and arg.literal != "-"
            ):
                break
            if not re.fullmatch(r"-[A-Za-z]+", arg.literal) or (
                any(flag not in "pl" for flag in arg.literal[1:])
            ):
                raise _Refuse("trap")
            printing = True
            index += 1
        if printing or index >= len(args):
            for arg in args[index:]:
                self.value_word(arg)
            return
        action = args[index]
        index += 1
        if action.literal not in ("-", ""):
            if action.literal is None:
                raise _Refuse("trap")
            # The trap text is validated as the command
            # line it will run, in unknown state; once
            # set it may run between any two statements,
            # so it arms and invalidates whole.
            self.fragment_parse(action.literal, deferred=True)
            self.trap_armed = True
            self.mutated_all = True
        for arg in args[index:]:
            self.value_word(arg)
        self._invalidate()

    def bind_command(self):
        args = self.collect_args()
        positional, values, flags = self.flag_args(
            args, "mfqurxX", set("mfqurpPlvSsXxV"), "bind"
        )
        if "-f" in flags:
            # A key-binding file is deferred text this
            # check cannot read.
            raise _Refuse("bind")
        for arg in positional:
            if arg.literal is None:
                raise _Refuse("bind")
            macro = re.search(r':"([^"]*)"|:'
                              r"'([^']*)'", arg.literal)
            if macro is not None:
                # A macro binding inserts its text as
                # keystrokes: deferred command text.
                literal = macro.group(1)
                if literal is None:
                    literal = macro.group(2)
                if literal:
                    self.fragment_parse(literal, deferred=True)
        for flag in ("x", "X"):
            for text in values.get(flag, []):
                if text is None:
                    raise _Refuse("bind")
                command = text.split(":", 1)[-1].strip()
                command = command.strip('"').strip("'")
                if command:
                    self.fragment_parse(command, deferred=True)
        for flag in ("m", "q", "u", "r"):
            for text in values.get(flag, []):
                if text is None:
                    raise _Refuse("bind")
        self._invalidate()

    def fc_command(self):
        args = self.collect_args()
        # Only listing is modelled; re-execution (fc -s,
        # fc -e, bare fc) runs history text unread.
        _, _, flags = self.flag_args(
            args, "e", set("elnsr"), "fc"
        )
        if "-l" not in flags or "-e" in flags or "-s" in flags:
            raise _Refuse("fc")
        self._invalidate()

    def hash_command(self):
        args = self.collect_args()
        positional, _, flags = self.flag_args(
            args, "p", set("dlprt"), "hash", strict=False
        )
        if "-p" in flags:
            raise _Refuse("hash")
        for arg in positional:
            self.value_word(arg)
        self._invalidate()

    def prefix_command(self, name):
        """command/builtin/exec/env: modelled prefixes only
        with a literal following command word, parsed as
        the command it runs."""
        while True:
            token = self.peek()
            if token.kind == "REDIR":
                self.redirection()
                continue
            if token.kind != "WORD":
                return
            if name == "env":
                info = self.assignment_shape(token)
                if info is not None:
                    self.advance()
                    if info["value"] == "" and self.at_op("("):
                        info["array"] = self.consume_array()
                    self.check_assignment(info, env=True)
                    continue
            if token.literal == "--":
                self.advance()
                break
            if token.literal is not None and (
                token.literal.startswith("-")
                and token.literal != "-"
            ):
                self.prefix_flag(name, token)
                if name == "command" and getattr(
                    self, "_command_query", False
                ):
                    self._command_query = False
                    for arg in self.collect_args():
                        self.value_word(arg)
                    return
                continue
            break
        token = self.peek()
        if token.kind == "WORD" or (
            token.kind == "OP" and token.raw in ("{", "(")
        ):
            info = self.command()
            plain = info.get("plain") if info else None
            if plain is not None and plain["name"] in METADATA_KEYS:
                raise _Refuse(f"{plain['name']} assignment")
            if name == "exec":
                self._invalidate()
        elif token.kind == "REDIR":
            self.trailing_redirections()

    def prefix_flag(self, name, token):
        raw = token.literal
        if name == "command":
            if re.fullmatch(r"-[pvV]+", raw):
                self.advance()
                if any(flag in raw for flag in "vV"):
                    self._command_query = True
                return
            raise _Refuse("dynamic command")
        if name == "builtin":
            raise _Refuse("dynamic command")
        if name == "exec":
            match = re.match(r"-([A-Za-z]+)([\s\S]*)", raw)
            if match is None:
                raise _Refuse("dynamic command")
            cluster, rest = match.groups()
            for position, flag in enumerate(cluster):
                if flag not in "cla":
                    raise _Refuse("dynamic command")
                if flag == "a":
                    self.advance()
                    attached = cluster[position + 1:] + rest
                    if not attached:
                        value = self.peek()
                        if value.kind != "WORD":
                            raise _Refuse("dynamic command")
                        self.value_word(value)
                        self.advance()
                    else:
                        self.value_raw(attached)
                    return
            if rest:
                raise _Refuse("dynamic command")
            self.advance()
            return
        # env flags: plain literal, -u takes a name value.
        match = re.match(
            r"(--[A-Za-z][A-Za-z-]*)(=[\s\S]*)?|-([A-Za-z]+)([\s\S]*)",
            raw,
        )
        if match is None:
            raise _Refuse("dynamic command")
        if match.group(1) is not None:
            self.advance()
            if match.group(2):
                self.value_raw(match.group(2)[1:])
            return
        cluster, rest = match.group(3), match.group(4)
        for position, flag in enumerate(cluster):
            if flag not in "iu0":
                raise _Refuse("dynamic command")
            if flag == "u":
                self.advance()
                attached = cluster[position + 1:] + rest
                if not attached:
                    value = self.peek()
                    if value.kind != "WORD":
                        raise _Refuse("dynamic command")
                    self.value_word(value)
                    self.advance()
                return
        if rest:
            raise _Refuse("dynamic command")
        self.advance()


def validate_body(text, function, defined_functions=()):
    """Per-package overrides a function body assigns.

    The one shared path for every function spelling: the
    body text (opening brace remainder through the
    closing brace) is parsed by the allowlist model and
    a shape it does not model refuses by name.
    defined_functions carries every function name the
    PKGBUILD defines at top level, wherever it stands:
    sourcing defines them all before makepkg calls any
    body, so a call to one runs in this shell and
    invalidates tracked state.
    """
    direct = function == "package" or function.startswith(
        "package_"
    )
    parser = _Body(
        text, function, direct=direct,
        defined_functions=defined_functions,
    )
    try:
        return parser.parse()
    except _Refuse as refusal:
        raise ValueError(
            f"PKGBUILD {refusal.what} inside {function}() "
            "is not modelled by the drift check"
        ) from None


def pkgbuild_fields(text):
    """(header fields, per-package overrides) from a PKGBUILD.

    Header fields are {key: [values]} after sourcing the
    whole file in order: a top-level assignment after a
    function overrides the header value, and a top-level
    `key+=(...)` appends, exactly as makepkg would see
    them. Per-package overrides are
    {pkgname: {key: [values]}} from plain whole-line
    metadata assignments directly inside
    package()/package_<name>() bodies, read by the
    allowlist body model above. A function body is
    accumulated whole (heredoc bodies skipped, brace
    depth tracked outside quotes and comments) and
    validated through that one path however the function
    is spelled; a redefined package function replaces
    the earlier body whole, as sourcing does. Anything
    unreadable refuses by name.
    """
    if "\r" in text:
        # Bash records the CR into values (pkgver=$'1.0\r')
        # and chokes on it in function bodies; a
        # splitlines/strip read erases it and blesses a
        # CRLF file against the LF .SRCINFO.
        raise ValueError(
            "PKGBUILD carries CR line endings the drift "
            "check cannot model"
        )
    fields = {}
    shapes = {}
    overrides = {}
    lines = text.splitlines()
    # Every function name defined anywhere in the file:
    # a definition-shaped line inside a body or heredoc
    # only adds a name whose call then invalidates,
    # never a proof.
    defined_functions = set()
    for raw_line in lines:
        definition = FUNCTION_RE.fullmatch(
            scrub(raw_line.strip())
        )
        if definition is not None:
            defined_functions.add(
                definition.group(1) or definition.group(2)
            )
    index = 0
    function = None  # name of the function being read
    depth = 0  # brace depth inside that function
    body_parts = []  # accumulated body text of that function
    pending_function = None  # definition seen, brace not yet
    heredoc = None  # (delimiter, strip-tabs) being skipped

    def finish_body():
        nonlocal function, depth, body_parts
        values = validate_body(
            "".join(body_parts), function,
            defined_functions=defined_functions,
        )
        if function == "package":
            target = ""
        elif function.startswith("package_"):
            target = function[len("package_"):]
        else:
            target = None
        if target is not None and values:
            overrides.setdefault(target, {}).update(values)
        function, depth, body_parts = None, 0, []

    while index < len(lines):
        line = lines[index]
        index += 1
        stripped = line.strip()
        if heredoc is not None:
            delimiter, strip_tabs = heredoc
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate.strip() == delimiter:
                heredoc = None
            continue
        if not stripped or stripped.startswith("#"):
            continue
        # Bash removes backslash-newline before tokenizing,
        # so the checks read the joined logical line:
        # prin\<newline>tf is the printf command word, and
        # a target on the next physical line is this
        # command's target.
        while _continuation(stripped) and index < len(lines):
            stripped = (stripped[:-1] + lines[index]).strip()
            index += 1
        scrubbed = scrub(stripped)
        heredoc_match = _heredoc_match(scrubbed)
        if pending_function is not None:
            if not stripped.startswith("{"):
                raise ValueError(
                    f"PKGBUILD function {pending_function!r} body "
                    f"does not open with a brace: {line!r}"
                )
            function, pending_function = pending_function, None
            depth = scrubbed.count("{") - scrubbed.count("}")
            body_parts = [stripped[1:] + "\n"]
            if depth <= 0:
                finish_body()
            elif heredoc_match is not None:
                heredoc = (
                    heredoc_match.group(3),
                    heredoc_match.group(1) == "-",
                )
            continue
        if function is None:
            match = FUNCTION_RE.fullmatch(scrubbed)
            if match is not None:
                name = match.group(1) or match.group(2)
                # A redefined package function replaces the
                # earlier definition whole in bash: overrides
                # the first body assigned are stale and must
                # not merge into the second body's.
                if name == "package":
                    overrides.pop("", None)
                elif name.startswith("package_"):
                    overrides.pop(name[len("package_"):], None)
                brace = match.group(3)
                if not brace:
                    if match.group(4).strip():
                        raise ValueError(
                            f"PKGBUILD function {name!r} definition "
                            f"is not modelled by the drift check: "
                            f"{line!r}"
                        )
                    pending_function = name
                    continue
                raw_match = FUNCTION_RE.fullmatch(
                    strip_comment(stripped)
                )
                if raw_match is None:
                    raise ValueError(
                        f"PKGBUILD function {name!r} definition "
                        f"is not modelled by the drift check: "
                        f"{line!r}"
                    )
                function = name
                depth = 1 + match.group(4).count(
                    "{"
                ) - match.group(4).count("}")
                body_parts = [raw_match.group(4) + "\n"]
                if depth <= 0:
                    finish_body()
                elif heredoc_match is not None:
                    heredoc = (
                        heredoc_match.group(3),
                        heredoc_match.group(1) == "-",
                    )
                continue
            # Top level: only assignments are readable. A
            # command here runs when makepkg sources the
            # file and can change any field unseen.
            joined, index = join_assignment(
                strip_comment(stripped), lines, index
            )
            match = ASSIGNMENT_RE.fullmatch(joined.strip())
            if match is None:
                raise ValueError(
                    f"PKGBUILD top-level line is not an assignment "
                    f"or function: {line!r}"
                )
            key, append, raw = match.groups()
            if _is_special(key):
                # A special variable assigned at top level
                # stands when makepkg calls the bodies:
                # POSIXLY_CORRECT would persist prefix
                # assignments there, IFS would split their
                # words, a deferred value would run. The
                # class refuses whole, as in a body.
                raise ValueError(
                    f"PKGBUILD {key} assignment is not "
                    "modelled by the drift check"
                )
            values = assignment_values(key, raw, "top-level")
            # Recording must match bash semantics, not the
            # spelling: an unparenthesised append
            # concatenates (arch+=x86_64 appends to element
            # 0, pkgver+=2 concatenates the scalar), and a
            # scalar assignment over an array replaces only
            # element 0 -- neither records as the list
            # append/override a plain read would store.
            # Both shapes refuse fail-closed; array
            # append and same-shape reassignment stay
            # modelled.
            shape = (
                "array" if raw.strip().startswith("(")
                else "scalar"
            )
            if append:
                if key not in fields:
                    raise ValueError(
                        f"PKGBUILD top-level {key} appends to an "
                        "unset field"
                    )
                if shape != "array" or shapes[key] != "array":
                    raise ValueError(
                        f"PKGBUILD top-level {key} "
                        "unparenthesised append concatenates "
                        "in bash and is not modelled by the "
                        "drift check"
                    )
                fields[key] = fields[key] + values
            else:
                if key in shapes and shapes[key] != shape:
                    raise ValueError(
                        f"PKGBUILD top-level {key} changes "
                        f"shape ({shapes[key]} to {shape}); "
                        "bash keeps the other elements and "
                        "the drift check does not model it"
                    )
                shapes[key] = shape
                # Reassignment overrides, before or after a
                # function: sourcing order is the semantics.
                fields[key] = values
            continue
        # Inside a function body: accumulate the whole body
        # for the allowlist model, tracking brace depth so
        # assignments after the closing brace are read as
        # top-level again.
        body_parts.append(strip_comment(stripped) + "\n")
        depth += scrubbed.count("{") - scrubbed.count("}")
        if depth < 0:
            raise ValueError(
                f"PKGBUILD function {function!r} closes too many "
                f"braces: {line!r}"
            )
        if depth == 0:
            finish_body()
        elif heredoc_match is not None:
            heredoc = (
                heredoc_match.group(3),
                heredoc_match.group(1) == "-",
            )
    if heredoc is not None:
        raise ValueError(
            f"PKGBUILD heredoc {heredoc[0]!r} is not terminated"
        )
    if pending_function is not None or function is not None:
        raise ValueError(
            f"PKGBUILD function {pending_function or function!r} "
            "is not closed"
        )
    if "pkgname" not in fields:
        raise ValueError("PKGBUILD lacks pkgname")
    # makepkg defaults pkgbase to the first pkgname.
    fields.setdefault("pkgbase", fields["pkgname"][:1])
    # Resolve package() overrides and validate every
    # override target names a real split package.
    resolved = {}
    for target, values in overrides.items():
        if target == "":
            if len(fields["pkgname"]) != 1:
                raise ValueError(
                    "PKGBUILD package() carries per-package "
                    "overrides but pkgname is a split package; "
                    "use package_<name>() per package"
                )
            target = fields["pkgname"][0]
        elif target not in fields["pkgname"]:
            raise ValueError(
                f"PKGBUILD package_{target}() overrides metadata "
                f"for a package pkgname does not name: "
                f"{fields['pkgname']!r}"
            )
        resolved.setdefault(target, {}).update(values)
    return fields, resolved


def srcinfo_fields(text):
    """(base fields, packages, per-package fields) from .SRCINFO.

    Base fields are the tab-indented block after pkgbase;
    each `pkgname =` section names one split package and
    its tab-indented fields are that package's overrides,
    compared against the PKGBUILD package function.
    """
    if "\r" in text:
        raise ValueError(
            ".SRCINFO carries CR line endings makepkg "
            "does not emit"
        )
    base = {}
    packages = []
    per_package = {}
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("\t"):
            match = re.fullmatch(r"\t([a-z_][a-z0-9_]*) = (.*)", line)
            if match is None:
                raise ValueError(f".SRCINFO line malformed: {line!r}")
            key, value = match.groups()
            target = base if current is None else per_package[current]
            target.setdefault(key, []).append(value.strip())
            continue
        match = re.fullmatch(r"(pkgbase|pkgname) = (.*)", line)
        if match is None:
            raise ValueError(f".SRCINFO line malformed: {line!r}")
        key, value = match.groups()
        value = value.strip()
        if key == "pkgbase":
            if "pkgbase" in base or packages:
                raise ValueError(".SRCINFO duplicate or late pkgbase")
            base["pkgbase"] = [value]
            current = None
        else:
            if value in per_package:
                raise ValueError(
                    f".SRCINFO duplicate pkgname section {value!r}"
                )
            packages.append(value)
            per_package[value] = {}
            current = value
    if "pkgbase" not in base or not packages:
        raise ValueError(".SRCINFO lacks pkgbase or pkgname")
    return base, packages, per_package


def read_preserving_newlines(path):
    """File text with line endings untranslated.

    The newline keyword on Path.read_text is 3.13+ and the
    workflow invokes unpinned python3, so read through
    open(newline="") for the same bytes on 3.12.
    """
    with path.open(newline="") as handle:
        return handle.read()


def check(package):
    directory = HERE / package
    # The pair is checked-in regular files: a symlinked
    # directory or pair file would compare content
    # outside the reviewed tree and pass on it.
    for path in (directory, directory / "PKGBUILD",
                 directory / ".SRCINFO"):
        if path.is_symlink() or not path.exists() or (
            path != directory and not path.is_file()
        ):
            print(
                f"check-srcinfo: {package}: {path.name} is "
                "not a regular file",
                file=sys.stderr,
            )
            return False
    try:
        pkgbuild, overrides = pkgbuild_fields(
            read_preserving_newlines(directory / "PKGBUILD")
        )
        base, packages, per_package = srcinfo_fields(
            read_preserving_newlines(directory / ".SRCINFO")
        )
    except (OSError, ValueError) as error:
        print(f"check-srcinfo: {package}: {error}", file=sys.stderr)
        return False
    ok = True
    if pkgbuild["pkgname"] != packages:
        print(
            f"check-srcinfo: {package}: pkgname drift: PKGBUILD "
            f"{pkgbuild['pkgname']!r} != .SRCINFO {packages!r}",
            file=sys.stderr,
        )
        ok = False
    # Every other base field either file carries must
    # agree: a field added to one side only is drift,
    # whichever side the scheduler or the build reads it
    # from.
    for key in sorted((set(pkgbuild) | set(base)) - {"pkgname"}):
        if pkgbuild.get(key, []) != base.get(key, []):
            print(
                f"check-srcinfo: {package}: {key} drift: PKGBUILD "
                f"{pkgbuild.get(key, [])!r} != .SRCINFO "
                f"{base.get(key, [])!r}",
                file=sys.stderr,
            )
            ok = False
    # Per-package sections must carry exactly the overrides
    # the package functions assign: an override .SRCINFO
    # omits provisions the scheduler with the base deps,
    # and a section field with no override is drift the
    # other way.
    for name in sorted(set(packages) | set(overrides)):
        expected = overrides.get(name, {})
        actual = per_package.get(name, {})
        for key in sorted(set(expected) | set(actual)):
            if expected.get(key, []) != actual.get(key, []):
                print(
                    f"check-srcinfo: {package}: {name} {key} drift: "
                    f"PKGBUILD package function "
                    f"{expected.get(key, [])!r} != .SRCINFO section "
                    f"{actual.get(key, [])!r}",
                    file=sys.stderr,
                )
                ok = False
    return ok


def main(argv):
    packages = []
    for arg in argv[1:]:
        if arg == "--check":
            continue
        if arg.startswith("-") or not PACKAGE_RE.fullmatch(arg):
            print(
                f"check-srcinfo: not a corpus package name: {arg!r}",
                file=sys.stderr,
            )
            return 1
        packages.append(arg)
    if not packages:
        packages = sorted(
            path.name
            for path in HERE.glob("buildcrab-*")
            if path.is_dir() and not path.is_symlink()
        )
    if not packages:
        print("check-srcinfo: no arch corpus packages found",
              file=sys.stderr)
        return 1
    return 0 if all([check(package) for package in packages]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
