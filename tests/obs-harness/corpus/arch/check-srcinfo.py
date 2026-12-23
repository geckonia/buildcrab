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
metadata assignment inside package()/package_<name>()
is the split-package override .SRCINFO carries in that
package's section (depends and friends), compared
against that section; a redefined package function
replaces the earlier body whole, as sourcing does. A
shape the parser cannot read -- variable expansion, a
metadata assignment in build() or nested in a
conditional, a quoted or eval'd assignment, dynamic
execution (eval/source/., a constructed command word,
trap text), an assignment builtin naming metadata
directly, through an expansion, or through a nameref,
an arithmetic assignment, a top-level command, a
per-package section with no matching override -- fails
closed naming the piece instead of passing unchecked.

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
HEREDOC_RE = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")


# A # starts a comment only where a word can start: line
# start or after whitespace or a metacharacter, as in
# bash. `echo a#b; depends=(evil)` keeps its # inside
# the word, and the depends assignment after the ;
# executes; truncating at any # would hide it.
COMMENT_BOUNDARY = " \t;|&()<>"

# A command word ends where bash ends a word: whitespace
# or a metacharacter, redirection and parentheses
# included (printf>/dev/null, (eval ...), eval>/dev/null
# all run the named command). One shared boundary for
# every command-word search, on the spelling-normalized
# line, not anchored to command position: a redirection
# prefix (>/dev/null source ./evil) reaches the same
# command, so the word refuses wherever it stands as a
# token.
TOKEN_START = r"(?<![A-Za-z0-9_./-])"
TOKEN_END = r"(?=[\s;|&<>(){},`]|$)"

# Commands that execute text the line parser cannot read:
# eval/source/. inside a function can assign any metadata
# unseen, quoted or constructed, so they refuse by name.
DYNAMIC_WORDS = ("eval", "source", ".")
DYNAMIC_RE = re.compile(
    TOKEN_START + "(" + "|".join(map(re.escape, DYNAMIC_WORDS)) + ")"
    + TOKEN_END
)

# Builtins that write a variable named by an argument:
# printf -v, read, mapfile, unset, a for/select loop
# variable, getopts, a coproc name, or a nameref target
# (declare -n r=key) assign metadata where no key=
# spelling appears. Same unanchored token search.
ASSIGN_BUILTINS = (
    "printf", "readarray", "mapfile", "read", "unset",
    "declare", "local", "export", "typeset", "readonly",
    "for", "select", "getopts", "coproc",
)
ASSIGN_BUILTIN_RE = re.compile(
    TOKEN_START + "(" + "|".join(ASSIGN_BUILTINS) + ")" + TOKEN_END
)
# declare/local/typeset -n makes its argument a nameref:
# later assignments through it write the named variable,
# which may only be bound after the declaration.
NAMEREF_BUILTINS = {"declare", "local", "typeset"}
DECLARE_BUILTINS = NAMEREF_BUILTINS | {"export", "readonly"}

_ANSI_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
    "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "?": "?",
}


def _decode_ansi_c(content):
    """The word an ANSI-C $'...' segment spells."""
    out = []
    index = 0
    while index < len(content):
        char = content[index]
        if char != "\\" or index + 1 >= len(content):
            out.append(char)
            index += 1
            continue
        escape = content[index + 1]
        if escape in _ANSI_SIMPLE:
            out.append(_ANSI_SIMPLE[escape])
            index += 2
        elif escape in "xuU":
            width = {"x": 2, "u": 4, "U": 8}[escape]
            digits = ""
            while (
                len(digits) < width
                and index + 2 + len(digits) < len(content)
                and content[index + 2 + len(digits)]
                in "0123456789abcdefABCDEF"
            ):
                digits += content[index + 2 + len(digits)]
            if digits:
                out.append(chr(min(int(digits, 16), 0x10FFFF)))
                index += 2 + len(digits)
            else:
                out.append("\\" + escape)
                index += 2
        elif escape == "c" and index + 2 < len(content):
            out.append(chr(ord(content[index + 2].upper()) & 0x1F))
            index += 3
        elif escape in "01234567":
            # \ooo, or \0ooo with the leading zero counted
            # separately, as bash reads them.
            start = index + 2 if escape == "0" else index + 1
            digits = ""
            while (
                len(digits) < 3
                and start + len(digits) < len(content)
                and content[start + len(digits)] in "01234567"
            ):
                digits += content[start + len(digits)]
            out.append(chr(int(digits or "0", 8)))
            index = start + len(digits)
        else:
            # An unknown escape stays spelled out: $'ev\ql'
            # is not the word eval.
            out.append("\\" + escape)
            index += 2
    return "".join(out)


def _quoted_span(line, index):
    """(content, next index, closed) of the quote at index."""
    quote = line[index]
    start = index + 1
    index = start
    while index < len(line):
        if quote == '"' and line[index] == "\\":
            index += 2
            continue
        if line[index] == quote:
            return line[start:index], index + 1, True
        index += 1
    return line[start:], len(line), False


def normalize_search(line):
    """Line with word spellings folded to the word bash runs.

    Quoted segments join the word around them ("prin"tf,
    'prin'tf, pr"in"tf), a backslash before a letter
    drops (\\printf), and $'...'/$"..." fold to their
    content with the $ kept, so an expansion target
    still reads as one. Folding is spelling only: the
    searches below see the token makepkg runs.
    """
    out = []
    index = 0
    while index < len(line):
        char = line[index]
        if (
            char == "$"
            and index + 1 < len(line)
            and line[index + 1] in "'\""
        ):
            quote = line[index + 1]
            content, index, _ = _quoted_span(line, index + 1)
            out.append("$")
            out.append(
                _decode_ansi_c(content)
                if quote == "'"
                else re.sub(r'\\([$`"\\])', r"\1", content)
            )
        elif char in "'\"":
            content, index, _ = _quoted_span(line, index)
            out.append(
                content
                if char == "'"
                else re.sub(r'\\([$`"\\])', r"\1", content)
            )
        elif (
            char == "\\"
            and index + 1 < len(line)
            and line[index + 1].isalpha()
        ):
            out.append(line[index + 1])
            index += 2
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _tokens(normalized):
    """Word and operator tokens of a normalized line."""
    return re.findall(
        r"[^\s;|&()<>]+|;;;|&&|\|\||[;|&()<>]+", normalized
    )


def _is_operator(token):
    return all(char in ";|&()<> " for char in token) and bool(
        token.strip()
    )


def _dynamic_word(token):
    """A command word constructed past reading: expansion,
    substitution, glob, or brace expansion can spell any
    builtin (p* runs printf where a printf file stands)."""
    return (
        "$" in token
        or "`" in token
        or "*" in token
        or "?" in token
        or ("[" in token and "]" in token)
        or ("{" in token and "}" in token
            and ("," in token or ".." in token))
    )


def _dynamic_command_word(normalized):
    """An expansion/glob word in command position, or False.

    Command position is the start of a segment: after a
    separator, a keyword that introduces a command, an
    assignment prefix, or a redirection. Expansions in
    argument position are recipe code and pass, and a
    case pattern is a pattern, not a command word.
    """
    tokens = _tokens(normalized)
    expect = True
    # Case nesting: subject (before in), pattern (before
    # the closing paren), or body (commands until ;;).
    case_stack = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if case_stack and case_stack[-1] == "subject":
            if token == "in":
                case_stack[-1] = "pattern"
            continue
        if case_stack and case_stack[-1] == "pattern":
            if token == "esac":
                case_stack.pop()
                expect = False
            elif _is_operator(token) and ")" in token:
                case_stack[-1] = "body"
                expect = True
            continue
        if _is_operator(token):
            if (
                case_stack
                and case_stack[-1] == "body"
                and token in (";;", ";&", ";;&")
            ):
                case_stack[-1] = "pattern"
                expect = False
            elif ">" in token or "<" in token:
                # A redirection and its target precede or
                # follow the command; position is unchanged.
                if index < len(tokens) and not _is_operator(
                    tokens[index]
                ):
                    index += 1
            elif token in ("((", "))"):
                expect = False  # arithmetic, no command word
            else:
                expect = True
            continue
        if token == "esac" and case_stack:
            case_stack.pop()
            expect = False
            continue
        if not expect:
            if token in ("then", "do", "else"):
                expect = True
            continue
        if token == "case":
            case_stack.append("subject")
            expect = False
            continue
        if token in (
            "then", "do", "else", "elif", "if", "while",
            "until", "!", "time", "command", "builtin",
            "exec", "coproc", "{",
        ) or re.fullmatch(r"-[A-Za-z]+", token):
            continue  # a command still follows
        if token in ("for", "select", "[["):
            expect = False
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token, re.S):
            if (
                token.endswith("=")
                and index < len(tokens)
                and tokens[index].startswith("(")
            ):
                # An array assignment is the whole command;
                # its values are not command words.
                depth = 0
                while index < len(tokens):
                    depth += tokens[index].count("(")
                    depth -= tokens[index].count(")")
                    index += 1
                    if depth <= 0:
                        break
                expect = False
            continue  # scalar prefix; a command may follow
        if _dynamic_word(token):
            return True
        expect = False
    return False


def dynamic_command(uncommented):
    """The dynamic-execution word a line carries, or None."""
    normalized = normalize_search(uncommented)
    match = DYNAMIC_RE.search(normalized)
    if match is not None:
        return match.group(1)
    # trap/bind/fc run their argument text later, in this
    # shell; an expansion there is constructed code.
    tokens = _tokens(normalized)
    for index, token in enumerate(tokens):
        if token in ("trap", "bind", "fc"):
            for arg in tokens[index + 1:]:
                if _is_operator(arg):
                    break
                if "$" in arg or "`" in arg:
                    return token
    if _dynamic_command_word(normalized):
        return "dynamic command"
    return None


def _balanced_bracket(text, start):
    """Index past the ] closing the [ at start, or None.

    Subscripts nest to any depth (depends[a[b[0]]]) and
    quoted spans inside them carry their own brackets
    (depends['a]b']), so the scan balances, honouring
    quotes and backslash, instead of matching one level.
    """
    depth = 0
    index = start
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char in "'\"":
            _, index, _ = _quoted_span(text, index)
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return None


def _mentioned_keys(text):
    """Metadata keys a line assigns with key= spelling."""
    keys = set()
    for key in METADATA_KEYS:
        for match in re.finditer(
            rf"(?<![A-Za-z0-9_]){key}(?![A-Za-z0-9_])", text
        ):
            rest = text[match.end():]
            if (
                match.start() > 0
                and text[match.start() - 1] == "{"
                and re.match(r"\}[<>]", rest)
            ):
                # {depends}>file allocates a descriptor
                # into depends.
                keys.add(key)
                continue
            if rest.startswith("["):
                end = _balanced_bracket(text, match.end())
                if end is None:
                    if "=" in rest:
                        keys.add(key)
                    continue
                rest = text[end:]
            if rest.startswith("+=") or (
                rest.startswith("=")
                and not rest.startswith("==")
            ):
                keys.add(key)
    return keys


_ARITHMETIC_OP = re.compile(
    r"(\+\+|--|\+=|-=|\*=|/=|%=|<<=|>>=|&=|\^=|\|=|=(?!=))"
)


def _arithmetic_context(normalized):
    return "((" in normalized or bool(
        re.search(TOKEN_START + "let" + TOKEN_END, normalized)
    )


def _arithmetic_keys(normalized):
    """Metadata keys an arithmetic context assigns.

    (( depends = 1 )), $((depends = 1)), let 'depends
    = 1', and ((depends++)) assign where no key= stands
    at word start; spacing and operators are arithmetic
    spelling, modelled in that context only.
    """
    if not _arithmetic_context(normalized):
        return set()
    keys = set()
    for key in METADATA_KEYS:
        for match in re.finditer(
            rf"(?<![A-Za-z0-9_]){key}(?![A-Za-z0-9_])",
            normalized,
        ):
            rest = normalized[match.end():].lstrip()
            if rest.startswith("["):
                start = len(normalized) - len(rest)
                end = _balanced_bracket(normalized, start)
                if end is None:
                    continue
                rest = normalized[end:].lstrip()
            if _ARITHMETIC_OP.match(rest) or normalized[
                max(0, match.start() - 2):match.start()
            ] in ("++", "--"):
                keys.add(key)
    return keys


def _arithmetic_indirect(normalized):
    """An expansion arithmetic assigns through: (( ${x} = 1 ))."""
    return _arithmetic_context(normalized) and bool(
        re.search(
            r"(?:\$[A-Za-z0-9_{][^\s;|&()]*|`[^`]*`)\s*"
            + _ARITHMETIC_OP.pattern,
            normalized,
        )
    )


def _builtin_args(tokens, index):
    """Argument tokens of the builtin at index.

    The segment ends at a separator; redirections and
    their targets intersperse arguments without ending
    it (declare >/dev/null $x=evil still declares).
    """
    args = []
    index += 1
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if _is_operator(token):
            if ">" in token or "<" in token:
                if index < len(tokens) and not _is_operator(
                    tokens[index]
                ):
                    index += 1
                continue
            break
        args.append(token)
    return args


def _flag_args(args, value_flags):
    """(positional args, {flag: [values]}) for a builtin.

    A value flag takes the rest of its cluster or the
    next argument (read -p prompt, read -pprompt); every
    other cluster letter is boolean.
    """
    positional = []
    values = {}
    index = 0
    flags_done = False
    while index < len(args):
        arg = args[index]
        index += 1
        if flags_done or not arg.startswith("-") or arg == "-":
            positional.append(arg)
            continue
        if arg == "--":
            flags_done = True
            continue
        cluster = arg[1:]
        for position, flag in enumerate(cluster):
            if flag in value_flags:
                if position + 1 < len(cluster):
                    value = cluster[position + 1:]
                elif index < len(args):
                    value = args[index]
                    index += 1
                else:
                    value = ""
                values.setdefault(flag, []).append(value)
                break
    return positional, values


def _constructed_target(target):
    """A target name built by expansion, substitution,
    glob, or brace expansion (dep{ends,x}=evil declares
    depends), rather than spelled."""
    return (
        "$" in target
        or "`" in target
        or "*" in target
        or "?" in target
        or ("{" in target and "}" in target
            and ("," in target or ".." in target))
    )


def _indirect_target(normalized):
    """An expansion in an assignment builtin's target.

    The variable name itself is constructed (declare
    $x=evil, dep$x=evil, $(echo depends)=evil, printf
    -v "$x", read $x, a nameref declaration), so no bare
    metadata key appears to mention. Expansions in value
    position (declare x=$y, read -p "$prompt" line) are
    recipe code and pass: each builtin's target position
    is modelled, not the whole segment.
    """
    tokens = _tokens(normalized)
    for index, token in enumerate(tokens):
        if token not in ASSIGN_BUILTINS:
            continue
        args = _builtin_args(tokens, index)
        if token in DECLARE_BUILTINS:
            for arg in args:
                if token in NAMEREF_BUILTINS and re.fullmatch(
                    r"-[A-Za-z]*n[A-Za-z]*", arg
                ):
                    return True
                if arg.startswith(("-", "+")):
                    continue
                target = arg.split("=", 1)[0]
                if _constructed_target(target):
                    return True
        elif token == "printf":
            for position, arg in enumerate(args):
                if arg == "--":
                    break
                if arg == "-v":
                    target = (
                        args[position + 1]
                        if position + 1 < len(args)
                        else ""
                    )
                elif arg.startswith("-v"):
                    target = arg[2:]
                else:
                    continue
                if _constructed_target(target):
                    return True
        elif token in ("read", "mapfile", "readarray"):
            # read -a names its array; mapfile -C runs its
            # callback text per line. The other value flags
            # (prompt, delimiter, count, descriptor) and
            # redirection targets are values, not targets.
            value_flags = (
                "aiNdnptu" if token == "read" else "CcdnOsu"
            )
            positional, values = _flag_args(args, value_flags)
            targets = positional + values.get("a", [])
            if any(
                _constructed_target(target)
                for target in targets + values.get("C", [])
            ):
                return True
        elif token == "unset":
            positional, _ = _flag_args(args, "")
            if any(
                _constructed_target(target)
                for target in positional
            ):
                return True
        elif token == "getopts":
            # getopts optstring name [args]: only the name
            # is a target; the parsed args are values.
            positional = [arg for arg in args if arg != "--"]
            if len(positional) > 1 and _constructed_target(
                positional[1]
            ):
                return True
        else:  # for/select/coproc: the first name is the target
            for arg in args:
                if arg.startswith("-"):
                    continue
                if _constructed_target(arg):
                    return True
                break
    return False


def unread_assignment(uncommented):
    """Metadata key a line assigns unreadably, or None.

    Covers key=/key+=/key[subscript]= spellings and the
    assignment builtins naming a bare metadata key. A
    plain key= assignment is returned too; callers that
    model plain assignments compare against it.
    """
    normalized = normalize_search(uncommented)
    # Mentioned on both spellings: the raw line carries
    # quoted subscripts (depends['a]b']=evil), the
    # normalized line folded command/key spellings
    # (dep"ends"=evil).
    mentioned = (
        _mentioned_keys(uncommented)
        | _mentioned_keys(normalized)
        | _arithmetic_keys(normalized)
    )
    if mentioned:
        return sorted(mentioned)
    if ASSIGN_BUILTIN_RE.search(normalized):
        tokens = _tokens(normalized)
        bare = [
            key for key in sorted(METADATA_KEYS)
            if re.search(
                rf"(?<![A-Za-z0-9_$]){key}(?![A-Za-z0-9_])",
                normalized,
            )
            or any(
                # An attached flag value names the target
                # with no boundary before it: printf
                # -vdepends, read -adepends.
                re.fullmatch(
                    rf"-[A-Za-z]*[va]{key}(?:\[.*\])?", token
                )
                for token in tokens
            )
        ]
        if bare:
            return bare
        if _indirect_target(normalized):
            return ["indirect"]
    if _arithmetic_indirect(normalized):
        return ["indirect"]
    return []


def _unterminated_quote(line):
    """A quote opening on the line and not closing there.

    A quoted word split across lines ('prin / tf') is a
    shape the line parser cannot read whole; it refuses
    instead of checking each half as a separate word.
    """
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if char in "'\"":
            _, index, closed = _quoted_span(line, index)
            if not closed:
                return True
            continue
        index += 1
    return False


def scrub(line):
    """Line with quoted spans and comments blanked.

    Brace counting and heredoc search must not see braces
    inside a string or comment. Single-quoted spans have
    no escapes; double-quoted spans honour backslash; a
    backslash outside quotes escapes the next character
    (an escaped space does not make the # after it a
    comment). An unterminated quote blanks the rest of
    the line, which the assignment parser then refuses
    as a shape it cannot read.
    """
    out = []
    index = 0
    while index < len(line):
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


def assignment_values(key, raw, where):
    """Literal values of one assignment right-hand side.

    Scalar or parenthesised array, possibly spanning the
    lines the caller joined. A `$` expansion cannot be
    checked without executing bash, so it refuses by name.
    """
    raw = raw.strip()
    if raw.startswith("("):
        if not raw.endswith(")"):
            raise ValueError(
                f"PKGBUILD {where} {key} array is not closed: {raw!r}"
            )
        values = shlex.split(raw[1:-1], comments=False)
    else:
        values = shlex.split(raw, comments=False)
        if len(values) != 1:
            raise ValueError(
                f"PKGBUILD {where} {key} is not a scalar or array: "
                f"{raw!r}"
            )
    if any("$" in value for value in values):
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


def pkgbuild_fields(text):
    """(header fields, per-package overrides) from a PKGBUILD.

    Header fields are {key: [values]} after sourcing the
    whole file in order: a top-level assignment after a
    function overrides the header value, and a top-level
    `key+=(...)` appends, exactly as makepkg would see
    them. Per-package overrides are
    {pkgname: {key: [values]}} from metadata assignments
    directly inside package()/package_<name>() bodies.
    Function bodies are otherwise recipe code, tracked by
    brace depth outside quotes, comments, and heredocs so
    assignments after the closing brace are read as
    top-level again. Anything unreadable refuses by name.
    """
    fields = {}
    overrides = {}
    lines = text.splitlines()
    index = 0
    function = None  # name of the function being read
    depth = 0  # brace depth inside that function
    block_depth = 0  # if/for/while/case nesting in the body
    pending_function = None  # definition seen, brace not yet
    heredoc = None  # (delimiter, strip-tabs) being skipped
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
        heredoc_match = HEREDOC_RE.search(scrubbed)
        if pending_function is not None:
            if scrubbed != "{":
                raise ValueError(
                    f"PKGBUILD function {pending_function!r} body "
                    f"does not open with a brace: {line!r}"
                )
            function, pending_function, depth, block_depth = (
                pending_function, None, 1, 0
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
                brace, body = match.group(3), match.group(4)
                if not brace and body.strip():
                    raise ValueError(
                        f"PKGBUILD function {name!r} definition "
                        f"is not modelled by the drift check: "
                        f"{line!r}"
                    )
                if brace:
                    function, depth, block_depth = name, 1, 0
                    # One-line body: whatever follows the
                    # opening brace on this line is recipe
                    # code the line parser cannot attribute;
                    # a metadata assignment there refuses
                    # instead of passing unread.
                    if body.strip() not in ("", "}"):
                        uncommented = strip_comment(stripped)
                        if _unterminated_quote(uncommented):
                            raise ValueError(
                                "PKGBUILD unterminated quote in "
                                f"one-line function {name!r} is "
                                "not modelled by the drift check"
                            )
                        dynamic = dynamic_command(uncommented)
                        if dynamic is not None:
                            raise ValueError(
                                f"PKGBUILD {dynamic} in "
                                f"one-line function {name!r} is "
                                "not modelled by the drift check"
                            )
                        for key in unread_assignment(uncommented):
                            raise ValueError(
                                f"PKGBUILD {key} assignment in "
                                f"one-line function {name!r} is "
                                "not modelled by the drift check"
                            )
                        depth += body.count("{") - body.count("}")
                        if depth <= 0:
                            function, depth, block_depth = None, 0, 0
                    elif body.strip() == "}":
                        function, depth, block_depth = None, 0, 0
                else:
                    pending_function = name
                if heredoc_match is not None and function is not None:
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
            values = assignment_values(key, raw, "top-level")
            if append:
                if key not in fields:
                    raise ValueError(
                        f"PKGBUILD top-level {key} appends to an "
                        "unset field"
                    )
                fields[key] = fields[key] + values
            else:
                # Reassignment overrides, before or after a
                # function: sourcing order is the semantics.
                fields[key] = values
            continue
        # Inside a function body.
        line_depth = depth
        line_block_depth = block_depth
        if re.match(r"(fi|done|esac)(\s|;|$)", scrubbed):
            line_block_depth = max(0, block_depth - 1)
            block_depth = line_block_depth
        if re.match(
            r"(if|for|while|until|case|select)(\s|;|$)", scrubbed
        ):
            block_depth += 1
        depth += scrubbed.count("{") - scrubbed.count("}")
        if depth < 0:
            raise ValueError(
                f"PKGBUILD function {function!r} closes too many "
                f"braces: {line!r}"
            )
        # A metadata assignment anywhere in the body must
        # be the whole line directly in a package function
        # to be modelled; nested, compound, prefixed
        # (local/export), or in another function it refuses.
        # The search reads the uncommented raw line, not
        # the scrubbed one: a quoted assignment executed
        # by eval/declare (`eval "depends=(evil)"`) is
        # still an assignment makepkg runs, and scrubbing
        # the quotes would pass it unread. Dynamic
        # execution (eval/source/.) refuses outright: its
        # text can be constructed past any spelling search.
        uncommented = strip_comment(stripped)
        if _unterminated_quote(uncommented):
            raise ValueError(
                f"PKGBUILD unterminated quote inside "
                f"{function}() is not modelled by the drift "
                f"check: {line!r}"
            )
        dynamic = dynamic_command(uncommented)
        if dynamic is not None:
            raise ValueError(
                f"PKGBUILD {dynamic} inside "
                f"{function}() is not modelled by the drift "
                f"check: {line!r}"
            )
        assignment = ASSIGNMENT_RE.fullmatch(uncommented)
        mentioned = unread_assignment(uncommented)
        if mentioned:
            if assignment is None or assignment.group(1) not in mentioned:
                raise ValueError(
                    f"PKGBUILD {mentioned[0]} assignment inside "
                    f"{function}() is not a plain assignment the "
                    f"drift check can model: {line!r}"
                )
            key, append, raw = assignment.groups()
            if line_depth != 1 or line_block_depth != 0:
                raise ValueError(
                    f"PKGBUILD {key} assignment nested inside "
                    f"{function}() is not modelled by the drift check"
                )
            if append:
                raise ValueError(
                    f"PKGBUILD {key} append inside {function}() is "
                    "not modelled by the drift check"
                )
            if function == "package":
                target = None  # resolved against pkgname below
            elif function.startswith("package_"):
                target = function[len("package_"):]
            else:
                raise ValueError(
                    f"PKGBUILD {key} assignment inside {function}() "
                    "is not a per-package override the drift check "
                    "can model"
                )
            if key not in OVERRIDABLE_KEYS:
                raise ValueError(
                    f"PKGBUILD {key} assignment inside {function}() "
                    "is not an overridable per-package field"
                )
            joined, index = join_assignment(
                uncommented, lines, index
            )
            joined_match = ASSIGNMENT_RE.fullmatch(joined.strip())
            values = assignment_values(
                key, joined_match.group(3), f"{function}()"
            )
            # package() resolves after the whole file is
            # read (pkgname may be reassigned after it);
            # record it under the empty key until then.
            overrides.setdefault(target or "", {})[key] = values
        if heredoc_match is not None and depth > 0:
            heredoc = (
                heredoc_match.group(3),
                heredoc_match.group(1) == "-",
            )
        if depth == 0:
            function = None
            block_depth = 0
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
            (directory / "PKGBUILD").read_text()
        )
        base, packages, per_package = srcinfo_fields(
            (directory / ".SRCINFO").read_text()
        )
    except (OSError, ValueError) as error:
        print(f"check-srcinfo: {package}: {error!r}", file=sys.stderr)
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
