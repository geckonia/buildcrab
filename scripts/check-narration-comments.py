#!/usr/bin/env python3
"""Flag narration in comments added by a diff.

Comments state current fact and why. Process state belongs in the pull
request body. Only comment text on added lines is scanned; code, string
literals, and prose are not. Consecutive comment lines are also
scanned joined, so a phrase wrapped across comment lines still flags.

Usage: check-narration-comments.py [base-ref]   (default: origin/main)
       check-narration-comments.py --all   (every tracked file)
       check-narration-comments.py --self-test
Exit: 0 clean, 1 findings, 2 usage or git error.
"""

import os
import re
import subprocess
import sys
import tempfile

PATTERNS = [
    ("red-on-purpose",
     re.compile(r"\bred[\s,!?]+on[\s,!?]+purpose\b", re.I)),
    (
        "until-published-released-merged",
        re.compile(
            r"\buntil\b(?:(?![.!?]\s).){0,80}?\b(?:published|released"
            r"|merged|publishes|releases|merges)\b",
            re.I,
        ),
    ),
    ("for-now", re.compile(r"\bfor[\s,!?]+now\b", re.I)),
    ("interim", re.compile(r"\binter\s*im\b", re.I)),
    ("temporary", re.compile(r"\btempor\s*ar(?:y|ily)\b", re.I)),
    ("workaround", re.compile(r"\bwork\s*ar\s*ound\b", re.I)),
]

# Dashes between words match as spaces, so hyphenated
# spellings of a phrase flag like the spaced spelling. The replacement
# is one character for one character, keeping match offsets valid.
DASH_RE = re.compile(r"[-‐-―]")


def normalize(text):
    return DASH_RE.sub(" ", text)


# This file carries the patterns and fixtures; man/ and completions/ are
# generated from source comments, which are scanned at the source.
SKIP_PREFIXES = ("man/", "completions/")
SKIP_FILES = {"scripts/check-narration-comments.py"}

# Comment syntax by file kind. A kind is (family, detail):
#   slash   // and /* */ comments; detail is the extension
#   block   /* */ comments only
#   html    <!-- --> comments; detail is True for Markdown
#   marker  line comments; detail is (markers, rule, subkind) where
#           rule is "any" (marker anywhere outside a string), "word"
#           (marker at line start or after whitespace/punctuation) or
#           "line" (marker is the first non-blank text)
SLASH_EXTS = {
    ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ".java", ".kt", ".kts", ".swift", ".go", ".scala", ".scss",
    ".less", ".sass", ".jsonc", ".php", ".groovy", ".gradle",
    ".gvy", ".gy", ".gsh",
}
BLOCK_EXTS = {".css"}
HTML_EXTS = {
    ".md", ".markdown", ".html", ".htm", ".xml", ".svg", ".xsl",
    ".kiwi", ".vue", ".svelte", ".astro",
}

HASH_ANY_EXTS = {
    ".py", ".toml", ".rb", ".pl", ".pm", ".awk", ".cmake", ".mk",
    ".r", ".jl",
}
HASH_WORD_EXTS = {
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".yml", ".yaml", ".spec",
    ".ebuild", ".eclass", ".ps1", ".ex", ".exs", ".tcl", ".po",
    ".pot", ".nft",
}
INI_EXTS = {".ini", ".cfg", ".conf", ".reg", ".inf"}
SYSTEMD_EXTS = {
    ".service", ".timer", ".socket", ".mount", ".automount", ".path",
    ".slice", ".scope", ".device", ".nspawn", ".desktop", ".target",
    ".directory", ".swap", ".network", ".netdev", ".link", ".dnssd",
    ".container", ".volume", ".kube", ".pod", ".image", ".build",
    ".preset",
}
# OBS metadata files carry XML comments.
OBS_XML_NAMES = {
    "_service", "_constraints", "_link", "_aggregate", "_patchinfo",
}
DASH_EXTS = {".sql", ".lua", ".hs", ".lhs", ".elm"}
SEMI_EXTS = {".el", ".lisp", ".clj", ".cljs", ".scm", ".rkt", ".asm"}
PERCENT_EXTS = {".tex", ".sty", ".cls", ".bib"}
ERLANG_EXTS = {".erl", ".hrl"}

HASH_WORD_NAMES = {
    "PKGBUILD", "APKBUILD", "Justfile", "justfile", "Earthfile",
    "Vagrantfile", "Gemfile", "Rakefile", "Brewfile", "Podfile",
    "CMakeLists.txt", ".env", "CODEOWNERS",
}
# Ignore files and attributes: a hash comments only as the first
# character of a line; elsewhere it is pattern text.
HASH_LINE_NAMES = {
    ".gitignore", ".gitattributes", ".dockerignore", ".npmignore",
    ".helmignore",
}
TEMPLATE_EXTS = {
    ".j2": "jinja", ".jinja": "jinja", ".jinja2": "jinja",
    ".twig": "jinja", ".erb": "erb", ".ejs": "erb",
    ".hbs": "mustache", ".mustache": "mustache", ".tmpl": "gotmpl",
}
# Bare templates of these kinds render HTML.
TEMPLATE_HTML_EXTS = {".erb", ".ejs", ".hbs", ".mustache", ".twig"}
MAKE_NAMES = {"Makefile", "makefile", "GNUmakefile"}


def _marker(markers, rule, subkind=""):
    return ("marker", (markers, rule, subkind))


def comment_kind(path):
    """The comment syntax for a path, or None when it has none here."""
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    ext = name[dot:].lower() if dot > 0 else ""
    if ext in SLASH_EXTS:
        return ("slash", ext)
    if ext in BLOCK_EXTS:
        return ("block", ext)
    if ext in HTML_EXTS:
        return ("html", ext)
    if name in MAKE_NAMES or ext == ".mk":
        return _marker(("#",), "any")
    if (
        name in ("Dockerfile", "Containerfile")
        or name.startswith(("Dockerfile.", "Containerfile."))
        or ext in (".dockerfile", ".containerfile")
    ):
        return _marker(("#",), "word", "dockerfile")
    if ext == ".in":
        return comment_kind(path[: -len(ext)])
    if ext in TEMPLATE_EXTS:
        inner = comment_kind(path[: -len(ext)])
        template = _marker((), "any", TEMPLATE_EXTS[ext])
        if inner is not None and inner[0] == "marker":
            markers, rule, inner_subkind = inner[1]
            subkind = TEMPLATE_EXTS[ext]
            if inner_subkind:
                subkind = f"{subkind}+{inner_subkind}"
            return _marker(markers, rule, subkind)
        if inner is not None and inner[0] == "composite":
            return ("composite", (template,) + inner[1])
        if inner is not None:
            return ("composite", (template, inner))
        if ext in TEMPLATE_HTML_EXTS:
            return ("composite", (template, ("html", ".html")))
        return template
    if name.startswith("Makefile."):
        return _marker(("#",), "any")
    if name in OBS_XML_NAMES:
        return ("html", ".xml")
    if "/debian/" in f"/{path}" and name in (
        "control", "install", "links", "dirs", "docs", "examples",
        "manpages", "rules", "copyright", "watch",
    ):
        return _marker(("#",), "word", "shell" if name == "rules" else "")
    if ext == ".dsc":
        return _marker(("#",), "line")
    if ext == ".adoc":
        return _marker(("//",), "line", "adoc")
    if name in HASH_LINE_NAMES:
        return _marker(("#",), "line")
    if name == "Pipfile" or ext in HASH_ANY_EXTS:
        subkind = {
            ".py": "python", ".toml": "toml", ".rb": "ruby",
            ".pl": "perl", ".pm": "perl", ".jl": "julia", ".r": "r",
            ".cmake": "cmake", ".awk": "awk",
        }.get(ext, "")
        if name == "Pipfile":
            subkind = "toml"
        return _marker(("#",), "any", subkind)
    if ext in HASH_WORD_EXTS:
        subkind = "shell" if ext in (
            ".sh", ".bash", ".zsh", ".ksh", ".ebuild", ".eclass"
        ) else ""
        if ext == ".ps1":
            subkind = "powershell"
        if ext in (".yml", ".yaml"):
            subkind = "yaml"
        if ext == ".fish":
            subkind = "fish"
        if ext in (".ex", ".exs"):
            subkind = "elixir"
        return _marker(("#",), "word", subkind)
    if name in HASH_WORD_NAMES or name.startswith(".env."):
        subkind = ""
        if name in ("PKGBUILD", "APKBUILD"):
            subkind = "shell"
        elif name in ("Vagrantfile", "Gemfile", "Rakefile", "Brewfile",
                      "Podfile"):
            subkind = "ruby"
        elif name == "CMakeLists.txt":
            subkind = "cmake"
        return _marker(("#",), "word", subkind)
    if name in ("requirements.txt", "constraints.txt") or (
        name.startswith(("requirements-", "constraints-"))
        and name.endswith(".txt")
    ):
        return _marker(("#",), "word")
    if name in (".gitmodules", ".gitconfig", ".editorconfig") or ext in INI_EXTS:
        return _marker((";", "#"), "word")
    if ext in SYSTEMD_EXTS:
        markers = ("#",) if ext == ".desktop" else ("#", ";")
        return _marker(markers, "line")
    if ext == ".hwdb":
        return _marker(("#",), "line")
    if ext == ".properties":
        return _marker(("#", "!"), "line")
    if ext in DASH_EXTS:
        subkind = {".sql": "sql", ".lua": "lua"}.get(ext, "haskell")
        return _marker(("--",), "any", subkind)
    if ext in SEMI_EXTS:
        return _marker((";",), "any")
    if ext in ERLANG_EXTS:
        return _marker(("%",), "any", "erlang")
    if ext in PERCENT_EXTS:
        return _marker(("%",), "any", "percent")
    if ext == ".vim" or name in (".vimrc", "vimrc"):
        return _marker(('"',), "line", "vim")
    if name in (".bashrc", ".zshrc", ".bash_profile", ".zprofile",
                ".profile"):
        return _marker(("#",), "word", "shell")
    if name.startswith("."):
        # Dotfiles are configuration; hash comments are the norm.
        return _marker(("#",), "word")
    return None


SHEBANG_KINDS = {
    "python": _marker(("#",), "any", "python"),
    "sh": _marker(("#",), "word", "shell"),
    "bash": _marker(("#",), "word", "shell"),
    "zsh": _marker(("#",), "word", "shell"),
    "fish": _marker(("#",), "word", "fish"),
    "elixir": _marker(("#",), "word", "elixir"),
    "ruby": _marker(("#",), "any", "ruby"),
    "perl": _marker(("#",), "any", "perl"),
    "awk": _marker(("#",), "any", "awk"),
    "node": ("slash", ".js"),
    "deno": ("slash", ".js"),
    "bun": ("slash", ".js"),
    "groovy": ("slash", ".groovy"),
    "php": ("slash", ".php"),
    "lua": _marker(("--",), "any", "lua"),
    "ksh": _marker(("#",), "word", "shell"),
    "julia": _marker(("#",), "any", "julia"),
    "escript": _marker(("%",), "any", "erlang"),
    "tclsh": _marker(("#",), "word"),
    "pwsh": _marker(("#",), "word"),
    "powershell": _marker(("#",), "word"),
    "Rscript": _marker(("#",), "any", "r"),
}


def shebang_kind(line):
    match = re.match(r"#!\s*(?:\S+/)?(?:env\s+(?:-\S+\s+)*)?([A-Za-z]+)", line)
    if not match:
        return None
    interp = re.sub(r"[\d.]+$", "", match.group(1))
    return SHEBANG_KINDS.get(interp)


CHAR_RE = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\])'")
NEST_BLOCK_EXTS = {".rs", ".kt", ".kts", ".swift", ".scala"}
JS_EXTS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
}
GROOVY_EXTS = {".groovy", ".gradle", ".gvy", ".gy", ".gsh"}
TEXT_BLOCK_EXTS = {".java", ".kt", ".kts", ".swift", ".scala"} | GROOVY_EXTS
SINGLE_STRING_EXTS = JS_EXTS | GROOVY_EXTS | {
    ".php", ".css", ".scss", ".less", ".sass",
}
TEMPLATE_STRING_EXTS = JS_EXTS | {".go"}
# A slash after one of these words starts a regex or slashy literal;
# after a value it is division.
REGEX_WORDS = {
    "return", "typeof", "instanceof", "in", "of", "new", "delete",
    "void", "case", "do", "else", "yield", "await", "throw", "assert",
}
CHAR_EXTS = {
    ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
    ".java", ".kt", ".kts", ".scala", ".go",
}


JSX_EXTS = {".jsx", ".tsx"}
# Words after which a < starts a JSX element, not a comparison.
JSX_WORDS = REGEX_WORDS | {"if", "while", "for", "switch"}


def _jsx_element_start(line, i):
    """True when the < at i sits in expression position."""
    prefix = line[:i].rstrip()
    if not prefix or prefix.endswith(("=>", "...")):
        return True
    if prefix[-1] in "(,=:[!&|?{};":
        return True
    word = re.search(r"[A-Za-z_$][A-Za-z0-9_$]*$", prefix)
    return word is not None and word.group(0) in JSX_WORDS


def _string_frame(close, escapes, interps=(), interp_closer="}",
                  skips=()):
    return ("string", close, escapes, interps, interp_closer, skips)


def _interp_for(ext, quote, line, i):
    """Interpolation openers for a string opening at line[i]."""
    if ext in JSX_EXTS or ext in JS_EXTS:
        return ("${",) if quote == "`" else ()
    if ext == ".php":
        return ("{$", "${") if quote in ('"', "`") else ()
    if ext == ".swift":
        return ("\\(",)
    if ext in (".kt", ".kts"):
        return ("${",)
    if ext == ".scala":
        # Only an interpolator prefix (s, f, raw, custom) opens
        # interpolation; a plain string holds ${ as text.
        if i > 0 and (line[i - 1].isalnum() or line[i - 1] == "_"):
            return ("${",)
        return ()
    if ext in GROOVY_EXTS:
        return ("${",) if quote in ('"', "`", "/") else ()
    if ext in (".scss", ".sass"):
        return ("#{",)
    return ()


def _php_heredoc_segments(line, state):
    """Comment segments inside {$ } and ${ } interpolation."""
    segments = []
    i = 0
    while i < len(line):
        if state["heredoc_depth"] == 0:
            starts = [idx for idx in (line.find("{$", i),
                                      line.find("${", i)) if idx >= 0]
            if not starts:
                break
            start = min(starts)
            brace = start if line[start] == "{" else start + 1
            depth = 1
            inner_start = brace + 1
            j = inner_start
        else:
            depth = state["heredoc_depth"]
            inner_start = i
            j = i
        inner_end = None
        while j < len(line) and depth:
            char = line[j]
            if char in "'\"":
                j += 1
                while j < len(line) and line[j] != char:
                    j += 2 if line[j] == "\\" else 1
                j += 1
                continue
            if line.startswith("/*", j):
                end = line.find("*/", j + 2)
                j = len(line) if end < 0 else end + 2
                continue
            if line.startswith("//", j) or char == "#":
                inner_end = j
                marker = 2 if char == "/" else 1
                segments.append((j + marker, line[j + marker:]))
                j = len(line)
                break
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    inner_end = j
            j += 1
        if inner_end is None:
            inner_end = len(line)
        if state["heredoc_state"] is None:
            state["heredoc_state"] = new_state()
        inner, _ = slash_segments(
            ".php", line[inner_start:inner_end],
            state["heredoc_state"],
        )
        segments.extend(
            (inner_start + off, text) for off, text in inner
        )
        if depth == 0:
            state["heredoc_depth"] = 0
            state["heredoc_state"] = None
            i = j
            continue
        state["heredoc_depth"] = depth
        break
    return segments


def slash_segments(ext, line, state, block_only=False, stop_brace=False):
    """Comment segments for // and /* */ syntax, with offsets.

    Strings are tracked while scanning, so a marker inside a string
    is not a comment and quoted text inside a comment stays visible
    to the patterns. Interpolation inside a string scans as code.
    Returns (segments, stop) where stop is the index of the closing
    brace when stop_brace ends the scan, else None.
    """
    base = 0
    if state["slash_heredoc"] is not None:
        delim, interpolates = state["slash_heredoc"]
        close = re.match(
            r"[ \t]*" + re.escape(delim) + r"(?![A-Za-z0-9_])", line
        )
        if not close:
            if interpolates:
                return _php_heredoc_segments(line, state), None
            return [], None
        # Any rest after the closing identifier is code: operators,
        # punctuation and comments all scan.
        state["slash_heredoc"] = None
        state["heredoc_depth"] = 0
        state["heredoc_state"] = None
        base = close.end()
        line = line[close.end():]
    segments = []
    stack = state["slash_stack"]
    i = 0
    prev = ""
    word = ""
    while i < len(line):
        top = stack[-1] if stack else None
        if top is not None and top[0] == "string":
            _, close, escapes, interps, interp_closer, skips = top
            skipped = False
            for skip in skips:
                if line.startswith(skip, i):
                    i += len(skip)
                    skipped = True
                    break
            if skipped:
                continue
            if escapes and line.startswith("\\\\", i):
                i += 2
                continue
            opener = next(
                (op for op in interps if line.startswith(op, i)), None
            )
            if opener is not None:
                stack.append(("interp", interp_closer, 1))
                prev, word = "{", ""
                i += len(opener)
                continue
            if escapes and line[i] == "\\":
                i += 2
                continue
            if line.startswith(close, i):
                stack.pop()
                prev, word = '"', ""
                i += len(close)
                continue
            i += 1
            continue
        if top is not None and top[0] == "jsx_text":
            if line[i] == "{":
                stack.append(("jsx_expr", 1))
                prev, word = "{", ""
                i += 1
                continue
            if line[i] == "<":
                nxt = line[i + 1:i + 2]
                if nxt == ">":
                    stack.append(("jsx_text",))
                    i += 2
                    continue
                if nxt == "/" and line[i + 2:i + 3] == ">":
                    stack.pop()
                    prev, word = '"', ""
                    i += 3
                    continue
                if nxt.isalpha():
                    stack.append(("jsx_tag", False, None))
                    i += 1
                    continue
                if nxt == "/" and line[i + 2:i + 3].isalpha():
                    stack.append(("jsx_tag", True, None))
                    i += 1
                    continue
            i += 1
            continue
        if top is not None and top[0] == "jsx_tag":
            _, closing, quote = top
            if quote is not None:
                if line[i] == quote:
                    stack[-1] = ("jsx_tag", closing, None)
                i += 1
                continue
            if line[i] in "'\"":
                stack[-1] = ("jsx_tag", closing, line[i])
                i += 1
                continue
            if line[i] == "{":
                stack.append(("jsx_expr", 1))
                prev, word = "{", ""
                i += 1
                continue
            if line.startswith("/>", i):
                stack.pop()
                prev, word = '"', ""
                i += 2
                continue
            if line[i] == ">":
                stack.pop()
                i += 1
                if closing:
                    if stack and stack[-1][0] == "jsx_text":
                        stack.pop()
                    prev, word = '"', ""
                else:
                    stack.append(("jsx_text",))
                continue
            i += 1
            continue
        if state["block"]:
            open_idx = line.find("/*", i) if ext in NEST_BLOCK_EXTS else -1
            end = line.find("*/", i)
            if end < 0:
                if ext in NEST_BLOCK_EXTS:
                    state["block"] += line.count("/*", i)
                segments.append((base + i, line[i:]))
                return segments, None
            if 0 <= open_idx < end:
                segments.append((base + i, line[i:open_idx]))
                state["block"] += 1
                i = open_idx + 2
                continue
            segments.append((base + i, line[i:end]))
            state["block"] -= 1
            i = end + 2
            continue
        # Brace and paren depth for interpolation, JSX expression
        # containers and template expression scans.
        if top is not None and top[0] in ("interp", "jsx_expr"):
            closer = top[1] if top[0] == "interp" else "}"
            opener = "{" if closer == "}" else "("
            depth = top[1] if top[0] == "jsx_expr" else top[2]
            if line[i] == opener:
                depth += 1
                stack[-1] = (top[0], closer, depth) \
                    if top[0] == "interp" else (top[0], depth)
                prev, word = line[i], ""
                i += 1
                continue
            if line[i] == closer:
                depth -= 1
                if depth == 0:
                    stack.pop()
                elif top[0] == "interp":
                    stack[-1] = (top[0], closer, depth)
                else:
                    stack[-1] = (top[0], depth)
                prev, word = '"', ""
                i += 1
                continue
        elif stop_brace and line[i] in "{}":
            if line[i] == "{":
                state["expr_depth"] += 1
            else:
                state["expr_depth"] -= 1
                if state["expr_depth"] == 0:
                    return segments, i
            prev, word = line[i], ""
            i += 1
            continue
        if not block_only and line.startswith("//", i):
            segments.append((base + i + 2, line[i + 2:]))
            return segments, None
        if ext in JS_EXTS and line.startswith("<!--", i):
            segments.append((base + i + 4, line[i + 4:]))
            return segments, None
        if ext in JS_EXTS and i == 0 \
                and line.lstrip().startswith("-->"):
            stripped = line.lstrip()
            segments.append(
                (base + len(line) - len(stripped) + 3, stripped[3:])
            )
            return segments, None
        if line.startswith("/*", i):
            state["block"] = 1
            i += 2
            continue
        if ext in JSX_EXTS and line[i] == "<" \
                and _jsx_element_start(line, i):
            nxt = line[i + 1:i + 2]
            if nxt == ">":
                stack.append(("jsx_text",))
                i += 2
                continue
            if nxt.isalpha():
                name = re.match(r"[A-Za-z][A-Za-z0-9_.-]*", line[i + 1:])
                rest = line[i + 1 + name.end():]
                # <T,>, <T = X> and <T extends X> are generics.
                if not re.match(r"\s*(,|=)|\s+extends\b", rest):
                    stack.append(("jsx_tag", False, None))
                    i += 1
                    continue
        if ext == ".php" and line.startswith("#[", i):
            # An attribute opener, not a hash comment.
            prev, word = "[", ""
            i += 2
            continue
        if ext == ".php" and line[i] == "#":
            segments.append((base + i + 1, line[i + 1:]))
            return segments, None
        if ext == ".php" and line.startswith("<<<", i):
            match = re.match(
                r"<<<[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", line[i:]
            )
            if match:
                state["slash_heredoc"] = (
                    match.group(2), match.group(1) != "'"
                )
                prev, word = '"', ""
                i += match.end()
                continue
        if ext == ".swift" and line[i] == "#":
            raw = re.match(r'(#+)("|/)', line[i:])
            if raw:
                hashes, opener = raw.groups()
                if opener == '"':
                    stack.append(_string_frame(
                        '"' + hashes, False,
                        ("\\" + hashes + "(",), ")"
                    ))
                    prev, word = '"', ""
                    i += raw.end()
                    continue
                end = line.find("/" + hashes, i + raw.end())
                if end >= 0:
                    prev, word = '"', ""
                    i = end + 1 + len(hashes)
                    continue
        if ext in GROOVY_EXTS and line.startswith("$/", i):
            stack.append(_string_frame(
                "/$", True, ("${",), "}", ("$$",)
            ))
            prev, word = '"', ""
            i += 2
            continue
        if line[i] == "/" and not block_only and (
            ext in JS_EXTS or ext in GROOVY_EXTS or ext == ".swift"
        ):
            # Regex and slashy literals hold quotes and markers as
            # data; division follows a value.
            if word in REGEX_WORDS or prev == "" \
                    or prev in "(,=:[!&|?{};+-*%<>^~":
                if ext in GROOVY_EXTS:
                    # A slashy string interpolates ${ } and may
                    # span lines; scan it as a string frame.
                    stack.append(_string_frame(
                        "/", True, ("${",), "}"
                    ))
                    prev, word = '"', ""
                    i += 1
                    continue
                j = i + 1
                in_class = False
                closed = False
                while j < len(line):
                    char = line[j]
                    if char == "\\":
                        j += 2
                        continue
                    if char == "[":
                        in_class = True
                    elif char == "]":
                        in_class = False
                    elif char == "/" and not in_class:
                        closed = True
                        j += 1
                        break
                    j += 1
                if closed:
                    while j < len(line) and line[j].isalpha():
                        j += 1
                    prev, word = '"', ""
                    i = j
                    continue
        raw = re.match(r"(?:br|cr|r)(#*)\"", line[i:]) \
            if ext == ".rs" else None
        if raw and (i == 0 or not (line[i - 1].isalnum()
                                   or line[i - 1] == "_")):
            stack.append(_string_frame('"' + raw.group(1), False))
            prev, word = '"', ""
            i += raw.end()
            continue
        raw_cpp = re.match(
            r'(?:u8|u|U|L)?R"([^()\\ ]{0,16})\(', line[i:]
        ) if ext in (".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx") \
            else None
        if raw_cpp and (i == 0 or not (line[i - 1].isalnum()
                                       or line[i - 1] == "_")):
            stack.append(_string_frame(
                ")" + raw_cpp.group(1) + '"', False
            ))
            prev, word = '"', ""
            i += raw_cpp.end()
            continue
        if ext in TEXT_BLOCK_EXTS and line.startswith('"""', i):
            interps = _interp_for(ext, '"', line, i)
            stack.append(_string_frame(
                '"""', ext not in (".kt", ".kts"), interps,
                ")" if ext == ".swift" else "}",
                ("$$",) if ext == ".scala" and interps else (),
            ))
            prev, word = '"', ""
            i += 3
            continue
        if ext in GROOVY_EXTS and line.startswith("'" * 3, i):
            stack.append(_string_frame("'" * 3, True))
            prev, word = '"', ""
            i += 3
            continue
        if line[i] == '"':
            interps = _interp_for(ext, '"', line, i)
            stack.append(_string_frame(
                '"', True, interps,
                ")" if ext == ".swift" else "}",
                ("$$",) if ext == ".scala" and interps else (),
            ))
            prev, word = '"', ""
            i += 1
            continue
        if line[i] == "`" and (ext in TEMPLATE_STRING_EXTS
                               or ext == ".php"):
            stack.append(_string_frame(
                "`", ext != ".go", _interp_for(ext, "`", line, i)
            ))
            prev, word = '"', ""
            i += 1
            continue
        if line[i] == "'":
            if ext in SINGLE_STRING_EXTS:
                stack.append(_string_frame(
                    "'", True, _interp_for(ext, "'", line, i)
                ))
                prev, word = '"', ""
                i += 1
                continue
            char = CHAR_RE.match(line[i:]) if ext in CHAR_EXTS else None
            if char:
                prev, word = '"', ""
                i += char.end()
                continue
        char = line[i]
        if char.isalnum() or char in "_$":
            word += char
            prev = char
        elif char not in " \t":
            prev, word = char, ""
        i += 1
    # A plain string carries to the next line only where the
    # language allows it; text blocks, templates and raw strings do.
    if stack and stack[-1][0] == "string" \
            and stack[-1][1] in ('"', "'") \
            and ext not in (".rs", ".php"):
        stack.pop()
    return segments, None


def html_segments(ext, line, state):
    """Comment segments for <!-- --> syntax, with offsets.

    Fenced code blocks and code spans in Markdown are examples, not
    comments. Script and style bodies scan with their own syntax;
    CDATA bodies are data. Astro frontmatter scans as script, and
    Astro, Svelte and Vue template expressions scan as code.
    """
    markdown = ext in (".md", ".markdown")
    if ext == ".astro":
        if state["frontmatter"] == "maybe":
            if line.strip() == "---":
                state["frontmatter"] = "front"
                return []
            state["frontmatter"] = "template"
        elif state["frontmatter"] == "front":
            if line.strip() == "---":
                state["frontmatter"] = "template"
                return []
            return slash_segments(".ts", line, state)[0]
    if markdown and not state["html"] and not state["html_mode"] \
            and not state["cdata"]:
        fence = re.match(r"\s*(```+|~~~+)", line)
        if fence:
            marker = fence.group(1)
            current = state["fence"]
            if current and marker[0] == current[0] \
                    and len(marker) >= len(current):
                state["fence"] = None
            elif not current:
                state["fence"] = marker
            return []
        if state["fence"]:
            return []
    segments = []
    pos = 0
    while pos < len(line):
        if state["html_expr"]:
            found, stop = slash_segments(
                ".ts", line[pos:], state, stop_brace=True
            )
            segments.extend((pos + off, text) for off, text in found)
            if stop is None:
                break
            state["html_expr"] = False
            pos += stop + 1
            continue
        if state["cdata"]:
            end = line.find("]]>", pos)
            if end < 0:
                break
            state["cdata"] = False
            pos = end + 3
            continue
        if state["html_mode"]:
            mode = state["html_mode"]
            close_tag = "</script>" if mode == "slash" else "</style>"
            end = line.lower().find(close_tag, pos)
            content = line[pos:end] if end >= 0 else line[pos:]
            body_ext = ".js" if mode == "slash" else ".css"
            found, _ = slash_segments(
                body_ext, content, state, block_only=mode == "block"
            )
            segments.extend((pos + off, text) for off, text in found)
            if end < 0:
                break
            state["html_mode"] = None
            pos = end + len(close_tag)
            continue
        if state["html"]:
            end = line.find("-->", pos)
            if end < 0:
                segments.append((pos, line[pos:]))
                break
            segments.append((pos, line[pos:end]))
            state["html"] = False
            pos = end + 3
            continue
        comment_idx = line.find("<!--", pos)
        cdata_idx = line.find("<![CDATA[", pos)
        tag = re.search(r"<(script|style)\b[^>]*>", line[pos:], re.I)
        tag_idx = pos + tag.start() if tag else -1
        tick_idx = line.find("`", pos) if markdown else -1
        expr_idx = -1
        if ext in (".astro", ".svelte"):
            expr_idx = line.find("{", pos)
        elif ext == ".vue":
            expr_idx = line.find("{{", pos)
        starts = [idx for idx in (comment_idx, cdata_idx, tag_idx,
                                  tick_idx, expr_idx) if idx >= 0]
        if not starts:
            break
        first = min(starts)
        if first == tick_idx:
            run = re.match(r"`+", line[first:]).group(0)
            close = re.search(
                r"(?<!`)" + run + r"(?!`)", line[first + len(run):]
            )
            if not close:
                break
            pos = first + len(run) + close.end()
            continue
        if first == cdata_idx:
            state["cdata"] = True
            pos = first + len("<![CDATA[")
            continue
        if first == tag_idx:
            if not tag.group(0).endswith("/>"):
                state["html_mode"] = (
                    "slash" if tag.group(1).lower() == "script"
                    else "block"
                )
            pos = pos + tag.end()
            continue
        if first == expr_idx:
            state["html_expr"] = True
            state["expr_depth"] = 2 if ext == ".vue" else 1
            pos = first + (2 if ext == ".vue" else 1)
            continue
        state["html"] = True
        pos = first + 4
    return segments


def _marker_starts(line, idx, marker, rule):
    if rule == "line":
        return line[:idx].strip() == ""
    if idx == 0:
        return True
    prev = line[idx - 1]
    if rule == "any":
        return prev != "\\"
    return prev in " \t;|&()"


# Block comment forms inside line-marker kinds:
# subkind -> (opener, closer, nests, closer-at-line-start)
BLOCK_FORMS = {
    "lua": ("--[[", "]]", False, False),
    "haskell": ("{-", "-}", True, False),
    "sql": ("/*", "*/", False, False),
    "julia": ("#=", "=#", True, False),
    "powershell": ("<#", "#>", False, False),
    "jinja": ("{#", "#}", False, False),
    "erb": ("<%#", "%>", False, False),
    "mustache": ("{{!", "}}", False, False),
    "gotmpl": ("{{/*", "*/}}", False, False),
    "adoc": ("////", "////", False, True),
    "ruby": ("=begin", "=end", False, True),
    "perl": ("=", "=cut", False, True),
}


def _arithmetic(line, i):
    """True when position i sits inside (( )) arithmetic."""
    prefix = line[:i]
    return prefix.count("((") > prefix.count("))")


def _shell_heredoc(line, i):
    """(delimiter, strip, end) for a shell heredoc at i, or None.

    The delimiter is the word after << with quoting removed, so
    <<123, <<EOF-1, <<'E OF' and <<\\EOF all name their delimiter
    exactly. Strip is "tabs" for <<-, else "".
    """
    pos = i + 2
    strip = ""
    if pos < len(line) and line[pos] == "-":
        strip = "tabs"
        pos += 1
    while pos < len(line) and line[pos] in " \t":
        pos += 1
    delim = []
    while pos < len(line):
        char = line[pos]
        if line.startswith(("$(", "${"), pos) or (
            char in "<>" and line[pos + 1:pos + 2] == "("
        ):
            closer = ")" if line[pos + 1] == "(" else "}"
            depth = 0
            start = pos
            while pos < len(line):
                if line[pos] == line[start + 1]:
                    depth += 1
                elif line[pos] == closer:
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
            delim.append(line[start:pos])
            continue
        if char in " \t;|&<>()":
            break
        if char == "`":
            end = line.find("`", pos + 1)
            if end < 0:
                return None
            delim.append(line[pos:end + 1])
            pos = end + 1
            continue
        if char == "$" and line[pos + 1:pos + 2] in ("'", '"'):
            pos += 1
            char = line[pos]
        if char == "'":
            end = line.find("'", pos + 1)
            if end < 0:
                return None
            delim.append(line[pos + 1:end])
            pos = end + 1
            continue
        if char == '"':
            pos += 1
            while pos < len(line) and line[pos] != '"':
                if line[pos] == "\\" and pos + 1 < len(line) \
                        and line[pos + 1] in '"\\$`':
                    pos += 1
                delim.append(line[pos])
                pos += 1
            if pos >= len(line):
                return None
            pos += 1
            continue
        if char == "\\":
            if pos + 1 >= len(line):
                return None
            delim.append(line[pos + 1])
            pos += 2
            continue
        delim.append(char)
        pos += 1
    if not delim:
        return None
    return "".join(delim), strip, pos


def _script_heredoc(line, i, perl):
    """(delimiter, strip, end) for a Ruby or Perl heredoc at i.

    Identifiers may be lowercase; a quoted delimiter may hold
    spaces. Ruby <<- and <<~ and Perl <<~ allow an indented
    closing marker, reported as strip "space".
    """
    pos = i + 2
    strip = ""
    if pos < len(line) and line[pos] == "~":
        strip = "space"
        pos += 1
    elif not perl and pos < len(line) and line[pos] == "-":
        strip = "space"
        pos += 1
    if pos < len(line) and line[pos] in "'\"`":
        end = line.find(line[pos], pos + 1)
        if end < 0:
            return None
        return line[pos + 1:end], strip, end + 1
    if perl and pos < len(line) and line[pos] == "\\":
        pos += 1
    match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", line[pos:])
    if not match:
        return None
    return match.group(0), strip, pos + match.end()


PAIRED = {"(": ")", "[": "]", "{": "}", "<": ">"}
# Words after which a slash starts a regex literal in Ruby and Perl.
SCRIPT_REGEX_WORDS = REGEX_WORDS | {
    "if", "unless", "while", "until", "when", "and", "or", "not",
    "elsif", "begin", "rescue", "then",
}


def _consume_delimited(line, start, opener, closer):
    """(end, closed, depth) for a delimited literal body at start."""
    depth = 1
    i = start
    while i < len(line):
        char = line[i]
        if char == "\\":
            i += 2
            continue
        if opener in PAIRED and char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return i + 1, True, 0
        i += 1
    return len(line), False, depth


def _consume_regex(line, start):
    """(end, closed) for a regex body at start, classes included."""
    i = start
    in_class = False
    while i < len(line):
        char = line[i]
        if char == "\\":
            i += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            return i + 1, True
        i += 1
    return len(line), False


def marker_segments(detail, line, state):
    """Comment segments for line-marker syntax.

    Quoted strings are tracked so a marker inside one is not a
    comment. An apostrophe inside a word (don't, it's) never opens a
    string, so it cannot pair with a later apostrophe and swallow
    the comment marker between them. Heredoc bodies and multiline
    strings carry no comments.
    """
    markers, rule, subkind = detail
    subkinds = set(subkind.split("+")) if subkind else set()
    base = 0
    if state["ended"]:
        return []
    if state["literal_close"] is not None:
        opener, closer, depth, escapes, line_start = \
            state["literal_close"]
        if line_start:
            if not line.startswith(closer):
                return []
            state["literal_close"] = None
            base += len(closer)
            line = line[len(closer):]
            if not line.strip():
                return []
        else:
            i = 0
            while i < len(line):
                if escapes and line[i] == "\\":
                    i += 2
                    continue
                if opener in PAIRED and line[i] == opener:
                    depth += 1
                    i += 1
                    continue
                if line.startswith(closer, i):
                    depth -= 1
                    i += len(closer)
                    if depth == 0:
                        break
                    continue
                i += 1
            if depth > 0:
                state["literal_close"] = (
                    opener, closer, depth, escapes, line_start
                )
                return []
            state["literal_close"] = None
            base += i
            line = line[i:]
            if not line.strip():
                return []
    if state["heredocs"]:
        delim, strip = state["heredocs"][0]
        if strip == "tabs":
            probe = line.lstrip("\t")
        elif strip == "space":
            probe = line.lstrip(" \t")
        else:
            probe = line
        if probe == delim:
            state["heredocs"].pop(0)
        return []
    if state["triple"] is not None:
        end = line.find(state["triple"] * 3)
        if end < 0:
            return []
        state["triple"] = None
        base += end + 3
        line = line[end + 3:]
        if not line.strip():
            return []
    if subkinds & {"ruby", "perl"} \
            and state["marker_block"] is None \
            and state["marker_string"] is None \
            and line.strip() in ("__END__", "__DATA__"):
        state["ended"] = True
        return []
    segments = []
    if state["marker_block"] is not None:
        opener, closer, nests, line_close = state["marker_block"]
        if line_close:
            if line.startswith(closer):
                state["marker_block"] = None
                return segments
            segments.append((base, line))
            return segments
        if opener in ("{{/*", "{{!"):
            closer_re = r"\*/[ \t]*-?\}\}" if opener == "{{/*" \
                else r"-{0,2}~?\}\}"
            match = re.search(closer_re, line)
            if not match:
                segments.append((base, line))
                return segments
            segments.append((base, line[:match.start()]))
            state["marker_block"] = None
            state["marker_depth"] = 0
            rest = line[match.end():]
            if not rest.strip():
                return segments
            segments.extend(
                (base + match.end() + off, text)
                for off, text in marker_segments(detail, rest, state)
            )
            return segments
        pos = 0
        while True:
            end = line.find(closer, pos)
            if end < 0:
                if nests:
                    state["marker_depth"] += line.count(opener, pos)
                segments.append((base + pos, line[pos:]))
                return segments
            if nests:
                nested = line.find(opener, pos)
                if 0 <= nested < end:
                    state["marker_depth"] += 1
                    pos = nested + len(opener)
                    continue
            segments.append((base + pos, line[pos:end]))
            state["marker_depth"] -= 1
            pos = end + len(closer)
            if state["marker_depth"] <= 0:
                state["marker_block"] = None
                base += pos
                line = line[pos:]
                break
        if not line.strip():
            return segments
    block_forms = sorted(
        (BLOCK_FORMS[k] for k in subkinds if k in BLOCK_FORMS),
        key=lambda form: -len(form[0]),
    )
    string, string_escapes = state["marker_string"] or (None, "")
    literal_next = False
    i = 0
    while i < len(line):
        char = line[i]
        if string is not None:
            if string_escapes and char == string_escapes:
                i += 2
                continue
            if char == string:
                if string == "'" and line.startswith("''", i) \
                        and not subkinds & {"shell", "ruby", "perl"}:
                    i += 2
                    continue
                string = None
            i += 1
            continue
        if "lua" in subkinds and line.startswith("--[", i):
            match = re.match(r"--\[(=*)\[", line[i:])
            if match:
                closer = "]" + match.group(1) + "]"
                rest = line[i + match.end():]
                end = rest.find(closer)
                if end < 0:
                    segments.append((base + i + match.end(), rest))
                    state["marker_block"] = ("--[[", closer, False, False)
                    state["marker_depth"] = 1
                    return segments
                segments.append(
                    (base + i + match.end(), rest[:end])
                )
                i += match.end() + end + len(closer)
                continue
        if "cmake" in subkinds and line.startswith("#[", i):
            match = re.match(r"#\[(=*)\[", line[i:])
            if match:
                closer = "]" + match.group(1) + "]"
                rest = line[i + match.end():]
                end = rest.find(closer)
                if end < 0:
                    segments.append((base + i + match.end(), rest))
                    state["marker_block"] = ("#[[", closer, False, False)
                    state["marker_depth"] = 1
                    return segments
                segments.append((base + i + match.end(), rest[:end]))
                i += match.end() + end + len(closer)
                continue
        consumed = False
        for block_form in block_forms:
            opener, closer, nests, line_close = block_form
            if opener in ("{{/*", "{{!"):
                opener_re = r"\{\{-?[ \t]*/\*" if opener == "{{/*" \
                    else r"\{\{~?!~?-{0,2}"
                closer_re = r"\*/[ \t]*-?\}\}" if opener == "{{/*" \
                    else r"-{0,2}~?\}\}"
                match = re.match(opener_re, line[i:])
                if not match:
                    continue
                rest = line[i + match.end():]
                close = re.search(closer_re, rest)
                if close is None:
                    segments.append((base + i + match.end(), rest))
                    state["marker_block"] = block_form
                    state["marker_depth"] = 1
                    return segments
                segments.append(
                    (base + i + match.end(), rest[:close.start()])
                )
                i += match.end() + close.end()
                consumed = True
                break
            opens = False
            if line_close:
                opens = i == 0 and line.startswith(opener) and (
                    "ruby" in subkinds or "adoc" in subkinds
                    or re.match(r"=[A-Za-z]", line) is not None
                )
            elif line.startswith(opener, i):
                opens = True
            if not opens:
                continue
            rest = line[i + len(opener):]
            if line_close:
                segments.append((base + i + len(opener), rest))
                state["marker_block"] = block_form
                state["marker_depth"] = 1
                return segments
            depth = 1
            pos = 0
            while depth:
                end = rest.find(closer, pos)
                if end < 0:
                    if nests:
                        depth += rest.count(opener, pos)
                    segments.append((base + i + len(opener), rest))
                    state["marker_block"] = block_form
                    state["marker_depth"] = depth
                    return segments
                if nests:
                    nested = rest.find(opener, pos)
                    if 0 <= nested < end:
                        depth += 1
                        pos = nested + len(opener)
                        continue
                depth -= 1
                pos = end + len(closer)
            segments.append(
                (base + i + len(opener), rest[:pos - len(closer)])
            )
            i += len(opener) + pos
            consumed = True
            break
        if consumed:
            continue
        if "shell" in subkinds and line.startswith("<<<", i):
            i += 3
            continue
        if subkinds & {"shell", "ruby", "perl", "dockerfile"} \
                and line.startswith("<<", i):
            parsed = None
            if subkinds & {"shell", "dockerfile"}:
                if not _arithmetic(line, i):
                    parsed = _shell_heredoc(line, i)
            elif i == 0 or line[i - 1] in " \t=([,;|&":
                parsed = _script_heredoc(line, i, "perl" in subkinds)
            if parsed is not None:
                delim, strip, end = parsed
                state["pending_heredocs"].append((delim, strip))
                i = end
                continue
        # Delimited literals hold markers and quotes as data:
        # regexes, percent and sigil literals, long brackets,
        # dollar-quoted bodies, here-strings.
        if literal_next or char in "/%~$[@\\" or (
            subkinds & {"ruby", "perl", "elixir"}
            and not char.isalnum() and char not in " \t'\""
        ) or ("r" in subkinds and char in "rR"):
            prefix = line[:i].rstrip()
            prev_char = prefix[-1] if prefix else ""
            word_match = re.search(r"[A-Za-z_][A-Za-z0-9_]*$", prefix)
            prev_word = word_match.group(0) if word_match else ""
            literal = None
            if literal_next:
                literal_next = False
                if not char.isalnum() and char not in " \t":
                    end, closed, depth = _consume_delimited(
                        line, i + 1, char, PAIRED.get(char, char)
                    )
                    literal = (end, closed, char,
                               PAIRED.get(char, char), depth, True,
                               False)
            elif "erlang" in subkinds and char == "$" \
                    and i + 1 < len(line):
                i += 2
                continue
            elif "powershell" in subkinds and char == "@" \
                    and line[i + 1:i + 2] in ("'", '"') \
                    and not line[i + 2:].strip():
                state["literal_close"] = (
                    "", line[i + 1] + "@", 1, False, True
                )
                break
            elif "percent" in subkinds and line.startswith("\\verb", i):
                pos = i + 5
                if line[pos:pos + 1] == "*":
                    pos += 1
                delim = line[pos:pos + 1]
                end = line.find(delim, pos + 1) if delim else -1
                if end >= 0 and not delim.isalpha():
                    i = end + 1
                    continue
            elif subkinds & {"lua", "cmake"} and char == "[":
                match = re.match(r"\[(=*)\[", line[i:])
                if match:
                    closer = "]" + match.group(1) + "]"
                    end = line.find(closer, i + match.end())
                    if end < 0:
                        state["literal_close"] = (
                            "", closer, 1, False, False
                        )
                        break
                    i = end + len(closer)
                    continue
            elif "sql" in subkinds and char == "$":
                match = re.match(
                    r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", line[i:]
                )
                if match:
                    tag = match.group(0)
                    end = line.find(tag, i + match.end())
                    if end < 0:
                        state["literal_close"] = (
                            "", tag, 1, False, False
                        )
                        break
                    i = end + len(tag)
                    continue
            elif "r" in subkinds and char in "rR":
                match = re.match(r'[rR]"(-*)([(\[{])', line[i:])
                if match:
                    closer = PAIRED[match.group(2)] + match.group(1) \
                        + '"'
                    end = line.find(closer, i + match.end())
                    if end < 0:
                        state["literal_close"] = (
                            "", closer, 1, False, False
                        )
                        break
                    i = end + len(closer)
                    continue
            elif "elixir" in subkinds and char == "~":
                match = re.match(
                    r"~[A-Za-z](" + '"' * 3 + r"|" + "'" * 3
                    + r"|[^A-Za-z0-9 	])", line[i:]
                )
                if match:
                    delim = match.group(1)
                    if len(delim) == 3:
                        end = line.find(delim, i + match.end())
                        if end < 0:
                            state["literal_close"] = (
                                "", delim, 1, False, False
                            )
                            break
                        i = end + 3
                    else:
                        end, closed, depth = _consume_delimited(
                            line, i + match.end(), delim,
                            PAIRED.get(delim, delim),
                        )
                        literal = (end, closed, delim,
                                   PAIRED.get(delim, delim), depth,
                                   True, True)
                    if literal is None:
                        while i < len(line) and line[i].islower():
                            i += 1
                        continue
            elif "ruby" in subkinds and char == "%":
                match = re.match(
                    r"%([qQwWiIrsx])?([^A-Za-z0-9 \t])", line[i:]
                )
                if match and (match.group(1) or not prefix
                              or prev_char in "(,=:[!&|?{};+-*<>^~"
                              or prev_word in SCRIPT_REGEX_WORDS):
                    delim = match.group(2)
                    end, closed, depth = _consume_delimited(
                        line, i + match.end(), delim,
                        PAIRED.get(delim, delim),
                    )
                    literal = (end, closed, delim,
                               PAIRED.get(delim, delim), depth, True,
                               match.group(1) == "r")
            elif "perl" in subkinds and prev_word in (
                "q", "qq", "qw", "qx", "qr", "m", "s", "y", "tr"
            ) and prefix.endswith(prev_word) \
                    and not char.isalnum() and char not in " \t'\"" \
                    and prefix[:-len(prev_word)][-1:] not in "$@%>":
                if char == "/":
                    end, closed = _consume_regex(line, i + 1)
                    depth = 1
                else:
                    end, closed, depth = _consume_delimited(
                        line, i + 1, char, PAIRED.get(char, char)
                    )
                if prev_word in ("s", "y", "tr"):
                    literal_next = True
                literal = (end, closed, char, PAIRED.get(char, char),
                           depth, True, prev_word in ("m", "qr"))
            elif "awk" in subkinds and char == "/":
                if not prefix or prev_char in "(,=:[!&|?{};+-*%<>^~@" \
                        or prev_word in (
                            "print", "printf", "return", "case",
                            "if", "while", "for", "else", "do",
                        ):
                    end, closed = _consume_regex(line, i + 1)
                    literal = (end, closed, "/", "/", 1, True, False)
            elif subkinds & {"ruby", "perl"} and char == "/":
                if not prefix or prev_word in SCRIPT_REGEX_WORDS \
                        or prev_char in "(,=:[!&|?{};+-*%<>^~":
                    end, closed = _consume_regex(line, i + 1)
                    literal = (end, closed, "/", "/", 1, True, True)
            if literal is not None:
                end, closed, opener, closer, depth, escapes, flags = \
                    literal
                if not closed:
                    state["literal_close"] = (
                        opener, closer, depth, escapes, False
                    )
                    break
                i = end
                if flags:
                    while i < len(line) and line[i].isalpha():
                        i += 1
                continue
        matched = None
        for marker in markers:
            if line.startswith(marker, i) \
                    and _marker_starts(line, i, marker, rule):
                matched = marker
                break
        if matched is not None:
            segments.append(
                (base + i + len(matched), line[i + len(matched):])
            )
            break
        if char in "'\"":
            if ((char == '"' and subkinds & {"python", "toml", "julia",
                                             "elixir"})
                    or (char == "'" and subkinds & {"python", "toml",
                                                    "elixir"})) \
                    and line.startswith(char * 3, i):
                end = line.find(char * 3, i + 3)
                if end < 0:
                    state["triple"] = char
                    break
                i = end + 3
                continue
            if subkinds & {"percent", "vim"}:
                i += 1
                continue
            if char == "'" and i > 0 and (line[i - 1].isalnum()
                                          or line[i - 1] in "_."):
                prefix = re.search(
                    r"(?:^|[^A-Za-z0-9_])(?:r|b|f|u|rb|br|rf|fr|bf|fb)$",
                    line[:i],
                    re.I,
                )
                if not ("python" in subkinds and prefix):
                    i += 1
                    continue
            string = char
            if char == '"':
                string_escapes = "`" if "powershell" in subkinds else "\\"
            elif i > 0 and line[i - 1] == "$":
                string_escapes = "\\"
            elif subkinds & {"python", "ruby", "perl", "julia", "fish",
                             "elixir", "r", "erlang", "haskell"}:
                string_escapes = "\\"
            elif "sql" in subkinds and i > 0 \
                    and line[i - 1] in "Ee" \
                    and (i < 2 or not line[i - 2].isalnum()):
                string_escapes = "\\"
            else:
                string_escapes = ""
            i += 1
            continue
        i += 1
    if state["pending_heredocs"]:
        state["heredocs"].extend(state["pending_heredocs"])
        state["pending_heredocs"] = []
    carry = subkinds & {"shell", "ruby", "perl", "yaml", "powershell",
                        "fish", "elixir", "r", "sql", "erlang"}
    if string is not None and (
        carry or ("julia" in subkinds and string == '"')
    ):
        state["marker_string"] = (string, string_escapes)
    else:
        state["marker_string"] = None
    return segments


def new_state():
    return {
        "block": 0,
        "html": False,
        "fence": None,
        "triple": None,
        "heredocs": [],
        "pending_heredocs": [],
        "marker_block": None,
        "marker_depth": 0,
        "slash_stack": [],
        "marker_string": None,
        "slash_heredoc": None,
        "heredoc_depth": 0,
        "heredoc_state": None,
        "literal_close": None,
        "html_mode": None,
        "html_expr": False,
        "expr_depth": 0,
        "frontmatter": "maybe",
        "cdata": False,
        "ended": False,
        "parts": None,
    }


def comment_segments(kind, line, state):
    """Return (offset, text) comment segments in textual order."""
    if kind is None:
        return []
    family, detail = kind
    if family == "slash":
        return slash_segments(detail, line, state)[0]
    if family == "block":
        return slash_segments(detail, line, state, block_only=True)[0]
    if family == "html":
        return html_segments(detail, line, state)
    if family == "composite":
        # Template comments and the inner kind scan the same line,
        # each with its own state; offsets join them in the order
        # they appear on the line.
        if state["parts"] is None:
            state["parts"] = [new_state() for _ in detail]
        segments = []
        for part, part_state in zip(detail, state["parts"]):
            segments.extend(comment_segments(part, line, part_state))
        segments.sort(key=lambda segment: segment[0])
        return segments
    return marker_segments(detail, line, state)


def _unquote_path(target):
    if not (target.startswith('"') and target.endswith('"')
            and len(target) > 1):
        return target
    raw = target[1:-1]
    escapes = {
        "a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11,
        "\\": 92, '"': 34,
    }
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in "01234567":
                j = i + 1
                while j < len(raw) and j < i + 4 \
                        and raw[j] in "01234567":
                    j += 1
                out.append(int(raw[i + 1:j], 8))
                i = j
                continue
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            out.extend(nxt.encode("utf-8"))
            i += 2
            continue
        out.extend(raw[i].encode("utf-8"))
        i += 1
    return out.decode("utf-8", "replace")


# Comment delimiters inside a segment and decoration at its ends
# (///, //!, ##, ;;;, %%%, /*!, trailing !) are not phrase text.
SEGMENT_DELIMITERS = (
    "{#-", "-#}", "{#", "#}", "<%#-", "-%>", "<%#", "%>",
    "{{!--", "--}}", "{{!", "}}", "<!--", "-->", "/*", "*/",
    "//", "--[[", "]]", "{-", "-}", "#=", "=#", "<#", "#>",
)
# A trailing ! or ? stays: it ends a sentence between segments.
LEADING_DECORATION_RE = re.compile(
    r"^[\s/!#;%\"\'*=+<>~,:()\[\]{}?`|^_\u2022\u00b7\u2023\u25e6"
    r"\u25aa\u2013\u2014-]+"
)
TRAILING_DECORATION_RE = re.compile(
    r"[\s/#;%\"\'*=+<>~,:()\[\]{}^`|^_\u2022\u00b7\u2023\u25e6"
    r"\u25aa\u2013\u2014-]+$"
)


def clean_segment(segment):
    text = segment
    for token in SEGMENT_DELIMITERS:
        text = text.replace(token, " ")
    text = text.strip()
    while True:
        stripped = TRAILING_DECORATION_RE.sub(
            "", LEADING_DECORATION_RE.sub("", text)
        ).strip()
        if stripped == text:
            return text
        text = stripped


SCRIPT_EXTS = {
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".py", ".rb", ".pl",
    ".pm", ".ps1", ".ex", ".exs", ".tcl", ".awk", ".jl", ".r",
    ".php", ".groovy", ".lua", ".erl", ".hrl", ".js", ".mjs",
    ".cjs", ".ts", ".mts", ".cts",
}
SCRIPT_NAMES = {
    ".bashrc", ".zshrc", ".bash_profile", ".zprofile", ".profile",
}


def _is_script_path(path):
    name = path.rsplit("/", 1)[-1]
    dot = name.rfind(".")
    ext = name[dot:].lower() if dot > 0 else ""
    return ext in SCRIPT_EXTS or name in SCRIPT_NAMES


def scan_diff(diff):
    """Return findings as (path, new-line-number, pattern, comment)."""
    findings = []
    seen = set()

    def add(path, line_no, name, comment):
        key = (path, line_no, name)
        if key not in seen:
            seen.add(key)
            clean = "".join(
                char if char.isprintable() or char == "\t" else "?"
                for char in comment.strip()
            )
            findings.append((path, line_no, name, clean))

    path = None
    kind = None
    state = new_state()
    new_line = 0
    in_hunk = False
    # Comment lines of the current file, for the wrapped scan:
    # (line number, added, text). A line without a comment breaks
    # the run, recorded as None.
    comment_lines = []

    def flush_wrapped():
        run = []
        for entry in comment_lines + [None]:
            if entry is not None and (
                not run or entry[0] == run[-1][0] + 1
            ):
                run.append(entry)
                continue
            if len(run) > 1 and path is not None:
                joined = " ".join(entry[2] for entry in run)
                offsets = []
                pos = 0
                for entry in run:
                    offsets.append((pos, pos + len(entry[2])))
                    pos += len(entry[2]) + 1
                for name, pattern in PATTERNS:
                    for match in pattern.finditer(normalize(joined)):
                        hit = [
                            run[k] for k, (lo, hi) in enumerate(offsets)
                            if match.start() < hi and match.end() > lo
                        ]
                        if len(hit) < 2:
                            continue
                        added = [entry for entry in hit if entry[1]]
                        if added:
                            add(path, added[0][0], name,
                                joined[match.start():match.end()])
            run = [entry] if entry is not None else []

    for raw in diff.splitlines():
        if raw.startswith("diff --git "):
            flush_wrapped()
            comment_lines = []
            path = None
            kind = None
            state = new_state()
            in_hunk = False
            continue
        if not in_hunk and raw.startswith("+++ "):
            flush_wrapped()
            target = _unquote_path(raw[4:].strip())
            path = target[2:] if target.startswith("b/") else None
            kind = comment_kind(path) if path else None
            state = new_state()
            comment_lines = []
            continue
        if raw.startswith("@@ "):
            match = re.search(r"\+(\d+)", raw)
            new_line = int(match.group(1)) if match else 0
            in_hunk = True
            comment_lines.append(None)
            continue
        if path is None or not in_hunk:
            continue
        if raw == "":
            comment_lines.append(None)
            new_line += 1
            continue
        if raw[0] not in "+- ":
            continue
        if raw[0] == "-":
            continue
        text = raw[1:]
        added = raw[0] == "+"
        if new_line == 1 and text.startswith("#!"):
            # A #! line skips only as a recognised shebang or in a
            # script kind; elsewhere it is a plain comment.
            recognised = shebang_kind(text)
            if kind is None and recognised is not None:
                kind = recognised
            if recognised is not None or (
                path is not None and _is_script_path(path)
            ):
                comment_lines.append(None)
                new_line += 1
                continue
        segments = [
            text for _, text in comment_segments(kind, text, state)
        ]
        skipped = path in SKIP_FILES or path.startswith(SKIP_PREFIXES)
        if added and not skipped:
            for segment in segments:
                for name, pattern in PATTERNS:
                    if pattern.search(normalize(segment)):
                        add(path, new_line, name, segment)
                        break
            if segments:
                joined = " ".join(
                    clean_segment(segment) for segment in segments
                )
                for name, pattern in PATTERNS:
                    if pattern.search(normalize(joined)):
                        add(path, new_line, name, joined)
        if segments and not skipped:
            text_joined = " ".join(
                clean_segment(segment) for segment in segments
            ).strip()
            comment_lines.append((new_line, added, text_joined))
        else:
            comment_lines.append(None)
        new_line += 1
    flush_wrapped()
    findings.sort(key=lambda finding: (finding[0], finding[1]))
    return findings


def self_test():
    cases = [
        # (path, added line, expected findings)
        ("src/a.rs", "// red on purpose", 1),
        ("src/a.rs", "// stays red until geectl is published", 1),
        ("src/a.rs", "// until the fix is merged upstream", 1),
        ("src/a.rs", "// pin this until 0.4.1 releases", 1),
        ("src/a.rs", "// hardcoded for now", 1),
        ("src/a.rs", "// interim shim", 1),
        ("src/a.rs", "// temporary directory for the root", 1),
        ("src/a.rs", "// workaround for the parser", 1),
        ("src/a.rs", "let x = 1; // workaround", 1),
        ("src/a.rs", "/* workaround */ let x = 1;", 1),
        ("src/a.rs", "// the root is removed after the build", 0),
        ("src/a.rs", "// waits until the build finishes", 0),
        ("src/a.rs", 'let s = "// workaround for now";', 0),
        ("src/a.rs", "let workaround = compute();", 0),
        ("src/a.rs", 'let u = "https://example.invalid/for-now";', 0),
        (".github/workflows/x.yml", "# temporary pin", 1),
        (".github/workflows/x.yml", "run: echo '# for now'", 0),
        ("docs/x.md", "This is a workaround for now.", 0),
        ("docs/x.md", "<!-- workaround -->", 1),
        ("man/buildcrab.1", '.\\" workaround', 0),
        ("src/a.rs", "/* outer /* inner */ workaround */", 1),
        ("src/a.rs", "// wait until ready. The crate is published", 0),
        # Hyphen and dash variants of the same phrases.
        ("src/a.rs", "// red-on-purpose", 1),
        ("src/a.rs", "// hardcoded for-now", 1),
        ("src/a.rs", "// work-around for the parser", 1),
        ("src/a.rs", "// work around for the parser", 1),
        ("src/a.rs", "// red\u2013on\u2013purpose", 1),
        ("src/a.rs", "// red until-published", 1),
        ("src/a.rs", "// well-known root layout", 0),
        # Apostrophes in hash-comment files never swallow the marker.
        (".github/workflows/x.yml", "name: don't # it's temporary", 1),
        ("scripts/x.sh", "echo don't # it's a workaround", 1),
        ("Cargo.toml", "name = \"don't\" # it's temporary", 1),
        ("scripts/x.py", "x = \"don't\"  # it's temporary", 1),
        (".github/workflows/x.yml", "name: don't panic", 0),
        (".github/workflows/x.yml", "name: 'it''s # fine' # clean", 0),
        ("scripts/x.sh", "echo 'a # b' # clean", 0),
        (".github/workflows/x.yml", "url: https://example.invalid/#temporary", 0),
        # Comment kinds by extension and name.
        ("pkg.spec", "# temporary pin", 1),
        ("Containerfile", "# temporary pin", 1),
        ("Dockerfile.test", "# temporary pin", 1),
        ("scripts/x.bash", "# temporary pin", 1),
        ("scripts/x.zsh", "# temporary pin", 1),
        ("scripts/x.fish", "# temporary pin", 1),
        ("scripts/x.rb", "# temporary pin", 1),
        ("scripts/x.pl", "# temporary pin", 1),
        ("CMakeLists.txt", "# temporary pin", 1),
        ("x.ini", "; temporary pin", 1),
        ("x.service", "# temporary pin", 1),
        ("x.xml", "<!-- temporary pin -->", 1),
        ("x.html", "<!-- temporary pin -->", 1),
        ("x.css", "/* temporary pin */", 1),
        ("x.cc", "// temporary pin", 1),
        ("x.tsx", "// temporary pin", 1),
        ("x.java", "// temporary pin", 1),
        ("x.sql", "-- temporary pin", 1),
        ("x.lua", "-- temporary pin", 1),
        ("x.tex", "% temporary pin", 1),
        ("x.jsonc", "// temporary pin", 1),
        ("PKGBUILD", "# temporary pin", 1),
        ("APKBUILD", "# temporary pin", 1),
        ("sub/.gitignore", "# temporary pin", 1),
        (".env.example", "# temporary pin", 1),
        ("docs/x.markdown", "<!-- temporary pin -->", 1),
        ("src/a.rs", '// "temporary" pin', 1),
        ("src/a.rs", "let c = '\"'; // temporary", 1),
        ("src/a.rs", 'let s = r#"// temporary"#;', 0),
        ("scripts/x.py", "x = r'# temporary'", 0),
        ("scripts/x.sh", "echo ${#temporary}", 0),
        ("CODEOWNERS", "* @team # temporary", 1),
        (".gitignore", "foo # temporary", 0),
        ("x.yml.j2", "{# temporary #}", 1),
        ("x.erb", "<%# temporary %>", 1),
        ("x.mustache", "{{! temporary }}", 1),
        ("x.php", "# temporary", 1),
        ("x.tex", "50\\% temporary", 0),
        ("Makefile", "VAR = a#temporary", 1),
        ("Dockerfile", "RUN echo hi#temporary", 0),
        ("x.json", '"note": "temporary pin"', 0),
        ("notes.txt", "temporary pin", 0),
        ("x.css", "// temporary pin", 0),
        ("src/a.rs", 'let _ = r"C:\\"; // temporary', 1),
        ("src/a.rs", 'let _ = br"C:\\"; // temporary', 1),
        ("src/a.rs", 'let _ = cr"C:\\"; // temporary', 1),
        ("src/a.rs", 'let s = r"// temporary";', 0),
        ("scripts/x.py", "s = 'it\\'s # temporary'", 0),
        ("scripts/x.py", "s = 'it\\'s'  # temporary", 1),
        ("scripts/x.rb", "s = 'it\\'s # temporary'", 0),
        ("scripts/x.rb", "s = 'it\\'s'  # temporary", 1),
        ("scripts/x.pl", "my $s = 'it\\'s # temporary';", 0),
        ("x.jl", "c = '\\'' # temporary", 1),
        ("scripts/x.fish", "echo 'it\\'s # temporary'", 0),
        ("x.ex", "s = 'it\\'s # temporary'", 0),
        ("x.r", "s <- 'it\\'s # temporary'", 0),
        ("scripts/x.sh", "echo 'it\\' # temporary", 1),
        ("Cargo.toml", "s = 'it\\' # temporary", 1),
        ("x.ps1", '$s = "a\\" # temporary', 1),
        ("x.ps1", '$s = "a`" # temporary" # clean', 0),
        # A phrase split across two comments on one line flags.
        ("src/a.rs", "/* For */ /* now */", 1),
        ("src/a.rs", "/* For */ // now", 1),
        ("docs/x.md", "<!-- For --> <!-- now -->", 1),
        ("x.yml.j2", "{# For #} {# now #}", 1),
        ("x.yml.j2", "# For {# now #}", 1),
        ("x.sql", "/* For */ -- now", 1),
        ("x.lua", "--[[For]] -- now", 1),
        ("x.hs", "{- For -} -- now", 1),
        ("x.jl", "#= For =# # now", 1),
        ("x.ps1", "<# For #> # now", 1),
        ("x.erb", "<%# For %> <%# now %>", 1),
        ("src/a.rs", "/* until ready. */ /* published */", 0),
        # Go-template trim-marker comments.
        ("x.tmpl", "{{- /* temporary */ -}}", 1),
        ("x.yaml.tmpl", "{{- /* temporary */ -}}", 1),
        ("x.tmpl", "{{- /* For */ -}} {{- /* now */ -}}", 1),
        ("x.hbs", "{{~! temporary ~}}", 1),
        # Dash and semicolon markers need no preceding space.
        ("x.lua", "x = 1--temporary", 1),
        ("x.sql", "SELECT 1--temporary", 1),
        ("x.hs", "x = 1--temporary", 1),
        ("x.elm", "x = 1--temporary", 1),
        ("x.lhs", "x = 1--temporary", 1),
        ("x.el", "(foo)bar;temporary", 1),
        ("x.asm", "mov ax, bx;temporary", 1),
        ("x.yml", "url: https://example.invalid/#temporary", 0),
        ("x.ini", "key=value;temporary", 0),
        # Template files scan the inner kind as well.
        ("x.html.j2", "<!-- temporary -->", 1),
        ("x.html.erb", "<!-- temporary -->", 1),
        ("x.html.hbs", "<!-- temporary -->", 1),
        ("x.rs.j2", "// temporary", 1),
        ("x.rs.j2", "// For {# now #}", 1),
        ("x.rs.j2", "{# For #} // now", 1),
        ("x.css.j2", "/* temporary */", 1),
        ("x.css.j2", "{# temporary #}", 1),
        ("x.hbs", "<!-- temporary -->", 1),
        ("x.erb", "<!-- temporary -->", 1),
        ("x.ejs", "<%# temporary %>", 1),
        # Regex and slashy literals hold quotes as data.
        ("x.js", 'let r = /"/; // temporary', 1),
        ("x.js", "let r = /'/; // temporary", 1),
        ("x.js", "let r = /[/]/; // temporary", 1),
        ("x.js", "let x = a / b; // temporary", 1),
        ("x.js", "let x = (a + b) / c; // temporary", 1),
        ("x.ts", 'const r = /"/; // temporary', 1),
        ("x.groovy", 'def r = /"/ // temporary', 1),
        ("x.groovy", "def r = $/\"/$ // temporary", 1),
        ("x.groovy", "def x = a / b // temporary", 1),
        ("x.groovy", "def s = 'a \" b' // temporary", 1),
        ("x.swift", 'let r = /"/; // temporary', 1),
        ("x.swift", 'let r = #/"/#; // temporary', 1),
        ("x.swift", 'let s = #"a " // temporary"#', 0),
        ("x.js", "<!-- temporary", 1),
        # PHP attributes are not hash comments.
        ("x.php", "#[Route(name: 'temporary')]", 0),
        ("x.php", "#[Route('/x')] // temporary", 1),
        ("x.php", "# [temporary]", 1),
        # Erlang percent comments track strings; TeX percent does not.
        ("x.erl", 'X = "100% temporary".', 0),
        ("x.erl", "X = 'a % temporary'.", 0),
        ("x.erl", 'X = $", % temporary', 1),
        ("x.erl", "% temporary", 1),
        ("x.tex", '% "temporary', 1),
        ("x.tex", r"\verb|% temporary| % clean", 0),
        # Delimited literals in marker kinds hold markers as data.
        ("scripts/x.rb", 's = /"/ # temporary', 1),
        ("scripts/x.rb", "s = /a # temporary/ # clean", 0),
        ("scripts/x.rb", "x = a / b # temporary", 1),
        ("scripts/x.rb", "s = %q{# temporary} # clean", 0),
        ("scripts/x.rb", "s = %w[a # temporary] # clean", 0),
        ("scripts/x.pl", 'my $r = qr/"/; # temporary', 1),
        ("scripts/x.pl", "my $s = q{# temporary}; # clean", 0),
        ("scripts/x.pl", "s{temporary}{x}; # clean", 0),
        ("scripts/x.pl", "my $v = $q{key}; # temporary", 1),
        ("x.ex", 's = ~r/"/ # temporary', 1),
        ("x.ex", "s = ~s{# temporary} # clean", 0),
        ("x.lua", "s = [==[ -- temporary ]==] -- clean", 0),
        ("x.sql", "SELECT $body$ -- temporary $body$; -- clean", 0),
        ("x.r", 's <- r"(a " # temporary )"', 0),
        ("x.css", "a { content: '/* temporary */'; }", 0),
        # Script and style bodies scan with their own syntax.
        ("x.html", "<script>// temporary</script>", 1),
        ("x.html", "<style>/* temporary */</style>", 1),
        ("x.xml", "<![CDATA[<!-- temporary -->]]>", 0),
        ("docs/x.md", "`<!-- temporary -->`", 0),
        ("docs/x.md", "`x` <!-- temporary -->", 1),
        ("x.vue", "<script>// temporary</script>", 1),
        # Composite segments join in textual order.
        ("x.html.j2", "<!-- For --> {# now #}", 1),
        ("x.css.j2", "/* For */ {# now #}", 1),
        ("x.html.erb", "<!-- For --> <%# now %>", 1),
        ("x.html.hbs", "<!-- For --> {{! now }}", 1),
        ("x.rs.j2", "/* For */ {# now #}", 1),
        ("x.md.j2", "<!-- For --> {# now #}", 1),
        ("x.erb", "<!-- For --> <%# now %>", 1),
        ("x.hbs", "<!-- For --> {{! now }}", 1),
        ("x.twig", "<!-- For --> {# now #}", 1),
        ("x.html.twig", "<!-- For --> {# now #}", 1),
        ("x.html.j2", "<!-- For --> {# x #} <!-- now -->", 0),
        ("x.html.j2", "{# now #} <!-- For -->", 0),
        ("x.html", "<!-- For --> <script>/* now */</script>", 1),
        ("x.html", "x <script>// temporary</script>", 1),
        # Literal syntax in claimed kinds.
        ("CMakeLists.txt", "#[[temporary]]", 1),
        ("CMakeLists.txt", "#[==[ temporary ]==]", 1),
        ("x.hs", "c = '\\'' -- temporary", 1),
        ("x.elm", "c = '\\'' -- temporary", 1),
        ("x.hs", "x' = 1 -- temporary", 1),
        ("x.cpp", 'auto s = u8R"(")"; // temporary', 1),
        ("x.cpp", 'auto s = LR"(")"; // temporary', 1),
        ("x.cpp", 'auto s = uR"(")"; // temporary', 1),
        ("x.cpp", 'auto s = UR"(")"; // temporary', 1),
        ("x.awk", '$0 ~ /"/ { print } # temporary', 1),
        ("x.awk", "/# temporary/ { print }", 0),
        ("x.awk", "x = a / b # temporary", 1),
        ("x.awk", "x /= 2 # temporary", 1),
        # Interpolation comments scan as code.
        ("x.js", "let s = `${x /* temporary */}`;", 1),
        ("x.js", "let s = `temporary ${x}`;", 0),
        ("x.js", "let s = `${/}/.test(x) /* temporary */}`;", 1),
        ("x.swift", 'let s = "\\(x /* temporary */)"', 1),
        ("x.swift", 'let s = "\\\\(x /* temporary */)"', 0),
        ("x.swift", 'let s = #"\\#(x /* temporary */)"#', 1),
        ("x.kt", 'val s = "${x /* temporary */}"', 1),
        ("x.kt", 'val s = "\\${x /* temporary */}"', 0),
        ("x.scala", 'val s = s"${x /* temporary */}"', 1),
        ("x.scala", 'val s = "${x /* temporary */}"', 0),
        ("x.groovy", 'def s = "${x /* temporary */}"', 1),
        ("x.groovy", "def s = '${x /* temporary */}'", 0),
        ("x.groovy", "def s = /${x /* temporary */}/", 1),
        ("x.php", 'echo "{$x /* temporary */}";', 1),
        ("x.php", "echo '{$x /* temporary */}';", 0),
        ("x.scss", 'a { content: "#{$x /* temporary */}"; }', 1),
        # JSX text holds quotes and apostrophes as text.
        ("x.tsx", "const e = <p>don't</p>; // temporary", 1),
        ("x.jsx", "const e = <p>don't</p>; // temporary", 1),
        ("x.tsx", "const e = <p>// temporary</p>;", 0),
        ("x.tsx", "const e = <div>{/* temporary */}</div>;", 1),
        ("x.tsx", "const f = <T,>(x: T) => x; // temporary", 1),
        ("x.tsx", "const b = a<b; // temporary", 1),
        ("x.astro", "<p>{/* temporary */}</p>", 1),
        ("x.svelte", "<p>{/* temporary */}</p>", 1),
        ("x.vue", "<p>{{ /* temporary */ x }}</p>", 1),
        # A first-line #! scans outside script kinds.
        ("x.yml", "#! temporary", 1),
        ("pkg.spec", "#! temporary", 1),
        ("PKGBUILD", "#! temporary", 1),
        ("x.properties", "#! temporary", 1),
        ("x.yml", "#!/bin/sh", 0),
        ("scripts/x.sh", "#! temporary", 0),
        # Decoration and phrase spellings.
        ("src/a.rs", "// for, now", 1),
        ("src/a.rs", "// tempor-ary", 1),
        ("src/a.rs", "// inter-im", 1),
        ("src/a.rs", "// _temporary_", 1),
        ("src/a.rs", "/* until ready! */ /* published */", 0),
        ("src/a.rs", "/* until ready? */ /* published */", 0),
        ("src/a.rs", "/* hardcoded for! */ /* now */", 1),
        # Recipe and systemd kinds.
        ("x.swap", "# temporary", 1),
        ("x.network", "# temporary", 1),
        ("x.netdev", "# temporary", 1),
        ("x.link", "# temporary", 1),
        ("x.container", "# temporary", 1),
        ("x.volume", "# temporary", 1),
        ("x.kube", "# temporary", 1),
        ("x.pod", "# temporary", 1),
        ("x.preset", "# temporary", 1),
        ("x.hwdb", "# temporary", 1),
        ("_service", "<!-- temporary -->", 1),
        ("_constraints", "<!-- temporary -->", 1),
        ("_link", "<!-- temporary -->", 1),
        ("debian/copyright", "# temporary", 1),
        ("debian/watch", "# temporary", 1),
    ]
    failures = 0
    for path, line, expected in cases:
        diff = (
            f"diff --git a/{path} b/{path}\n"
            f"--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,0 +1,1 @@\n+{line}\n"
        )
        got = len(scan_diff(diff))
        if got != expected:
            failures += 1
            print(f"self-test FAIL {path}: {line!r} want {expected} got {got}")
    multi = [
        # (path, diff body lines, expected findings, expected line)
        # Wrapped phrases join across consecutive comment lines.
        ("src/a.rs", ["+// red on", "+// purpose"], 1, 1),
        ("src/a.rs", ["+// hardcoded for", "+// now"], 1, 1),
        ("src/a.rs", ["+// stays until the crate is", "+// published"], 1, 1),
        (".github/workflows/x.yml", ["+# red on", "+# purpose"], 1, 1),
        ("src/a.rs", ["+/* red on", "+   purpose */"], 1, 1),
        ("src/a.rs", ["+/* red on", "+ * purpose", "+ */"], 1, 1),
        ("docs/x.md", ["+<!-- red on", "+purpose -->"], 1, 1),
        ("src/a.rs", [" // red on", "+// purpose"], 1, 2),
        ("src/a.rs", ["+// red on", " // purpose"], 1, 1),
        ("src/a.rs", [" // red on", " // purpose"], 0, None),
        ("src/a.rs", ["+let x = 1; // red on", "+let y = 2; // purpose"], 1, 1),
        ("src/a.rs", ["+// red on", "+//", "+// purpose"], 1, 1),
        ("src/a.rs", ["+// red on", "+let x = 1;", "+// purpose"], 0, None),
        # Removed and context lines never flag; block state carries.
        ("src/a.rs", ["-// workaround", " /* context",
                      "+   workaround inside block */"], 1, 2),
        # String bodies carry no comments.
        ("scripts/x.py", ['+"""Doc.', "+# temporary", '+"""'], 0, None),
        ("scripts/x.sh", ["+cat <<EOF", "+# temporary", "+EOF"], 0, None),
        ("docs/x.md", ["+```", "+<!-- temporary -->", "+```"], 0, None),
        # Extensionless scripts scan by shebang.
        ("scripts/tool", ["+#!/usr/bin/env python3", "+# temporary"], 1, 2),
        ("scripts/tool", ["+#!/bin/sh", "+# temporary"], 1, 2),
        ("scripts/tool", ["+# temporary"], 0, None),
        # Block forms inside line-marker kinds.
        ("x.lua", ["+--[[", "+temporary", "+]]"], 1, 2),
        ("x.hs", ["+{-", "+temporary", "+-}"], 1, 2),
        ("x.sql", ["+/*", "+temporary", "+*/"], 1, 2),
        ("x.rb", ["+=begin", "+temporary", "+=end"], 1, 2),
        ("x.pl", ["+=pod", "+temporary", "+=cut"], 1, 2),
        ("x.jl", ["+#=", "+temporary", "+=#"], 1, 2),
        ("x.ps1", ["+<#", "+temporary", "+#>"], 1, 2),
        # Multiline strings and heredocs carry no comments.
        ("x.ts", ["+let s = `a", "+// temporary", "+`;"], 0, None),
        ("x.java", ['+String s = """', "+// temporary", '+""";'], 0, None),
        ("x.php", ["+$s = <<<EOS", "+// temporary", "+EOS;"], 0, None),
        ("x.rb", ["+s = <<~EOS", "+# temporary", "+EOS"], 0, None),
        ("scripts/x.sh", ["+cat <<EOF # temporary", "+body", "+EOF"], 1, 1),
        ("docs/x.md", ["+````", "+```", "+<!-- temporary -->", "+````"],
         0, None),
        ("src/a.rs", ["+// until ready.", "+// The crate is published"],
         0, None),
        ("src/a.rs", ["+// red-on-", "+// purpose"], 1, 1),
        ("src/a.rs", ['+let s = "a', "+// temporary", '+";'], 0, None),
        ("scripts/x.sh", ['+echo "a', "+# temporary", '+"'], 0, None),
        ("x.yml", ['+key: "a', "+# temporary", '+"'], 0, None),
        ("x.yml.j2", ["+# temporary"], 1, 1),
        ("pkg.spec.in", ["+# temporary"], 1, 1),
        ("debian/control", ["+# temporary"], 1, 1),
        ("x.kiwi", ["+<!-- temporary -->"], 1, 1),
        ("x.hs", ["+{- {- -} temporary -}"], 1, 1),
        ("x.lua", ["+--[==[", "+temporary", "+]==]"], 1, 2),
        ("x.adoc", ["+// temporary"], 1, 1),
        ("x.po", ["+# temporary"], 1, 1),
        ("x.py.j2", ['+"""Doc.', "+# temporary", '+"""'], 0, None),
        # A here-string queues no heredoc; later comments scan.
        ("scripts/x.sh", ['+read -r value <<< "hello"', "+# for now",
                          '+echo "$value"', "+# temporary fix"], 2, 2),
        ("scripts/x.sh", ["+cat <<<hello", "+# temporary"], 1, 2),
        ("scripts/x.sh", ['+cat <<<"hello" # temporary', "+# for now"],
         2, 1),
        ("scripts/x.sh", ["+cat <<EOF", "+# temporary", "+EOF",
                          "+# for now"], 1, 4),
        ("scripts/x.sh", ["+cat <<123", "+# temporary", "+123",
                          "+# for now"], 1, 4),
        ("scripts/x.sh", ["+cat <<EOF-1", "+# temporary", "+EOF-1",
                          "+# for now"], 1, 4),
        ("scripts/x.sh", ["+cat <<'E OF'", "+# temporary", "+E OF",
                          "+# for now"], 1, 4),
        ("scripts/x.sh", [r"+cat <<\EOF", "+# temporary", "+EOF",
                          "+# for now"], 1, 4),
        ("scripts/x.sh", ["+cat <<`echo EOF`", "+# temporary",
                          "+`echo EOF`", "+# for now"], 1, 4),
        ("scripts/x.sh", ["+cat <<$'EOF'", "+# temporary", "+EOF",
                          "+# for now"], 1, 4),
        ("scripts/x.sh", ["+cat <<EOF", "+  EOF", "+# temporary",
                          "+EOF", "+# for now"], 1, 5),
        ("scripts/x.sh", ["+echo $(( (a<<b) + (c<<d) )) # temporary",
                          "+# for now"], 2, 1),
        ("x.rb", ["+s = <<eos", "+# temporary", "+eos", "+# for now"],
         1, 4),
        ("x.pl", [r"+my $s = <<\EOF;", "+# temporary", "+EOF",
                  "+# for now"], 1, 4),
        ("x.php", ["+$s = <<<EOS", "+// temporary", "+EOS;",
                   "+// for now"], 1, 4),
        ("x.php", ["+$s = <<<EOS", "+// temporary", "+EOS; // for now"],
         1, 3),
        # Nested block openers on a line without a closer count.
        ("src/a.rs", ["+/* outer", "+/* inner", "+*/", "+temporary",
                      "+*/"], 1, 4),
        ("src/a.rs", ["+/* outer /* inner", "+*/", "+temporary", "+*/"],
         1, 3),
        ("x.hs", ["+{- outer", "+{- inner", "+-}", "+temporary", "+-}"],
         1, 4),
        ("x.jl", ["+#= outer", "+#= inner", "+=#", "+temporary", "+=#"],
         1, 4),
        # Decorated comment prefixes join a split phrase.
        ("src/a.rs", ["+/// For", "+/// now"], 1, 1),
        ("src/a.rs", ["+//! For", "+//! now"], 1, 1),
        ("src/a.rs", ["+/*! For */", "+/*! now */"], 1, 1),
        ("src/a.rs", ["+/* For! */", "+/* now */"], 1, 1),
        ("scripts/x.py", ["+## For", "+## now"], 1, 1),
        (".github/workflows/x.yml", ["+## For", "+## now"], 1, 1),
        ("x.el", ["+;;; For", "+;;; now"], 1, 1),
        ("x.tex", ["+%%% For", "+%%% now"], 1, 1),
        ("x.ini", ["+;; For", "+;; now"], 1, 1),
        ("x.vim", ['+"" For', '+"" now'], 1, 1),
        ("x.css", ["+/*! For */", "+/*! now */"], 1, 1),
        ("x.adoc", ["+/// For", "+/// now"], 1, 1),
        ("x.properties", ["+!! For", "+!! now"], 1, 1),
        ("x.service", ["+## For", "+## now"], 1, 1),
        ("x.yml.j2", ["+{#- For -#}", "+{#- now -#}"], 1, 1),
        ("x.hbs", ["+{{!-- For --}}", "+{{!-- now --}}"], 1, 1),
        ("x.hbs", ["+{{~! For ~}}", "+{{~! now ~}}"], 1, 1),
        # Quoted PHP heredoc delimiters close the opener.
        ("x.php", ["+$s = <<<'EOS'", "+body", "+EOS;",
                   "+// temporary"], 1, 4),
        ("x.php", ['+$s = <<<"EOS"', "+body", "+EOS;",
                   "+// temporary"], 1, 4),
        # Go-template trim markers open and close block comments.
        ("x.tmpl", ["+{{- /* For */ -}}", "+{{- /* now */ -}}"], 1, 1),
        ("x.tmpl", ["+{{- /*", "+temporary", "+*/ -}}"], 1, 2),
        # Inner and template comments both scan in template files.
        ("x.rs.j2", ["+// For", "+// now"], 1, 1),
        ("x.rs.j2", ["+{# For #}", "+{# now #}"], 1, 1),
        ("x.html.j2", ["+<!-- For -->", "+<!-- now -->"], 1, 1),
        ("x.css.j2", ["+/* For */", "+/* now */"], 1, 1),
        ("x.lua.j2", ["+--[[", "+temporary", "+]]"], 1, 2),
        ("x.lua.j2", ["+{# temporary #}"], 1, 1),
        ("x.hs.j2", ["+{- temporary -}"], 1, 1),
        ("x.hs.j2", ["+{# temporary #}"], 1, 1),
        ("x.rb.erb", ["+=begin", "+temporary", "+=end"], 1, 2),
        ("x.html", ["+<script>", "+// temporary", "+</script>"],
         1, 2),
        # Backtick heredocs and multiline literals carry no comments.
        ("x.rb", ["+s = <<`EOS`", "+body # temporary", "+EOS"], 0,
         None),
        ("x.rb", ["+s = <<~`EOS`", "+body # temporary", "+EOS",
                  "+# for now"], 1, 4),
        ("x.pl", ["+my $s = <<`EOS`;", "+body # temporary", "+EOS",
                  "+# for now"], 1, 4),
        ("x.groovy", ['+def s = /a "', "+// temporary", "+/"], 0,
         None),
        ("x.groovy", ["+def s = " + chr(39)*3, "+// temporary", "+" + chr(39)*3], 0,
         None),
        ("x.ex", ['+s = """', "+# temporary", '+"""'], 0, None),
        ("x.jl", ['+s = """', "+# temporary", '+"""'], 0, None),
        ("x.lua", ["+s = [[", "+-- temporary", "+]]"], 0, None),
        ("x.sql", ["+SELECT $$", "+-- temporary", "+$$;"], 0, None),
        ("x.ps1", ['+$s = @"', "+# temporary", '+"@'], 0, None),
        ("Dockerfile", ["+COPY <<EOF /app/x", "+# temporary",
                        "+EOF"], 0, None),
        ("Gemfile", ["+s = <<~EOS", "+# temporary", "+EOS"], 0,
         None),
        ("PKGBUILD", ["+cat <<EOF", "+# temporary", "+EOF"], 0,
         None),
        ("x.rb", ["+__END__", "+# temporary"], 0, None),
        ("x.pl", ["+__DATA__", "+# temporary"], 0, None),
        ("x.erl", ['+X = "a % temporary', '+b". % clean'], 0, None),
        # Composite order holds across wrapped lines.
        ("x.html.j2", ["+<!-- For", "+now --> {# x #}"], 1, 1),
        ("x.html.j2", ["+{# For", "+#} <!-- now -->"], 1, 1),
        # PHP heredoc closers take any trailing code.
        ("x.php", ["+$s = <<<EOS", "+body", "+EOS ?? 'x';",
                   "+// temporary"], 1, 4),
        ("x.php", ["+$s = <<<EOS", "+body",
                   "+EOS ? 'a' : 'b';", "+// temporary"], 1, 4),
        ("x.php", ["+$s = <<<EOS", "+body",
                   "+EOS == 'x'; // temporary"], 1, 3),
        ("x.php", ["+$s = <<<EOS", "+body",
                   "+EOS && true; // temporary"], 1, 3),
        ("x.php", ["+$s = <<<EOS", "+{$x /* temporary */}",
                   "+EOS;"], 1, 2),
        ("x.php", ["+$s = <<<'EOS'", "+{$x /* temporary */}",
                   "+EOS;"], 0, None),
        # CMake bracket comments span lines.
        ("CMakeLists.txt", ["+#[[", "+temporary", "+]]"], 1, 2),
        ("CMakeLists.txt", ["+#[==[", "+temporary", "+]==]"], 1, 2),
        # Astro frontmatter scans as script.
        ("x.astro", ["+---", "+// temporary", "+---",
                     "+<p>hi</p>"], 1, 2),
        ("x.astro", ["+<p>hi</p>", "+<!-- temporary -->"], 1, 2),
        # JSX text spans lines; code after it scans.
        ("x.tsx", ["+const e = <p>", "+don't", "+</p>;",
                   "+// temporary"], 1, 4),
        # A first-line #! split phrase scans in properties.
        ("x.properties", ["+#! For", "+#! now"], 1, 1),
        # Underscore and bullet decoration join split phrases.
        ("src/a.rs", ["+//_For_", "+//_now_"], 1, 1),
        ("src/a.rs", ["+// \u2022For", "+// \u2022now"], 1, 1),
        # Hyphenated words join across wrapped lines.
        ("src/a.rs", ["+// tempor-", "+// ary"], 1, 1),
        ("src/a.rs", ["+// inter-", "+// im"], 1, 1),
    ]
    for path, lines, expected, line_no in multi:
        body = "".join(line + "\n" for line in lines)
        diff = (
            f"diff --git a/{path} b/{path}\n"
            f"--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,3 +1,3 @@\n{body}"
        )
        got = scan_diff(diff)
        if len(got) != expected or (line_no is not None and got[0][1] != line_no):
            failures += 1
            print(f"self-test FAIL multi {path}: {lines!r} got {got!r}")
    quoted = (
        'diff --git "a/caf\\303\\251.rs" "b/caf\\303\\251.rs"\n'
        '--- "a/caf\\303\\251.rs"\n'
        '+++ "b/caf\\303\\251.rs"\n'
        "@@ -1,0 +1,1 @@\n+// temporary\n"
    )
    got = scan_diff(quoted)
    if not got or got[0][0] != "café.rs":
        failures += 1
        print(f"self-test FAIL quoted path: {got!r}")
    git_failures, git_cases = _self_test_git()
    failures += git_failures
    if failures:
        print(f"self-test: {failures} failure(s)")
        return 1
    total = len(cases) + len(multi) + 1 + git_cases
    print(f"self-test: {total} cases ok")
    return 0


def _self_test_git():
    """Diff text survives -diff, binary and driver attributes."""
    variants = [
        ("*.rs -diff\n", None, False, False),
        ("*.rs binary\n", None, False, False),
        ("*.rs diff=custom\n", "diff.custom.binary", False, False),
        (None, None, True, False),
        ("*.rs -diff\n", None, False, True),
    ]
    failures = 0
    script = os.path.abspath(__file__)
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1")
    for attrs, config, nul, worktree_attrs in variants:
        with tempfile.TemporaryDirectory() as repo:
            def git(*args):
                subprocess.run(
                    ["git", *args], cwd=repo, env=env, check=True,
                    capture_output=True, text=True,
                )

            def write(name, data):
                mode = "wb" if isinstance(data, bytes) else "w"
                with open(os.path.join(repo, name), mode) as handle:
                    handle.write(data)

            git("init", "-q")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "Test")
            git("config", "commit.gpgsign", "false")
            if config:
                git("config", config, "true")
            write("a.rs", "// clean\n")
            if attrs and not worktree_attrs:
                write(".gitattributes", attrs)
            git("add", "-A")
            git("commit", "-qm", "base")
            write("a.rs", b"// temporary\n\x00\n" if nul
                  else "// temporary\n")
            git("add", "-A")
            git("commit", "-qm", "change")
            if attrs and worktree_attrs:
                write(".gitattributes", attrs)
            for arg in ("HEAD~1", "--all"):
                proc = subprocess.run(
                    [sys.executable, script, arg], cwd=repo, env=env,
                    capture_output=True, text=True,
                )
                if proc.returncode != 1:
                    failures += 1
                    print(
                        f"self-test FAIL git {attrs!r} {arg}: "
                        f"exit {proc.returncode}"
                    )
    return failures, len(variants)


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if len(argv) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    if argv == ["--all"]:
        tree = subprocess.run(
            ["git", "mktree"], input="", capture_output=True, text=True
        )
        if tree.returncode != 0:
            print(tree.stderr.strip(), file=sys.stderr)
            return 2
        diff_args = [tree.stdout.strip()]
    else:
        base = argv[0] if argv else "origin/main"
        if base.startswith("-"):
            print(__doc__, file=sys.stderr)
            return 2
        diff_args = [f"{base}...HEAD"]
    # Full-file context keeps block-comment state exact for added lines.
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=true", "diff", "--no-color",
         "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff",
         "--no-textconv", "--text", "--find-renames",
         "--diff-algorithm=myers", "--submodule=short",
         "--unified=100000", *diff_args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        print(proc.stderr.strip(), file=sys.stderr)
        return 2
    findings = scan_diff(proc.stdout)
    for path, line, name, comment in findings:
        print(f"{path}:{line}: narration comment ({name}): {comment}")
    if findings:
        print(
            "comments state current fact/why; process state goes in the "
            "pull request body",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
