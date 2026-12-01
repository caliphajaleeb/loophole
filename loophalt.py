#!/usr/bin/env python3
"""
Loophalt — a lightweight static security scanner for catching loophalts in code.

Scans JavaScript/TypeScript, Python, Go and PHP for common security flaws:
hardcoded secrets, SQL injection, XSS, command injection, path traversal,
insecure randomness, weak crypto, eval(), SSRF, missing auth, CORS/JWT/TLS
misconfigurations and debug leaks — with lightweight taint tracking from
user-controlled input to dangerous sinks.

Usage:
    python3 loophalt.py scan <path> [<path> ...] [--json out.json]
                                    [--sarif out.sarif]
                                    [--html report.html] [--junit report.xml]
                                    [--gitlab gl-sast-report.json]
                                    [--fix-dry]
                                    [--severity critical]
                                    [--exclude dir1,dir2] [--no-color]
                                    [--config .loophalt.json]
                                    [--baseline base.json]
                                    [--write-baseline base.json]
                                    [--cache cache.json]

    Several paths may be given in one invocation; each is scanned with
    its own .loophalt.json / .loophaltignore and all findings are merged
    into a single report. A file reachable through two of the paths is
    scanned and reported once.

Exit code is 1 when any critical/high finding exists (CI-friendly), else 0.

Taint tracking (v1): single-file, intra-procedural. Variables assigned from
request/user-controlled sources (req.query, req.body, $_GET, request.args,
r.URL.Query(), os.Args, input(), ...) are marked tainted; when a tainted
variable reaches a sink (db query, exec, eval, file open, innerHTML, fetch)
the finding is reported with the data-flow noted. Two hops max (source ->
variable -> sink); no inter-procedural or cross-file analysis yet.

Stdlib only. No dependencies.
"""

import argparse
import ast
import bisect
import difflib
from datetime import datetime, timezone
import fnmatch
import hashlib
import html
import json
import math
import multiprocessing
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

VERSION = "1.4.0"
# v5: findings gained taint_trace (wave 2) — older caches lack it and
# would serialize differently from a fresh scan, so they are rescanned.
# v6: Ruby TLS checks require rescanning previously clean Ruby files.
# v6: JWT002 now checks Ruby files, so previous caches need rescanning.
# v7: EXC001 now checks PHP files, so previous caches need rescanning.
CACHE_VERSION = 7

# Home of the rule docs: the README rules table carries one named anchor
# per rule (<a name="rule-sec001">), so every rule links to its own row.
RULE_DOC_URL = "https://github.com/rootsiemen/loophalt"


def rule_help_uri(rule_id):
    """Doc URL for one rule, e.g. .../loophalt#rule-cry002."""
    return f"{RULE_DOC_URL}#rule-{rule_id.lower()}"

# ---------------------------------------------------------------------------
# Finding model
# ---------------------------------------------------------------------------

SEVERITIES = ("critical", "high", "medium")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2}


class Finding:
    """One detected loophalt."""

    __slots__ = ("rule_id", "severity", "title", "path", "line", "snippet",
                 "why", "fix", "taint", "trace", "cwe", "_threshold_severity")

    def __init__(self, rule_id, severity, title, path, line, snippet,
                 why, fix, taint=None, cwe=None, trace=None):
        self.rule_id = rule_id
        self.severity = severity
        self.title = title
        self.path = path
        self.line = line            # 1-based
        self.snippet = snippet      # single source line, stripped
        self.why = why              # why it matters
        self.fix = fix              # how to fix it
        self.taint = taint          # e.g. "req.query.q -> query" or None
        self.trace = trace          # [(line, label), ...] taint hops or None
        self._threshold_severity = severity
        # CWE id: usually the rule's CWE (RULE_CWE), but a rule may
        # override it per finding when one rule reports distinct
        # weaknesses (e.g. COOKIE001: CWE-614 Secure vs CWE-1004
        # HttpOnly; CRY004: CWE-329 CBC IV vs CWE-323 GCM nonce).
        # Findings rebuilt from a cache entry via _finding_from_dict
        # pass their stored CWE back in, so the override survives a
        # cache round-trip.
        self.cwe = cwe if cwe is not None else rule_cwe(rule_id)

    # -- priority (fix-first ranking) ------------------------------------
    # Borrowed from the VM platforms (Qualys TruRisk, Rapid7 Real Risk,
    # Wiz): users do not need a longer findings list, they need to know
    # what to fix first. The score is computed, never stored, so fresh
    # findings and cache-rebuilt findings always agree.
    _PRIORITY_BASE = {"critical": 70, "high": 50, "medium": 30}

    def priority_score(self):
        # .get(): findings built by hand in tests/tools may carry a
        # placeholder severity; never let ranking crash a report.
        score = self._PRIORITY_BASE.get(self.severity, 30)
        if self.taint:
            # user input provably reaches the sink: exploitable as-is
            score += 20
        if self.rule_id.startswith("SEC"):
            # a leaked secret needs no user interaction to abuse
            score += 10
        return min(score, 100)

    def priority_band(self):
        s = self.priority_score()
        if s >= 80:
            return "P1"
        if s >= 60:
            return "P2"
        if s >= 40:
            return "P3"
        return "P4"

    def to_dict(self):
        d = {
            "rule_id": self.rule_id,
            "cwe": self.cwe,
            "severity": self.severity,
            "title": self.title,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
            "why": self.why,
            "fix": self.fix,
            "priority": self.priority_score(),
            "priority_band": self.priority_band(),
        }
        if self.taint:
            d["taint_flow"] = self.taint
        if self.trace:
            d["taint_trace"] = [{"line": ln, "step": label}
                                for ln, label in self.trace]
        return d


# ---------------------------------------------------------------------------
# Terminal colors
# ---------------------------------------------------------------------------

class Color:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, text):
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def red(self, t): return self._w("91", t)
    def yellow(self, t): return self._w("93", t)
    def cyan(self, t): return self._w("96", t)
    def green(self, t): return self._w("92", t)
    def bold(self, t): return self._w("1", t)
    def dim(self, t): return self._w("2", t)


def sev_color(color, sev):
    return {"critical": color.red, "high": color.yellow,
            "medium": color.cyan}[sev]


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------

def shannon_entropy(s):
    """Shannon entropy of a string (bits per char)."""
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def snippet_of(lines, lineno, width=100):
    line = lines[lineno - 1].strip()
    return line if len(line) <= width else line[: width - 3] + "..."


def is_string_literal(arg):
    """True if the argument looks like a plain string literal (no interpolation)."""
    a = arg.strip()
    if len(a) >= 2 and a[0] == a[-1] and a[0] in "\"'":
        inner = a[1:-1]
        # template literal / interpolation markers inside
        if "${" in inner or "%s" in inner or "%(" in inner:
            return False
        return True
    if a.startswith("`") and a.endswith("`"):  # JS template literal
        return "${" not in a
    return False


def is_single_string_literal(arg):
    """True if arg is exactly one string literal (nothing else).

    is_string_literal() is fooled by concatenation — '"a" + x + "b"'
    starts and ends with a quote — so strip the literals first and
    require that nothing but whitespace remains. Needed by rules that
    must flag concatenations, e.g. template.HTML("<b>" + bio).
    """
    a = arg.strip()
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', a)
    code = re.sub(r'`[^`]*`', '``', code)
    code = re.sub(r"'(?:\\.|[^'\\])*'", "''", code)
    return not code.strip(" \t\"'`")


def _is_constant_payload(arg):
    """True if a PHP unserialize() payload is a constant string literal.

    Checks the payload argument alone (an options argument must not
    make a literal look dynamic). PHP double-quoted strings interpolate
    $vars, so those are dynamic, not constant.
    """
    if not is_single_string_literal(arg):
        return False
    a = arg.strip()
    if a.startswith('"') and re.search(r"\$[A-Za-z_{]", a):
        return False
    return True


def word_in(text, word):
    """Whole-word (or $var) occurrence check.

    A sigil is part of the name: bare `x` must not match inside `@x`
    (a different Ruby variable), so `@` joins `$` in the lookbehind.
    """
    return re.search(r"(?<![\w$@])" + re.escape(word) + r"(?![\w])", text) is not None


# ---------------------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------------------

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js",          # TypeScript handled by the JS engine
    ".mts": "js", ".cts": "js",         # explicit ESM / CJS TypeScript modules
    ".py": "py", ".pyw": "py",          # .pyw is the Windows GUI script ext
    ".go": "go",
    ".php": "php", ".phtml": "php",
    ".rb": "rb", ".erb": "rb",  # ERB templates scanned as plain Ruby text
    ".rake": "rb", ".gemspec": "rb",    # plain Ruby under another name
    ".tf": "tf",                          # Terraform (IaC wave, 2026-12-01)
    ".yaml": "yaml", ".yml": "yaml",    # Kubernetes manifests live here
}

# Extensionless (or oddly suffixed) files whose name alone settles the
# language. config.ru is listed here rather than mapping all of ".ru",
# which is not a Ruby extension in general.
LANG_BY_NAME = {
    "rakefile": "rb", "gemfile": "rb", "guardfile": "rb",
    "capfile": "rb", "vagrantfile": "rb", "config.ru": "rb",
    "dockerfile": "docker",
}

SHEBANG_SNIFF_BYTES = 128

DEFAULT_EXCLUDES = {
    ".git", "node_modules", "vendor", "__pycache__", ".venv", "venv",
    "dist", "build", ".next", "target", "coverage",
}


def _interpreter_lang(name):
    """The language an interpreter name stands for, or None.

    Version suffixes are ordinary in a shebang (`python3`, `ruby2.7`),
    so they are matched rather than enumerated.
    """
    name = name.lower()
    if re.fullmatch(r"python[\d.]*", name):
        return "py"
    if re.fullmatch(r"ruby[\d.]*", name):
        return "rb"
    if re.fullmatch(r"php[\d.]*", name):
        return "php"
    if name in ("node", "nodejs"):
        return "js"
    return None


def shebang_lang(path):
    """The language named by a script's `#!` line, or None.

    Reads only the first line, the way skip_reason() already reads a
    file head. `env`, its `-S`, and interpreter flags are stepped over,
    so `#!/usr/bin/env -S python3 -u` resolves like `#!/usr/bin/python3`.
    """
    try:
        with open(path, "rb") as fh:
            first = fh.readline(SHEBANG_SNIFF_BYTES)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    for word in first[2:].decode("utf-8", errors="replace").split():
        base = os.path.basename(word)
        if base in ("env", "-S") or base.startswith("-"):
            continue
        lang = _interpreter_lang(base)
        if lang:
            return lang
        break  # the interpreter is the first real word; stop there
    return None


def detect_lang(path):
    """The language to scan a file as, or None to leave it alone.

    The extension decides when there is one. A file without one is
    matched by name (Rakefile, Gemfile, …) and then by its shebang, so
    extensionless scripts are no longer invisible (issue #226).
    """
    base = os.path.basename(path)
    if base.lower().startswith("dockerfile"):
        return "docker"  # Dockerfile, Dockerfile.prod, Dockerfile.dev…
    _, ext = os.path.splitext(base)
    if ext:
        return (LANG_BY_EXT.get(ext.lower()) or
                LANG_BY_NAME.get(base.lower()))
    return LANG_BY_NAME.get(base.lower()) or shebang_lang(path)


# ---------------------------------------------------------------------------
# Taint tracking (v1) — lightweight, single-file, intra-procedural
# ---------------------------------------------------------------------------
#
# Pass 1: find variables assigned from user-controlled sources.
# Pass 2: sink rules check whether a tainted variable name flows into a
#         dangerous call. Findings note the flow, e.g. "req.query.id -> query".
#
# Sources are request/user input per language. Sinks are the dangerous calls
# each rule watches. Two hops max: source -> var -> sink.

TAINT_SOURCES = {
    # JS/TS: express-style request objects, CLI args
    "js": [
        r"req\.(query|body|params|headers|cookies)\b",
        # Koa: input lives on ctx.query / ctx.params / ctx.request.body,
        # and on the header accessor ctx.get(...). Boundaries are
        # identifier-aware: (?<![\w$]) keeps myctx.query out (and, as
        # \w is Unicode-aware, a Unicode-prefixed ...ctx out) while
        # still matching this.ctx.query; (?![\w$]) keeps
        # ctx.queryString and ctx.query$custom out.
        r"(?<![\w$])ctx\.(query|params|request\.body|request\.query)(?![\w$])",
        r"(?<![\w$])ctx\.get\s*\(",
        # Full-name `request` objects: Fastify's canonical
        # (request, reply) signature and Express code that names the
        # object `request` instead of `req`. Same boundaries as above:
        # myrequest.query stays out, request.query$custom stays out.
        r"(?<![\w$])request\.(query|body|params|headers|cookies)(?![\w$])",
        # Fastify: the raw Node request object.
        r"(?<![\w$])request\.raw(?![\w$])",
        r"process\.argv\b",
        r"location\.search\b",
        r"new\s+URLSearchParams\b",
    ],
    # Python: web frameworks + stdin/argv
    "py": [
        r"request\.(args|form|json|data|values|cookies)\b",
        # Django: request.GET/POST/FILES/body/COOKIES/META/headers.
        # The lookbehind keeps myrequest.GET out while still matching
        # self.request.GET; the trailing \b keeps request.GETTER out.
        r"(?<![A-Za-z0-9_])request\.(GET|POST|FILES|body|COOKIES|META|headers)\b",
        # FastAPI / Django REST framework request object.
        r"(?<![A-Za-z0-9_])request\.(query_params|path_params)\b",
        r"await\s+request\.(json|form)\s*\(",
        r"flask\s*\.\s*request\b",
        r"(?<![\w.])input\s*\(",
        r"sys\.argv\b",
        r"os\.environ\.get\s*\(\s*['\"]HTTP_",
    ],
    # Go: net/http request + CLI args + framework request access
    # (gin, chi, gorilla/mux — issue #101). Receivers are anchored so
    # same-named methods on other objects stay silent: db.Query( is a
    # SQL sink, not a source, and w.Header().Get( reads response
    # headers the handler itself set.
    "go": [
        r"r\.URL\.Query\(\)",
        r"r\.FormValue\s*\(",
        r"r\.PostFormValue\s*\(",
        r"os\.Args\b",
        # gin: *gin.Context, usually `c` (sometimes `ctx`).
        r"(?<![A-Za-z0-9_])(c|ctx)\.(Query|DefaultQuery|Param|PostForm|DefaultPostForm|GetHeader|Cookie)\s*\(",
        # gin request body.
        r"(?<![A-Za-z0-9_])(c|ctx)\.Request\.Body\b",
        # chi: chi.URLParam(r, "id").
        r"(?<![A-Za-z0-9_])chi\.URLParam\s*\(",
        # gorilla/mux: mux.Vars(r)["id"].
        r"(?<![A-Za-z0-9_])mux\.Vars\s*\(",
        # stdlib request headers / cookies (chi/mux handlers use `r`
        # too; gin reaches the same request as c.Request).
        r"(?<![A-Za-z0-9_])(?:r|req|c\.Request|ctx\.Request)\.Header\.Get\s*\(",
        r"(?<![A-Za-z0-9_])(?:r|req|c\.Request|ctx\.Request)\.Cookie\s*\(",
        # request body reads.
        r"(?<![A-Za-z0-9_])(?:io|ioutil)\.ReadAll\s*\(\s*(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\b",
        r"(?<![A-Za-z0-9_])json\.NewDecoder\s*\(\s*(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\s*\)\s*\.Decode\s*\(",
        # bare request-body value.
        r"(?<![A-Za-z0-9_])(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\b",
    ],
    # PHP: superglobals
    "php": [
        r"\$_(GET|POST|REQUEST|COOKIE)\b",
        r"\$_FILES\b",
        r"php://input\b",
    ],
    # Ruby (Rails / Sinatra): request params, cookies, body, stdin
    "rb": [
        r"\bparams\b",
        r"\bcookies\b",
        r"request\.(body|params)\b",
        r"\bSTDIN\b",
        r"\$stdin\.gets\b",
        r"(?<![\w.])gets\b",
    ],
}

# (variable-name pattern, assignment regex) per language. Group 1 = var name.
ASSIGN_PATTERNS = {
    "js": [
        # const user = req.query.user   /   let x = req.body
        r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)",
        # destructuring: const {a, b} = req.query
        r"(?:const|let|var)\s+\{([^}]+)\}\s*=\s*(.+)",
        # plain re-assign: x = req.query.x
        r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?![=>])(.+)",
    ],
    "py": [
        r"([A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "go": [
        r"([A-Za-z_]\w*)\s*:?=\s*(.+)",
    ],
    "php": [
        r"(\$[A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "rb": [
        # sigiled (@ivar, @@cvar, $gvar) and bare locals; `||=`/`&&=`
        # conditional assignment counts as a source assignment too.
        r"([@$]{1,2}[A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)",
        r"([A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)",
    ],
}


def _rb_string_spans(text):
    """(start, end, interpolates) for top-level Ruby string spans in text.

    Covers '...', "...", `...`, and %q/%Q/%w/%i/%r/%s/%x/%(...) literals
    with paired or unpaired delimiters, terminated heredocs, and slash
    regexes in value position. Comments outside literals are skipped.
    `interpolates` is True for
    "...", `...`, %Q, %x and bare %() — forms where #{...} is live code.
    A span's `#{...}` interpolation is skipped as a unit (braces nest,
    strings nest inside it), so the whole outer span is one span. `%`
    is only a literal in value position, not `a % b` (modulo).
    """
    spans = []
    n = len(text)
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}

    def _consume_quoted(j, quote):
        # j at the opening quote; return index just past the close.
        k = j + 1
        while k < n:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if quote != "'" and c == "#" and k + 1 < n \
                    and text[k + 1] == "{":
                k = _skip_interp(k)
                continue
            if c == quote:
                return k + 1
            k += 1
        return n

    def _skip_interp(k):
        # k at the '#' of '#{'; return index just past the matching '}'.
        depth = 1
        k += 2
        while k < n and depth:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if c in "\"'`":
                k = _consume_quoted(k, c)
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            k += 1
        return k

    def _consume_percent(j, kind):
        # j at '%'; return (end, interpolates).
        interp = kind in (None, "Q", "x")
        if kind is None:
            d = text[j + 1]
            k = j + 2
        else:
            d = text[j + 2]
            k = j + 3
        if d in pairs:
            closer, depth = pairs[d], 1
            while k < n:
                c = text[k]
                if c == "\\":
                    k += 2
                    continue
                if interp and c == "#" and k + 1 < n \
                        and text[k + 1] == "{":
                    k = _skip_interp(k)
                    continue
                if c == d:
                    depth += 1
                elif c == closer:
                    depth -= 1
                    if depth == 0:
                        return k + 1, interp
                k += 1
            return n, interp
        while k < n:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if interp and c == "#" and k + 1 < n and text[k + 1] == "{":
                k = _skip_interp(k)
                continue
            if c == d:
                return k + 1, interp
            k += 1
        return n, interp

    i = 0
    while i < n:
        ch = text[i]
        if (i == 0 or text[i - 1] == "\n") and text.startswith("__END__", i) \
                and text[i + 7:i + 8] in ("", "\n"):
            spans.append((i, n, False))
            break
        if ch == "#":
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
            continue
        if (i == 0 or text[i - 1] == "\n") and re.match(
                r"[ \t]*=begin(?:\s|$)", text[i:]):
            end = re.search(r"(?m)^[ \t]*=end(?:[ \t].*)?$", text[i:])
            i = i + end.end() if end else n
            continue
        value_position = False
        if ch in "</":
            prev = i - 1
            while prev >= 0 and text[prev] in " \t":
                prev -= 1
            value_position = prev < 0 or text[prev] in "=([,{;!&|<>+*%?:~^\n"
        if text.startswith("<<", i) and value_position:
            header = re.match(
                r"<<([-~]?)(['\"`]?)([A-Za-z_]\w*)\2[ \t]*\r?\n", text[i:])
            if header:
                indent = r"[ \t]*" if header.group(1) else ""
                # Constant indentation + escaped identifier. # loophalt: skip=REDOS002
                end = re.search(r"(?m)^" + indent
                                + re.escape(header.group(3)) + r"[ \t]*$",
                                text[i + header.end():])
                if end:
                    stop = i + header.end() + end.end()
                    spans.append((i, stop, header.group(2) != "'"))
                    i = stop
                    continue
        if ch == "/":
            prefix = text[text.rfind("\n", 0, i) + 1:i]
            after_keyword = re.search(
                r"\b(?:if|unless|while|until|when|return|yield)\s*$", prefix)
            if value_position or after_keyword:
                end, in_class = i + 1, False
                while end < n:
                    c = text[end]
                    if c == "\\":
                        end += 2
                        continue
                    if c == "[":
                        in_class = True
                    elif c == "]":
                        in_class = False
                    elif c == "/" and not in_class:
                        spans.append((i, end + 1, True))
                        i = end + 1
                        break
                    end += 1
                if i > end:
                    continue
        if ch in "\"'`":
            end = _consume_quoted(i, ch)
            spans.append((i, end, ch != "'"))
            i = end
            continue
        if ch == "%" and i + 1 < n:
            nxt = text[i + 1]
            kind = None
            if nxt in "xqQwirs" and i + 2 < n \
                    and not text[i + 2].isalnum() \
                    and text[i + 2] not in " \t\r\n":
                kind = nxt
            elif not nxt.isalnum() and nxt not in " \t\r\n\"'`":
                kind = None
            else:
                i += 1
                continue
            k = i - 1
            while k >= 0 and text[k] in " \t":
                k -= 1
            if k >= 0 and text[k] not in "=([,{;!&|<>+-*/%?:~^":
                i += 1  # modulo / division, not a literal
                continue
            end, interp = _consume_percent(i, kind)
            spans.append((i, end, interp))
            i = end
            continue
        i += 1
    return spans


def _rb_interpolation_spans(text, start, end):
    """Return code-expression spans inside an interpolating Ruby string."""
    spans = []
    i = start + 1
    while i < end - 1:
        if text[i] == "\\":
            i += 2
            continue
        if not text.startswith("#{", i):
            i += 1
            continue

        depth = 1
        j = i + 2
        quote = None
        while j < end - 1 and depth:
            ch = text[j]
            if ch == "\\":
                j += 2
                continue
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "\"'`":
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            j += 1
        if depth == 0:
            spans.append((i + 2, j - 1))
            i = j
        else:
            i += 2
    return spans


def _rb_mask_string_contents(text):
    """Mask Ruby string text while leaving executable interpolation visible."""
    masked = list(text)
    for start, end, interpolates in _rb_string_spans(text):
        for pos in range(start, end):
            if masked[pos] != "\n":
                masked[pos] = " "
        if interpolates:
            for expr_start, expr_end in _rb_interpolation_spans(
                    text, start, end):
                expr = _rb_mask_string_contents(
                    text[expr_start:expr_end])
                masked[expr_start:expr_end] = expr
    return "".join(masked)


def _rb_mask_heredoc_bodies(text):
    """Strip comments and mask Ruby heredoc text, preserving live interpolation."""
    lines = text.splitlines(keepends=True)
    opener = re.compile(
        r"(?<![\w)\]}])<<(?P<indent>[-~]?)(?P<quote>['\"]?)(?P<marker>[A-Za-z_]\w*)(?P=quote)"
    )
    output = []
    pending = []
    body = []
    block_comment = False

    def blank(value):
        return "".join(ch if ch in "\r\n" else " " for ch in value)

    def mask_body(value, interpolates):
        masked = list(blank(value))
        if interpolates:
            for start, end in _rb_interpolation_spans(
                    value, -1, len(value) + 1):
                expression = value[start:end]
                clean_lines = []
                for expression_line in expression.splitlines(keepends=True):
                    content = expression_line.rstrip("\r\n")
                    newline = expression_line[len(content):]
                    clean = _rb_code_line(content)
                    clean_lines.append(
                        clean + " " * (len(content) - len(clean)) + newline)
                masked[start:end] = "".join(clean_lines)
        return "".join(masked)

    for line in lines:
        content = line.rstrip("\r\n")
        newline = line[len(content):]
        if pending:
            marker, allow_indent, interpolates = pending[0]
            terminator = content.lstrip(" \t") if allow_indent else content
            if terminator == marker:
                output.append(mask_body("".join(body), interpolates))
                output.append(blank(content) + newline)
                body = []
                pending.pop(0)
            else:
                body.append(line)
            continue

        if block_comment:
            output.append(blank(line))
            if content == "=end" or content.startswith("=end "):
                block_comment = False
            continue
        if content == "=begin" or content.startswith("=begin "):
            output.append(blank(line))
            block_comment = True
            continue

        code_line = _rb_code_line(content)
        output.append(code_line + newline)
        strings = _rb_string_spans(code_line)
        for match in opener.finditer(code_line):
            if any(start <= match.start() < end
                   for start, end, _interpolates in strings):
                continue
            pending.append((
                match.group("marker"),
                bool(match.group("indent")),
                match.group("quote") != "'",
            ))

    if pending:
        output.append(mask_body("".join(body), pending[0][2]))

    return "".join(output)


def _rb_mask_regex_literals(text):
    """Mask slash-delimited Ruby regex text before quoted strings are scanned."""
    string_spans = _rb_string_spans(text)
    masked = list(text)

    def in_string(pos):
        return any(start <= pos < end for start, end, _ in string_spans)

    def regex_can_start(pos):
        prefix = text[:pos].rstrip()
        return (
            not prefix
            or re.search(r"(?:=~|!~|=>|[=(:,;!&|?{\[])\s*$", prefix) is not None
            or re.search(
                r"\b(?:if|unless|while|until|when|return|yield|then|not|and|or)\s*$",
                prefix,
            ) is not None
        )

    i = 0
    while i < len(text):
        if text[i] != "/" or in_string(i) or not regex_can_start(i):
            i += 1
            continue

        pos = i + 1
        in_class = False
        while pos < len(text):
            char = text[pos]
            if char == "\\":
                pos += 2
                continue
            if text.startswith("#{", pos):
                depth = 1
                pos += 2
                quote = None
                while pos < len(text) and depth:
                    char = text[pos]
                    if char == "\\":
                        pos += 2
                        continue
                    if quote:
                        if char == quote:
                            quote = None
                    elif char in "\"'`":
                        quote = char
                    elif char == "{":
                        depth += 1
                    elif char == "}":
                        depth -= 1
                    pos += 1
                continue
            if char == "[" and not in_class:
                in_class = True
            elif char == "]" and in_class:
                in_class = False
            elif char == "/" and not in_class:
                end = pos + 1
                while end < len(text) and text[end] in "imxounes":
                    end += 1
                expressions = _rb_interpolation_spans(text, i, pos + 1)
                for mask_pos in range(i, end):
                    if any(start <= mask_pos < stop for start, stop in expressions):
                        continue
                    if masked[mask_pos] not in "\r\n":
                        masked[mask_pos] = " "
                i = end
                break
            pos += 1
        else:
            i += 1

    return "".join(masked)


def _rb_has_live_interp(span_text):
    """True if an interpolating string span holds an unescaped #{...}."""
    return re.search(r"(?<!\\)#\{", span_text) is not None


def _rb_strip_literals(text):
    """Ruby text with inert string-literal contents removed.

    Single-quoted (and %q/%w/%i/%r/%s) literals are inert, and
    double-quoted/backtick/%Q/%x literals without `#{...}` are constant
    text, so a source word inside either (e.g. `x = "params"`) must not
    taint. A literal WITH live interpolation is kept: its `#{...}`
    expressions are code.
    """
    parts, pos = [], 0
    for s, e, interp in _rb_string_spans(text):
        parts.append(text[pos:s])
        span = text[s:e]
        if interp and _rb_has_live_interp(span):
            parts.append(span)
        elif span.startswith("`"):
            parts.append("``")
        elif span.startswith("'") or re.match(r"%[qwirs]", span):
            parts.append("''")
        else:
            parts.append('""')
        pos = e
    parts.append(text[pos:])
    return "".join(parts)


def _rb_interp_present(text, shell=False):
    """True if `#{...}` appears as live Ruby interpolation in text.

    `#{` inside a single-quoted literal is plain text, not
    interpolation — and single quotes nested inside a double-quoted
    string do not protect it (`"a '#{x}'"` interpolates). With
    shell=True the text is backtick/%x content whose delimiters are
    already stripped: shell quotes never stop Ruby interpolation, so
    any unescaped `#{` counts.
    """
    if shell:
        return _rb_has_live_interp(text)
    for s, e, interp in _rb_string_spans(text):
        if interp and _rb_has_live_interp(text[s:e]):
            return True
    return False


def _source_hit(rhs, lang):
    if lang == "rb":
        rhs = _rb_strip_literals(rhs)
    return any(re.search(p, rhs) for p in TAINT_SOURCES[lang])


def _rb_code_line(line):
    """Ruby line with comments stripped, string-aware.

    `#` starts a comment only outside a string: a `#` inside
    `"..."`, `'...'` or backticks is literal text (e.g. `"user #1"`),
    and `#{...}` inside `"..."`/backticks is live interpolation that
    must survive. `%x`/`%q`/`%Q`/`%w`/`%i`/`%r`/`%s` literals are
    consumed as strings too, so a `#` inside `%x[echo #tag]` does not
    truncate the command.
    """
    out = []
    i, n = 0, len(line)
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}

    def _consume_string(j, quote):
        """Copy a quoted string starting at j; return the end index."""
        out.append(line[j])
        j += 1
        while j < n:
            c = line[j]
            if c == "\\":
                out.append(line[j:j + 2])
                j += 2
                continue
            if quote in "\"`" and c == "#" and j + 1 < n \
                    and line[j + 1] == "{":
                out.append("#{")
                j += 2
                depth = 1
                while j < n and depth:
                    c2 = line[j]
                    if c2 == "\\":
                        out.append(line[j:j + 2])
                        j += 2
                        continue
                    if c2 in "\"'`":
                        j = _consume_string(j, c2)
                        continue
                    if c2 == "{":
                        depth += 1
                    elif c2 == "}":
                        depth -= 1
                    out.append(c2)
                    j += 1
                continue
            out.append(c)
            j += 1
            if c == quote:
                break
        return j

    def _consume_percent(j):
        """Copy a %x/%q/... (or bare %...) literal starting at j.

        Returns the end index. The delimiter is line[j+2] after a kind
        letter (%x, %q, ...), or line[j+1] for a bare %() literal.
        """
        if line[j + 1] in "xqQwirs":
            d = line[j + 2]
            out.append(line[j:j + 3])
            j += 3
        else:
            d = line[j + 1]
            out.append(line[j:j + 2])
            j += 2
        if d in pairs:
            depth = 1
            while j < n:
                c = line[j]
                if c == "\\":
                    out.append(line[j:j + 2])
                    j += 2
                    continue
                if c == d:
                    depth += 1
                elif c == pairs[d]:
                    depth -= 1
                    if depth == 0:
                        out.append(c)
                        return j + 1
                out.append(c)
                j += 1
            return j
        while j < n:
            c = line[j]
            if c == "\\":
                out.append(line[j:j + 2])
                j += 2
                continue
            out.append(c)
            j += 1
            if c == d:
                break
        return j

    while i < n:
        ch = line[i]
        if ch in "\"'`":
            i = _consume_string(i, ch)
            continue
        if ch == "%" and i + 1 < n:
            # %x/%q/%w/... or bare %(...) string literal — but only in
            # value position, not `a % b` (modulo): the previous
            # non-space char must not end an expression.
            nxt = line[i + 1]
            if (nxt in "xqQwirs" and i + 2 < n
                    and not line[i + 2].isalnum()
                    and line[i + 2] not in " \t\r\n") \
                    or (nxt not in " \t\r\n" and not nxt.isalnum()
                        and nxt not in "\"'`"):
                k = i - 1
                while k >= 0 and line[k] in " \t":
                    k -= 1
                if k < 0 or line[k] in "=([,{;!&|<>+-*/%?:~^":
                    i = _consume_percent(i)
                    continue
        if ch == "#":
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_line_comment(line, markers):
    """Line up to its first comment marker that lies outside a string.

    Splitting on the marker alone also cuts one inside a literal, which
    threw away the rest of
    ``u := "http://" + r.URL.Query().Get("host")`` — the taint source
    included — so the flow was invisible (issue #151).

    A ``/* */`` block comment is skipped rather than scanned, so a
    quote inside one (``/* don't */``) cannot flip the state and keep a
    real trailing comment alive, which would taint an assignment from
    the comment's own text.
    """
    in_str = None
    in_block = False
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if in_block:
            if line.startswith("*/", i):
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            # A backtick string is raw in Go: no escapes, so a trailing
            # backslash does not swallow the closing delimiter.
            if ch == "\\" and in_str != "`":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if line.startswith("/*", i):
            in_block = True
            i += 2
            continue
        if ch in "\"'`":
            in_str = ch
            i += 1
            continue
        if any(line.startswith(mark, i) for mark in markers):
            return line[:i]
        i += 1
    return line


def _code_line(line, lang):
    """Line with comments stripped (Go //, Ruby # outside strings).

    A comment naming a source (e.g. `# params are validated`) must not
    taint an assignment, and a sink named only in a comment must not
    flag. Ruby `#{...}` interpolation is kept: `#` followed by `{`
    inside a string is code, not a comment.
    """
    if lang == "go":
        return _strip_line_comment(line, ("//",))
    if lang == "rb":
        return _rb_code_line(line)
    return line


def _in_string(line, pos, lang=None):
    """True if pos lies inside a quoted string on this line.

    Tracks quote state with backslash escapes, like call_args does.
    An assignment written inside a string (e.g. SQL text
    "… WHERE id = #{params[:id]}") is not an assignment at all, so
    it must not taint a variable. For js/go/php, a `//` or `/* */`
    comment before pos also counts: an apostrophe inside a comment
    must not flip the quote state and hide a later assignment.
    """
    in_str = None
    in_block_comment = False
    i = 0
    while i < pos:
        if in_block_comment:
            if line.startswith("*/", i):
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif lang in ("js", "go", "php") and line.startswith("//", i):
            return True  # rest of the line is a comment
        elif lang in ("js", "go", "php") and line.startswith("/*", i):
            in_block_comment = True
            i += 2
            continue
        elif ch in "\"'`":
            in_str = ch
        i += 1
    return in_str is not None or in_block_comment


def _assign_match(code, pat, lang=None):
    """First `pat` match not starting inside a string literal, else None."""
    for m in re.finditer(pat, code):
        if not _in_string(code, m.start(), lang):
            return m
    return None


def _rb_statements(code):
    """Split Ruby code on `;` outside string literals.

    One physical line can hold several statements (`a = 1; b =
    params[:x]`); taint must be tracked per statement, in order, or a
    later statement's source taints the wrong variable and the earlier
    statement's clean reassignment is never seen.
    """
    parts, start, i, in_str = [], 0, 0, None
    while i < len(code):
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == ";":
            parts.append(code[start:i])
            start = i + 1
        i += 1
    parts.append(code[start:])
    return [p for p in parts if p.strip()]


def _copy_assign(code, lang):
    """(lhs, rhs_var) if `code` is a plain copy `lhs = var`, else None.

    Only a bare identifier on the right counts; a call such as
    sanitize(u) is not a copy, so taint does not flow through it.
    Ruby lines can hold several statements, so each statement is
    tried in order.
    """
    stmts = _rb_statements(code) if lang == "rb" else [code]
    for stmt in stmts:
        for pat in ASSIGN_PATTERNS[lang]:
            if "{" in pat:
                continue
            m = _assign_match(stmt, pat, lang)
            if not m:
                continue
            lhs, rhs = m.group(1), m.group(2)
            # avoid `==`, `!=`, `<=`, `>=` false matches
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", stmt[m.start():]):
                continue
            var = re.fullmatch(r"\s*([@$]{0,2}[A-Za-z_$][\w$]*)\s*;?\s*", rhs)
            if var:
                return (lhs, var.group(1))
    return None


def find_tainted_vars(lines, lang, returners=None, seeds=None):
    """Return {var_name: source_description} for tainted variables.

    Source assignments are found first; plain copies of tainted variables
    (u = src; w = u) are then propagated to a fixpoint. `returners` maps
    helper names whose return value is tainted to a source description, so
    `x = helper()` is a source; `seeds` pre-taints helper parameters (see
    _interproc_facts).
    """
    returners = returners or {}
    tainted = dict(seeds or {})
    if lang not in ASSIGN_PATTERNS:
        return tainted  # e.g. Dockerfile: no taint model, rules are textual
    for line in lines:
        code = _code_line(line, lang)
        stmts = _rb_statements(code) if lang == "rb" else [code]
        for stmt in stmts:
            for pat in ASSIGN_PATTERNS[lang]:
                m = _assign_match(stmt, pat, lang)
                if not m:
                    continue
                lhs, rhs = m.group(1), m.group(2)
                if _source_hit(rhs, lang):
                    desc = rhs.strip()[:60]
                else:
                    desc = _returner_desc(rhs, returners)
                    if desc is None:
                        continue
                # destructuring: mark each name
                if lang == "js" and "{" in pat:
                    for name in lhs.split(","):
                        name = name.strip().split(":")[0].split("=")[0].strip()
                        if re.match(r"^[A-Za-z_$][\w$]*$", name):
                            tainted[name] = desc
                else:
                    # avoid `==`, `!=`, `<=`, `>=` false matches
                    before = stmt[m.start():]
                    if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
                        continue
                    tainted[lhs] = desc
                break
    changed = True
    while changed:
        changed = False
        for line in lines:
            code = _code_line(line, lang)
            copy = _copy_assign(code, lang)
            if copy and copy[1] in tainted and copy[0] not in tainted:
                tainted[copy[0]] = tainted[copy[1]]
                changed = True
    return tainted


# Inter-procedural taint (issue #223), within one file: py / js / go only.
_FUNC_DECL = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    "js": re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*"
                     r"([A-Za-z_$][\w$]*)\s*\("),
    "go": re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
}
_FUNC_HEAD = {
    "py": r"\bdef\s+",
    "js": r"\bfunction\s*\*?\s*",
    "go": r"\bfunc\s+(?:\([^)]*\)\s*)?",
}
_PARAM_NAME = {
    "py": r"\s*\*{0,2}([A-Za-z_]\w*)",
    "js": r"\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)",
    "go": r"\s*([A-Za-z_]\w*)",
}
_STR_LIT = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')


def _function_spans(lines, lang):
    """[(name, start, end, param_names)] for each function declared here.

    start/end are 0-based inclusive line indexes of the whole declaration.
    Python bodies end by indentation; js/go bodies by brace matching.
    A parameter that is destructured or unnamed is None.
    """
    spans = []
    for i, line in enumerate(lines):
        m = _FUNC_DECL[lang].match(_code_line(line, lang))
        if not m:
            continue
        name = m.group(1)
        args = call_args(line, _FUNC_HEAD[lang] + re.escape(name))
        params = []
        if args and args.strip():
            for part in _split_top_level_args(args):
                pm = re.match(_PARAM_NAME[lang], part)
                params.append(pm.group(1) if pm else None)
        if lang == "py":
            end = i
            for j in range(i + 1, len(lines)):
                if not lines[j].strip():
                    continue
                if _indent(lines[j]) <= _indent(line):
                    break
                end = j
        else:
            end = _brace_end(lines, i, lang)
        spans.append((name, i, end, params))
    return spans


def _brace_end(lines, idx, lang):
    """0-based index of the line closing the first `{` at or after idx."""
    depth, opened = 0, False
    for j in range(idx, len(lines)):
        code = _STR_LIT.sub('""', _code_line(lines[j], lang))
        for ch in code:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth == 0:
                    return j
    return len(lines) - 1


def _call_sites(lines, lang, name):
    """Argument lists (top-level split) of each plain call `name(...)`.

    Declarations are skipped; `obj.name(...)` is not a call of a
    file-level helper and is ignored.
    """
    pat = r"(?<![\w.$])" + re.escape(name)
    sites = []
    for i, line in enumerate(lines):
        code = _code_line(line, lang)
        if _FUNC_DECL[lang].match(code) or not re.search(pat + r"\s*\(", code):
            continue
        for args in _iter_call_args(lines, i + 1, pat):
            sites.append(_split_top_level_args(args))
    return sites


def _returner_desc(text, returners):
    """Source description if text calls a tainted-return helper, else None."""
    for name, desc in returners.items():
        if re.search(r"(?<![\w.$])" + re.escape(name) + r"\s*\(", text):
            return desc
    return None


def _flow_desc(text, tainted, lang, returners):
    """Source description of a tainted value in text, or None."""
    var, src = _flow_in(text, tainted, lang)
    if var:
        return tainted[var]
    if src:
        return src
    return _returner_desc(text, returners)


def _interproc_facts(lines, lang):
    """(scoped, returners) for helpers defined and called in this file.

    scoped: [(param, start, end, source)] for a parameter that every call
    site passes tainted data (a tainted variable, a direct source, or a
    call to a tainted-return helper); the taint holds only inside that
    function's lines. returners: {func_name: source} for a helper that
    returns tainted data on some path. Functions with no call sites keep
    clean parameters, and so does a parameter passed clean on any call,
    to avoid false positives. Iterated to a fixpoint, bounded.
    """
    returners = {}
    if lang not in _FUNC_DECL:
        return [], returners
    funcs = _function_spans(lines, lang)
    if not funcs:
        return [], returners
    seeded = {}  # (function index, param index) -> source
    for _ in range(len(funcs) + 1):
        flat = {funcs[fi][3][k]: desc for (fi, k), desc in seeded.items()}
        tainted = find_tainted_vars(lines, lang, returners, flat)
        new_rets = dict(returners)
        for name, start, end, _params in funcs:
            if name in new_rets:
                continue
            for idx in range(start, end + 1):
                m = re.search(r"\breturn\b(.*)", _code_line(lines[idx], lang))
                if m:
                    desc = _flow_desc(m.group(1), tainted, lang, returners)
                    if desc:
                        new_rets[name] = desc
                        break
        new_seeded = dict(seeded)
        for fi, (name, _start, _end, params) in enumerate(funcs):
            sites = _call_sites(lines, lang, name)
            if not sites:
                continue
            for k, pname in enumerate(params):
                if not pname or (fi, k) in new_seeded:
                    continue
                descs = [_flow_desc(args[k], tainted, lang, returners)
                         if k < len(args) else None for args in sites]
                if all(descs):
                    new_seeded[(fi, k)] = descs[0]
        if new_rets == returners and new_seeded == seeded:
            break
        returners, seeded = new_rets, new_seeded
    scoped = [(funcs[fi][3][k], funcs[fi][1], funcs[fi][2], desc)
              for (fi, k), desc in seeded.items()]
    return scoped, returners

LOOP_HEAD_RE = re.compile(r"^\s*(for|while|foreach)\b")


def _indent(line):
    return len(line) - len(line.lstrip())


def _taint_step(tainted, origin, line, lang, clear=True, indent=None,
                returners=None):
    """Apply one source line to a running taint map, in place.

    A source assignment taints its target and records the line's indent in
    `origin`. A plain reassignment to a value that uses no tainted variable
    clears the name only when it sits at the same or an outer indent as the
    source: a clean reassignment nested deeper (in an if/else or other
    block) may not run, so the flow is kept. Anything else (e.g. a call that
    still receives a tainted argument) leaves the map unchanged. With
    clear=False only source assignments are applied. A Ruby line holding
    several `;`-separated statements is replayed statement by statement,
    in order, at the line's indent — so `a = params[:x]; a = "clean"`
    ends clean. `||=`/`&&=` never clear: they assign only conditionally,
    so a tainted value already held survives them.
    """
    code = _code_line(line, lang)
    if lang == "rb":
        stmts = _rb_statements(code)
        if len(stmts) > 1:
            ind = indent if indent is not None else _indent(line)
            for stmt in stmts:
                _taint_step(tainted, origin, stmt, lang, clear, indent=ind,
                            returners=returners)
            return
    ind = indent if indent is not None else _indent(line)
    single = find_tainted_vars([line], lang, returners)
    if single:
        tainted.update(single)
        for name in single:
            origin[name] = ind
        return
    copy = _copy_assign(code, lang)
    if copy and copy[1] in tainted:
        tainted[copy[0]] = tainted[copy[1]]
        origin[copy[0]] = ind
        return
    if not clear:
        return
    for pat in ASSIGN_PATTERNS[lang]:
        m = _assign_match(code, pat, lang)
        if not m or "{" in pat:
            continue
        lhs, rhs = m.group(1), m.group(2)
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", code[m.start():]):
            continue
        op = code[m.end(1):m.start(2)]
        if "||" in op or "&&" in op:
            continue  # conditional assignment: never clears
        if (lhs in tainted and tainted_in_call(rhs, tainted) is None
                and ind <= origin.get(lhs, 0)):
            del tainted[lhs]
            origin.pop(lhs, None)
        break


def _enclosing_loops(lines, idx):
    """0-based indexes of the loop headers whose body contains lines[idx],
    innermost first. Blocks are recognised by indentation."""
    loops = []
    floor = _indent(lines[idx])
    for j in range(idx - 1, -1, -1):
        if floor == 0:
            break
        if not lines[j].strip():
            continue
        ind = _indent(lines[j])
        if ind < floor:
            if LOOP_HEAD_RE.match(lines[j]):
                loops.append(j)
            floor = ind
    return loops


def _loop_end(lines, j):
    """0-based index of the last non-blank line of the loop headed at j."""
    head = _indent(lines[j])
    end = j
    for k in range(j + 1, len(lines)):
        if lines[k].strip():
            if _indent(lines[k]) <= head:
                break
            end = k
    return end


# Last prefix computed by _php_tainted_asof: the function is pure in
# (lines, upto_line), so a later call on the same file replays only the
# lines since the last call instead of the whole file. The strong
# reference to lines keeps the identity check exact. Callers only read
# the returned dict, but a copy is returned so a caller can never
# corrupt the cached state.
_php_asof_cache = {"lines": None, "upto": 0, "tainted": {}}


def _php_tainted_asof(lines, upto_line):
    """Tainted PHP vars as of a given call line (1-based, inclusive).

    DESER001-only view of taint: assignments are replayed in order, so
    a reassignment to trusted data — or an assignment that only happens
    after the call — does not count. Taint propagates through plain
    copies ($b = $a) but not through function calls, which may validate
    or sanitize (e.g. path.resolve). Line comments are stripped first
    so a source named only in a comment cannot taint a variable.
    """
    cache = _php_asof_cache
    if cache["lines"] is not lines or upto_line < cache["upto"]:
        tainted = {}
        start = 0
    else:
        tainted = cache["tainted"]
        start = cache["upto"]
    pat = ASSIGN_PATTERNS["php"][0]
    for line in lines[start:upto_line]:
        code = _strip_line_comment(line, ("//", "#"))
        m = re.search(pat, code)
        if not m:
            continue
        lhs, rhs = m.group(1), m.group(2)
        # avoid `==`, `!=`, `<=`, `>=` false matches
        before = code[m.start():]
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
            continue
        if _source_hit(rhs, "php"):
            tainted[lhs] = rhs.strip()[:60]
        else:
            src_var = tainted_in_call(rhs, tainted)
            if src_var and "(" not in rhs:
                # plain copy of a tainted variable: propagate its source
                tainted[lhs] = tainted[src_var]
            elif lhs in tainted:
                # reassigned to untainted data: taint no longer flows
                del tainted[lhs]
    cache["lines"] = lines
    cache["upto"] = upto_line
    cache["tainted"] = tainted
    return dict(tainted)


def tainted_in_call(arg_text, tainted):
    """Return the tainted var name flowing into this call, or None."""
    for var in tainted:
        if word_in(arg_text, var):
            return var
    return None


def _flow_in(args, tainted, lang):
    """Taint flow into call arguments against an explicit tainted map.

    Returns (var_name_or_None, source_text_or_None). Detects variables
    assigned from tainted sources AND direct source usage such as
    query($_GET['id']) (1-hop).
    """
    if args is None:
        return None, None
    var = tainted_in_call(args, tainted)
    if var:
        return var, tainted[var]
    for pat in TAINT_SOURCES[lang]:
        m = re.search(pat, args)
        if m:
            return None, m.group(0)
    return None, None


def call_args(line, func_pat):
    """Extract the argument text of the first func_pat( ... ) call on a line.

    Handles one level of nested parens. Returns None if no call found.
    """
    m = re.search(func_pat + r"\s*\(", line)
    if not m:
        return None
    i = m.end()
    depth = 1
    start = i
    in_str = None
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[start:i]
        i += 1
    return line[start:]  # unterminated; return what we have


def _first_arg(args):
    """Return the first top-level comma-separated argument."""
    parts = _split_top_level_args(args)
    return parts[0] if parts else args


def _split_top_level_args(args):
    """Split argument text on top-level commas (nesting/string aware)."""
    parts = []
    depth = 0
    in_str = None
    start = 0
    i = 0
    while i < len(args):
        ch = args[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "\"'`":
            in_str = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(args[start:i])
            start = i + 1
        i += 1
    parts.append(args[start:])
    return parts


def _iter_call_args(lines, start_line, func_pat):
    """Yield the argument text of every func_pat(...) call starting on
    start_line (1-based), collecting across physical lines until the
    parens balance. Handles several calls on one line.
    """
    text = "\n".join(lines[start_line - 1:])
    first_line = lines[start_line - 1]
    for m in re.finditer(func_pat + r"\s*\(", first_line):
        start = m.end()  # just after '('; same offset in joined text
        depth = 1
        in_str = None
        i = start
        while i < len(text):
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            elif ch in "\"'`":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    yield text[start:i]
                    break
            i += 1
        else:
            yield text[start:]  # unterminated; return what we have


def _formatted_sites(lines, lang):
    """[(name, line_idx)] for variables assigned a dynamically-built string.

    q = f"SELECT ...{x}" / q = `...${x}` / q := fmt.Sprintf(...) /
    $q = "...$x..." — string-built before reaching a sink (SQLi-relevant).
    """
    dq = r'"(?:[^"\\]|\\.)*"'
    sq = r"'(?:[^'\\]|\\.)*'"
    qstr = f"(?:{dq}|{sq})"
    eq = r"(?<![=!<>])=(?!=)"
    pats = {
        "js": [
            rf"([A-Za-z_$][\w$]*)\s*{eq}\s*`[^`]*\$\{{",
            rf"([A-Za-z_$][\w$]*)\s*{eq}\s*(?:{qstr}|`[^`]*`)\s*\+\s*(?![\s'\"`])",
            rf"([A-Za-z_$][\w$]*)\s*{eq}\s*[A-Za-z_$][\w$.\[\]()]*\s*\+\s*['\"`]",
        ],
        "py": [
            rf"([A-Za-z_]\w*)\s*{eq}\s*f['\"]",
            rf"([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*%\s*(?:\(|\w)",
            rf"([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\.format\s*\(",
            rf"([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\+\s*(?![\s'\"])",
            rf"([A-Za-z_]\w*)\s*{eq}\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*['\"]",
        ],
        "go": [
            rf"([A-Za-z_]\w*)\s*(?::=|{eq})\s*fmt\.Sprintf\s*\(",
            rf"([A-Za-z_]\w*)\s*(?::=|{eq})\s*(?:{dq}|`[^`]*`)\s*\+\s*(?![\s\"`])",
            rf"([A-Za-z_]\w*)\s*(?::=|{eq})\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*[\"`]",
        ],
        "php": [
            rf"(\$[A-Za-z_]\w*)\s*{eq}\s*\"[^\"]*\$",
            rf"(\$[A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\.\s*(?![\s'\"])",
            rf"(\$[A-Za-z_]\w*)\s*{eq}\s*\$[A-Za-z_]\w*(?:->\w+|\[\s*['\"]?\w+['\"]?\s*\])*\s*\.\s*['\"]",
        ],
        # Ruby: double-quoted / backtick string with #{...} interpolation.
        "rb": [r"([A-Za-z_]\w*)\s*=\s*(?:\"[^\"]*#\{|`[^`]*#\{)"],
    }
    sites = []
    lang_pats = pats.get(lang)
    if not lang_pats:
        return sites
    for idx, line in enumerate(lines):
        code = _code_line(line, lang)
        for pat in lang_pats:
            m = re.search(pat, code)
            if m:
                sites.append((m.group(1), idx))
                break
    return sites


def find_formatted_vars(lines, lang):
    """Names of variables assigned a dynamically-built string anywhere."""
    return {name for name, _idx in _formatted_sites(lines, lang)}


_PHP_FUNC_DECL = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*"
    r"function\s+&?[A-Za-z_]\w*\s*\(")
_JS_FUNC_EXPR = re.compile(r"(?:\bfunction\b[^{]*|=>\s*)\{\s*$")


def _scope_spans(lines, lang):
    """[(start, end)] 0-based inclusive spans of function bodies.

    Used to keep a formatted-string assignment inside the function that
    made it. py/js/go reuse _function_spans; js also counts function
    expressions and arrow bodies opened at the end of a line; php
    counts `function name(` declarations.
    """
    if lang in _FUNC_DECL:
        spans = [(s, e) for _n, s, e, _p in _function_spans(lines, lang)]
    else:
        spans = []
    if lang == "js":
        for i, line in enumerate(lines):
            code = _code_line(line, lang)
            if not _FUNC_DECL["js"].match(code) and _JS_FUNC_EXPR.search(code):
                spans.append((i, _brace_end(lines, i, lang)))
    elif lang == "php":
        for i, line in enumerate(lines):
            if _PHP_FUNC_DECL.match(_code_line(line, lang)):
                spans.append((i, _brace_end(lines, i, lang)))
    return spans


def _taint_note(var, src, sink):
    """Human-readable taint flow note, or None."""
    if var:
        return f"{src} -> {var} -> {sink}"
    if src:
        return f"{src} -> {sink}"
    return None


# ---------------------------------------------------------------------------
# Rule context + generic helpers
# ---------------------------------------------------------------------------

class Ctx:
    """Per-file scan context."""

    def __init__(self, path, lang, lines):
        self.path = path
        self.lang = lang
        self.lines = lines
        scoped, returners = _interproc_facts(lines, lang)
        self.returners = returners
        self.scoped = scoped
        self.tainted = find_tainted_vars(lines, lang, returners)
        fmt_sites = _formatted_sites(lines, lang)
        self.formatted = {name for name, _idx in fmt_sites}
        # Each assignment is visible only inside its innermost enclosing
        # function (the whole file when it sits at top level), so a
        # built string in one function does not taint a same-named
        # constant query in another.
        spans = _scope_spans(lines, lang) if fmt_sites else []
        self._fmt_scoped = []
        for name, idx in fmt_sites:
            inner = (0, len(lines) - 1)
            for start, end in spans:
                if start <= idx <= end and end - start < inner[1] - inner[0]:
                    inner = (start, end)
            self._fmt_scoped.append((name, inner[0], inner[1]))
        self._asof_line = 0      # lines replayed into _asof_state so far
        self._asof_state = {}
        self._asof_origin = {}
        self._seed_saved = {}    # scoped-seed index -> prior taint (or None)
        self._fmt_asof_line = 0  # lines replayed into _fmt_asof_state
        self._fmt_asof_state = set()
        self._loop_tail_cache = {}  # loop head -> whole-body back-edge taint
        self._rb_code_lines = None  # comment-stripped lines, built once

    def formatted_at(self, lineno):
        """Formatted vars whose assignment's function encloses lineno."""
        idx = lineno - 1
        return {name for name, start, end in self._fmt_scoped
                if start <= idx <= end}

    def formatted_asof(self, lineno):
        """Formatted (interpolated-string) vars as of a sink line.

        `find_formatted_vars` is file-wide, so a variable interpolated
        later in the file — or reassigned to a constant before the sink
        — would wrongly flag an earlier or cleaned `where(q)`. Replay
        assignments in order instead: an interpolated-string assignment
        adds the name, a plain `=` reassignment to a non-interpolated
        value removes it, and `||=`/`&&=` leave it alone (conditional).
        Other languages return the file-wide set here; their SQLi
        rules use formatted_at() (function-scoped) instead.
        """
        if self.lang != "rb":
            return set(self.formatted)
        # Incremental like taint_asof: replay only the lines since the
        # last call, restarting when a caller moves backwards. Rules
        # scan lines in order, so a sink usually adds a few lines.
        if lineno < self._fmt_asof_line:
            self._fmt_asof_line = 0
            self._fmt_asof_state = set()
        state = self._fmt_asof_state
        while self._fmt_asof_line < lineno \
                and self._fmt_asof_line < len(self.lines):
            code = _code_line(self.lines[self._fmt_asof_line], "rb")
            for stmt in _rb_statements(code):
                m = re.search(
                    r"([A-Za-z_]\w*)\s*(\|\|=|&&=|=)\s*(.+)", stmt)
                if not m:
                    continue
                var, op, rhs = m.group(1), m.group(2), m.group(3)
                if _rb_interp_present(rhs) and ('"' in rhs or "`" in rhs):
                    state.add(var)
                elif op == "=":
                    state.discard(var)
            self._fmt_asof_line += 1
        return set(state)

    def hit(self, rule_id, severity, title, lineno, why, fix, taint=None,
            cwe=None):
        trace = self._taint_trace(taint, lineno) if taint else None
        return Finding(rule_id, severity, title, self.path, lineno,
                       snippet_of(self.lines, lineno), why, fix, taint,
                       cwe=cwe, trace=trace)

    def _assignment_line(self, var, before):
        """Last line < `before` (1-based) that assigns to `var`, or None."""
        pats = ASSIGN_PATTERNS.get(self.lang)
        if not pats:
            return None
        for idx in range(min(before - 1, len(self.lines)), 0, -1):
            code = _code_line(self.lines[idx - 1], self.lang)
            for pat in pats:
                m = _assign_match(code, pat, self.lang)
                if m and m.group(1).strip().lstrip("@$") == var:
                    return idx
        return None

    def _taint_trace(self, taint, sink_line):
        """Line-numbered taint hops for a finding (competitor study §1.3).

        The engine's note names the flow ("src -> var -> sink") but not
        where each hop happened. Walk assignments backwards from the
        sink through the tainted variables to give the trace Semgrep's
        --dataflow-traces made standard: input line -> assignment
        line(s) -> sink line. Best-effort by design: when a hop cannot
        be located, the walk stops and the partial trace still helps.
        """
        parts = [p.strip() for p in taint.split(" -> ")]
        if len(parts) < 2:
            return None
        hops = []
        var = parts[1] if len(parts) == 3 else None
        seen = set()
        cur = sink_line
        while var and var not in seen and len(hops) < 4:
            seen.add(var)
            aline = self._assignment_line(var, cur)
            if aline is None:
                break
            hops.append((aline, var))
            code = _code_line(self.lines[aline - 1], self.lang)
            nxt = None
            for name in self.taint_asof(aline):
                if name != var and re.search(r"\b%s\b" % re.escape(name), code):
                    nxt = name
                    break
            var, cur = nxt, aline
        hops.reverse()
        if not hops:
            return None
        trace = [(hops[0][0], "input: %s" % parts[0])]
        trace += [(ln, "via %s" % v) for ln, v in hops[1:]]
        trace.append((sink_line, "sink: %s" % parts[-1]))
        return trace

    def _scope_seeds(self, idx):
        """Enter/leave helper-parameter taint (issue #223) at line idx.

        A parameter seed is tainted from its function's first line and
        restored to its prior value once replay passes the function's last
        line, so it never leaks into other functions that reuse the name.
        The prior value is saved on entry, so a same-named top-level taint
        survives the function body.
        """
        for k, (name, _start, end, _desc) in enumerate(self.scoped):
            if k in self._seed_saved and end < idx:
                prior = self._seed_saved.pop(k)
                if prior is None:
                    self._asof_state.pop(name, None)
                else:
                    self._asof_state[name] = prior
        for k, (name, start, _end, desc) in enumerate(self.scoped):
            if start == idx and k not in self._seed_saved:
                self._seed_saved[k] = self._asof_state.get(name)
                self._asof_state[name] = desc

    def taint_asof(self, lineno):
        """Tainted variables as of a sink line (1-based, inclusive).

        Assignments are replayed in file order, so a source below the sink
        does not taint it. Rules scan lines in order, so the replay is
        incremental; going backwards restarts it. Inside a for/while body
        the next iteration also reaches the sink with whatever taint the
        rest of the body leaves behind (loop back-edge), so that is added.
        """
        if lineno < self._asof_line:
            self._asof_line = 0
            self._asof_state = {}
            self._asof_origin = {}
            self._seed_saved = {}
        while self._asof_line < lineno:
            j = self._asof_line
            self._scope_seeds(j)
            _taint_step(self._asof_state, self._asof_origin,
                        self.lines[j], self.lang, returners=self.returners)
            self._asof_line += 1
        idx = lineno - 1
        self._scope_seeds(idx)
        result = dict(self._asof_state)
        for j in _enclosing_loops(self.lines, idx):
            # The back-edge taint of a loop is the taint its whole body
            # leaves behind, so it is the same for every sink in that
            # loop: compute it once per loop and reuse it. It is a
            # superset of the old per-sink tail (lines after the sink
            # only) — a copy chain that starts before the sink and
            # lands after it also reaches the sink on the next
            # iteration — so a sink can only gain taint, never lose it.
            tail = self._loop_tail_cache.get(j)
            if tail is None:
                tail, tail_origin = {}, {}
                for line in self.lines[j + 1:_loop_end(self.lines, j) + 1]:
                    _taint_step(tail, tail_origin, line, self.lang,
                                returners=self.returners)
                self._loop_tail_cache[j] = tail
            result.update(tail)
        return result

    def flow(self, args, lineno=None):
        """Taint flow into call arguments.

        Returns (var_name_or_None, source_text_or_None). Detects variables
        assigned from tainted sources AND direct source usage such as
        query($_GET['id']) (1-hop). With lineno, taint is evaluated as of
        that sink line; without it, the file-wide view is used.
        """
        tainted = self.tainted if lineno is None else self.taint_asof(lineno)
        return _flow_in(args, tainted, self.lang)


def regex_rule(ctx, rule_id, severity, title, patterns, why, fix,
               exclude=None, cwe_cb=None):
    """Generic regex-per-line rule. patterns: {lang: [regex, ...]}.

    cwe_cb, when given, is called as cwe_cb(ctx, lineno, line) for a
    matched line and may return a per-finding CWE id that overrides
    the rule's CWE (e.g. CRY004: GCM nonce CWE-323 vs CBC IV
    CWE-329); returning None keeps the rule default.
    """
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in patterns.get(ctx.lang, []):
            if re.search(pat, line):
                if exclude and exclude(line):
                    continue
                cwe = cwe_cb(ctx, i, line) if cwe_cb else None
                findings.append(ctx.hit(rule_id, severity, title, i,
                                        why, fix, cwe=cwe))
                break  # one finding per line per rule
    return findings


# Lines that are clearly test/example placeholders, not real secrets.
PLACEHOLDER_RE = re.compile(
    r"(?i)(your[_-]?|test[_-]?|example[_-]?|sample[_-]?|xxx+|changeme|"
    r"placeholder|dummy|fake|<[^>]+>|\{[^}]*\}|\$\{|\bpassword123\b|"
    r"\b123456\b|\bqwerty\b)")


def _secret_value_ok(value):
    v = value.strip()
    if PLACEHOLDER_RE.search(v):
        return False
    if len(set(v)) < 4:          # "aaaaaaa", "xxxxxxxx"
        return False
    return True


# ---------------------------------------------------------------------------
# SEC — hardcoded secrets
# ---------------------------------------------------------------------------

def rule_SEC001(ctx):
    """Hardcoded API key / token / secret."""
    pats = {
        "js": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*"
               r"['\"]([^'\"\s]{12,})['\"]"],
        "py": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*=\s*"
               r"['\"]([^'\"\s]{12,})['\"]"],
        "go": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*[:=]\s*"
               r"\"([^\"]{12,})\""],
        "php": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
                r"access[_-]?token|secret[_-]?key|client[_-]?secret)\s*=>?\s*"
                r"['\"]([^'\"\s]{12,})['\"]"],
    }

    def exclude(line):
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getenv\s*\()", line):
            return True
        m = re.search(r"['\"]([^'\"]+)['\"]\s*$", line)
        return m is not None and not _secret_value_ok(m.group(1))

    return regex_rule(
        ctx, "SEC001", "high", "Hardcoded API key / token / secret", pats,
        "Secrets baked into source leak through version control, logs and "
        "build artifacts. Anyone with read access owns the credential.",
        "Load secrets from environment variables or a secrets manager "
        "(e.g. process.env.API_KEY, os.environ[\"API_KEY\"]). Rotate any "
        "exposed key immediately.",
        exclude=exclude)


def rule_SEC002(ctx):
    """Hardcoded password."""
    pats = {
        "js": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]"],
        "py": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*=\s*['\"]([^'\"\s]{4,})['\"]"],
        "go": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*[:=]\s*\"([^\"]{4,})\""],
        "php": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?![A-Za-z])\s*=>?\s*['\"]([^'\"\s]{4,})['\"]"],
    }

    def exclude(line):
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getpass|prompt\s*\()", line):
            return True
        m = re.search(r"['\"]([^'\"]+)['\"]", line)
        return m is not None and not _secret_value_ok(m.group(1))

    return regex_rule(
        ctx, "SEC002", "high", "Hardcoded password", pats,
        "Passwords in source are visible to everyone with repo access and "
        "persist in git history forever.",
        "Read credentials from env vars or a vault at runtime. Rotate any "
        "exposed password.",
        exclude=exclude)


def rule_SEC003(ctx):
    """Private key material committed to source."""
    pats = {lang: [r"-----BEGIN (?:RSA )?PRIVATE KEY-----"]
            for lang in ("js", "py", "go", "php")}
    return regex_rule(
        ctx, "SEC003", "critical", "Private key in source code", pats,
        "A committed private key is a fully compromised identity. Cloning "
        "the repo (or any leak of it) hands attackers the key.",
        "Delete the key from the repo AND from git history (e.g. git filter-"
        "repo), revoke/replace the keypair, load keys from a secrets manager.",
        exclude=lambda line: "BEGIN PUBLIC KEY" in line)


def rule_SEC004(ctx):
    """AWS access key ID."""
    pats = {lang: [r"\bAKIA[0-9A-Z]{16}\b"]
            for lang in ("js", "py", "go", "php")}
    return regex_rule(
        ctx, "SEC004", "high", "Hardcoded AWS access key ID", pats,
        "AWS keys in code get harvested by scanners within minutes of a "
        "public push and abused for cryptomining / data theft.",
        "Use IAM roles / instance profiles or env vars. Deactivate the "
        "exposed key in the AWS console immediately.")


def rule_SEC005(ctx):
    """High-entropy string assigned to a secret-looking variable."""
    name_pat = re.compile(
        r"(?i)(token|secret|api[_-]?key|password|passwd|private[_-]?key)")
    str_pat = {
        "js": re.compile(r"['\"`]([^'\"`\s]{20,})['\"`]"),
        "py": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
        "go": re.compile(r"\"([^\"]{20,})\""),
        "php": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
    }
    # don't double-report lines already caught by SEC001/SEC002
    findings = []
    lit = str_pat[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not name_pat.search(line):
            continue
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getpass)", line):
            continue
        m = lit.search(line)
        if not m:
            continue
        val = m.group(1)
        if not _secret_value_ok(val):
            continue
        if shannon_entropy(val) >= 4.5:
            findings.append(ctx.hit(
                "SEC005", "medium", "High-entropy secret-like string", i,
                "A long, random-looking string stored under a secret-like "
                "name is almost certainly a real credential baked into code.",
                "Move it to an environment variable or secrets manager and "
                "rotate it."))
    return findings


# ---------------------------------------------------------------------------
# SQLI — SQL injection
# ---------------------------------------------------------------------------

SQLI_WHY = ("User input concatenated into a SQL string lets attackers break "
            "out of the query — classic `' OR '1'='1` — to read, modify or "
            "delete data, or escalate to OS command execution.")
SQLI_FIX = ("Use parameterized queries / prepared statements with bound "
            "parameters (?, $1, %s, :name). Never build SQL by concatenating "
            "strings.")


def _sqli_js(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.(query|execute)")
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        if ("${" in first
                or re.search(r"['\"`]\s*\+\s*|\+\s*['\"`]", first)
                or first in ctx.formatted_at(i)):
            out.append(ctx.hit("SQLI001", "high",
                               "SQL injection via string building (JS/TS)", i,
                               SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "query")))
        elif taint_var and "?" not in first and "$1" not in first:
            out.append(ctx.hit(
                "SQLI001", "high", "Tainted input into SQL query (JS/TS)", i,
                SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "query")))
    return out


def _sqli_py(ctx):
    # SQLAlchemy text() is a sink only when the file imports it — a bare
    # text() elsewhere (e.g. an lxml element) is not SQL at all. The
    # qualified sqlalchemy.text() form needs `import sqlalchemy`.
    sa_text_imported = any(
        re.search(r"^\s*from\s+sqlalchemy[\w.]*\s+import\b[^\n#]*\btext\b",
                  line)
        for line in ctx.lines)
    sa_module = sa_text_imported or any(
        re.search(r"^\s*import\s+sqlalchemy\b", line) for line in ctx.lines)
    out = []
    for i, line in enumerate(ctx.lines, 1):
        sink = None
        args = call_args(line, r"\.(execute|executemany|executescript)")
        if args is not None:
            sink = "execute"
        else:
            # Django .raw()/.extra() escape hatches. .raw() only counts
            # when the receiver looks like a Django manager/queryset (a
            # .objects. chain or a model class); .extra() is
            # Django-specific on its own.
            m = re.search(r"([\w.]+)\.(raw|extra)\s*\(", line)
            if m:
                receiver, method = m.group(1), m.group(2)
                if (method == "extra" or ".objects" in receiver
                        or re.search(r"[A-Z]\w*$", receiver)):
                    args = call_args(line, r"\.(raw|extra)")
                    sink = method
            elif sa_text_imported or sa_module:
                if sa_module:
                    args = call_args(line, r"sqlalchemy\.text")
                if args is None and sa_text_imported:
                    args = call_args(line, r"(?<![\w.])text")
                if args is not None:
                    sink = "text"
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (re.match(r"""f['"]""", first) is not None
                   or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
                   or ".format(" in first
                   or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first)
                   is not None
                   or first in ctx.formatted_at(i))
        has_placeholder = ("?" in first or "%s" in first
                           or re.search(r":\w|%\(", first) is not None)
        if dynamic:
            out.append(ctx.hit("SQLI002", "high",
                               "SQL injection via string formatting (Python)",
                               i, SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 sink)))
        elif taint_var and not has_placeholder:
            out.append(ctx.hit(
                "SQLI002", "high",
                f"Tainted input into SQL {sink} (Python)",
                i, SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, sink)))
    return out


def _sqli_go(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.(Query|QueryRow|Exec)\b")
        if args is None:
            continue
        first = _first_arg(args).strip()
        taint_var, taint_src = ctx.flow(args, i)
        if ("fmt.Sprintf" in first
                or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                or first in ctx.formatted_at(i)):
            out.append(ctx.hit("SQLI003", "high",
                               "SQL injection via string building (Go)", i,
                               SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "Query")))
        elif taint_var and "?" not in first and "$1" not in first \
                and not is_string_literal(first):
            # A bare literal cannot carry taint: flow() matches a tainted
            # variable name as a word inside the literal, so without this
            # a gin source line flags itself — u := c.Query("u") contains
            # .Query("u"), and "u" is the tainted variable's name (#101).
            # String building above is unaffected (it is checked first).
            out.append(ctx.hit(
                "SQLI003", "high", "Tainted input into SQL query (Go)", i,
                SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "Query")))
    return out


def _sqli_php(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"(mysql_query|mysqli_query|->query)")
        if args is None:
            continue
        # mysqli_query($conn, $sql): the query may be the 2nd arg
        taint_var, taint_src = ctx.flow(args, i)
        formatted_hit = any(word_in(args, v) for v in ctx.formatted_at(i))
        if (re.search(r"""\$\w+\s*\.\s*['"]|['"]\s*\.\s*\$\w+""", args)  # loophalt: skip=REDOS002
                or formatted_hit):
            out.append(ctx.hit("SQLI004", "high",
                               "SQL injection via string concat (PHP)", i,
                               SQLI_WHY, SQLI_FIX,
                               taint=_taint_note(taint_var, taint_src,
                                                 "query")))
        elif taint_var and "?" not in args:
            out.append(ctx.hit(
                "SQLI004", "high", "Tainted input into SQL query (PHP)", i,
                SQLI_WHY, SQLI_FIX,
                taint=_taint_note(taint_var, taint_src, "query")))
    return out


def _rb_call_args(ctx, start_line, func_pat, code_lines=None):
    """Yield (match, args) for every func_pat call starting on start_line.

    Parenthesized calls are collected across physical lines until the
    parens balance (via _iter_call_args) on comment-stripped lines, so
    a commented-out call never yields. Ruby command-style calls without
    parens (`system "ls #{x}"`, `eval code`) yield the rest of the line
    as their args. Several calls on one line each yield separately.
    The current line is checked for a call start first, so lines with
    no sink do not pay for joining the rest of the file.
    """
    if code_lines is None:
        # Stripping every line is the expensive part, and callers ask
        # once per line — rebuild the file only on the first call and
        # reuse it for the rest of the scan. Callers only read the
        # list, so sharing it is safe. An explicitly passed code_lines
        # (e.g. _rb_hash_code output) still wins.
        if ctx._rb_code_lines is None:
            ctx._rb_code_lines = [_code_line(l, "rb") for l in ctx.lines]
        code_lines = ctx._rb_code_lines
    first_line = code_lines[start_line - 1]
    if not re.search(func_pat, first_line):
        return
    text = "\n".join(code_lines[start_line - 1:])
    for m in re.finditer(func_pat + r"\s*\(", first_line):
        start = m.end()  # just after '('; same offset in joined text
        depth = 1
        in_str = None
        i = start
        while i < len(text):
            ch = text[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            elif ch in "\"'`":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    yield m, text[start:i]
                    break
            i += 1
        else:
            yield m, text[start:]  # unterminated; return what we have
    # command-style: `name arg` with no paren after the name
    for m in re.finditer(func_pat + r"(?!\s*\()", first_line):
        rest = first_line[m.end():].strip()
        if rest and not rest.startswith("("):
            yield m, rest


def _rb_hash_condition(args):
    """True if args look like a parameterized ActiveRecord hash condition.

    `where(name: x)` and `where({name: x})` bind the value — the
    interpolated/tainted value inside is a bound parameter, not SQL.
    """
    return re.match(r"\s*\{?\s*[A-Za-z_]\w*\s*:", args) is not None


def _rb_percent_x(code):
    """Inner text of a %x literal on this code line, or None.

    Accepts paired delimiters (%x(...), %x[...], %x{...}, %x<...>) and
    any other non-alphanumeric delimiter (%x!...!, %x|...|, %x/.../),
    depth-aware for paired forms, backslash-aware throughout.
    """
    m = re.search(r"(?<![\w\]\)}])%x(.)", code)
    if not m:
        return None
    d = m.group(1)
    if d.isalnum() or d in " \t":
        return None
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    if d in pairs:
        depth = 1
        j = m.end()
        while j < len(code):
            if code[j] == "\\":
                j += 2
                continue
            if code[j] == d:
                depth += 1
            elif code[j] == pairs[d]:
                depth -= 1
                if depth == 0:
                    return code[m.end():j]
            j += 1
        return None
    j = m.end()
    while j < len(code):
        if code[j] == "\\":
            j += 2
            continue
        if code[j] == d:
            return code[m.end():j]
        j += 1
    return None


def _rb_interp_flow(ctx, text, lineno):
    """Taint flow through Ruby #{...} spans only.

    A tainted variable name can also appear as an ordinary word in the
    surrounding string (a SQL column, a shell word), which would
    mislabel the flow — so check each interpolated expression on its
    own instead of the whole string. `#{...}` inside a single-quoted
    literal is plain text, so those literals are stripped first.
    """
    # Blank out non-interpolating string spans so '#{...}' inside a
    # single-quoted literal is not mistaken for live interpolation;
    # interpolating spans are kept, so '#{...}' nested in single quotes
    # inside "..." (where the quotes are literal) still flows.
    parts, pos = [], 0
    for s, e, interp in _rb_string_spans(text):
        parts.append(text[pos:s])
        parts.append(text[s:e] if interp else "''")
        pos = e
    parts.append(text[pos:])
    text = "".join(parts)
    for expr in re.findall(r"#\{([^}]*)\}", text):
        var, src = ctx.flow(expr, lineno)
        if var or src:
            return var, src
    return None, None


def _sqli_rb(ctx):
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        seen = set()
        for _m, args in _rb_call_args(
                ctx, i, r"(?:\.(where|find_by_sql)|(?<![\w.])(where|find_by_sql))\b"):
            if args in seen:
                continue  # same call found twice (paren + command-style)
            seen.add(args)
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            if _rb_interp_present(first):
                # "name = '#{name}'" / "id = #{params[:id]}": interpolation
                # builds SQL from code — the variable may be user input.
                # Interpolation inside a hash condition or a bound array
                # value is a parameter, not SQL text, so it stays silent.
                if _rb_hash_condition(args):
                    continue
                out.append(ctx.hit("SQLI005", "high",
                                   "SQL injection via string interpolation (Ruby)",
                                   i, SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(
                                       *_rb_interp_flow(ctx, first, i),
                                       "where")))
            elif first in ctx.formatted_asof(i):
                out.append(ctx.hit("SQLI005", "high",
                                   "SQL injection via interpolated string (Ruby)",
                                   i, SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "where")))
            elif (taint_var or taint_src) and "?" not in args \
                    and not _rb_hash_condition(args):
                # hash conditions (where(name: x)) are parameterized and
                # safe; a bare tainted variable — or a direct source such
                # as params[:query] with no variable — as the query is not.
                out.append(ctx.hit(
                    "SQLI005", "high", "Tainted input into SQL query (Ruby)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "where")))
    return out


# ---------------------------------------------------------------------------
# XSS — cross-site scripting
# ---------------------------------------------------------------------------

def rule_XSS001(ctx):
    """innerHTML / outerHTML assigned (+=) dynamic content."""
    pats = {"js": [r"\.(innerHTML|outerHTML)\s*\+?=(?!=)\s*(?![\"'`]\s*;)"]}
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(pats["js"][0], line)
        if not m:
            continue
        rhs = line[m.end():]
        rhs_code = re.sub(r"\s*//.*$", "", rhs)  # ignore trailing comment
        if is_string_literal(rhs_code.rstrip(" ;")):
            continue  # static HTML string: safe
        taint_var, taint_src = ctx.flow(rhs, i)
        findings.append(ctx.hit(
            "XSS001", "high", "Dynamic HTML via innerHTML", i,
            "Assigning attacker-influenced strings to innerHTML executes "
            "arbitrary JavaScript in the victim's browser (session theft, "
            "defacement, malware).",
            "Use textContent for text, or sanitize HTML with DOMPurify before "
            "assigning to innerHTML.",
            taint=_taint_note(taint_var, taint_src, "innerHTML")))
    return findings


def rule_XSS002(ctx):
    """document.write with dynamic content."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"document\.write(?:ln)?")
        if args is None or is_string_literal(args):
            continue
        taint_var, taint_src = ctx.flow(args, i)
        out.append(ctx.hit(
            "XSS002", "medium", "Dynamic document.write()", i,
            "document.write with dynamic content is an XSS sink and also "
            "blocks page rendering.",
            "Build DOM with createElement/textContent or sanitize first.",
            taint=_taint_note(taint_var, taint_src, "document.write")))
    return out


def rule_XSS003(ctx):
    """React dangerouslySetInnerHTML."""
    pats = {"js": [r"dangerouslySetInnerHTML\s*="]}
    return regex_rule(
        ctx, "XSS003", "high", "dangerouslySetInnerHTML used", pats,
        "The name says it all: raw HTML is injected into the DOM. If any "
        "part of __html comes from user input, it is stored/reflected XSS.",
        "Avoid it; render text/JSX instead, or sanitize with DOMPurify.")


def rule_XSS004(ctx):
    """PHP echo/print of superglobals without escaping.

    Also covers the attacker-influenced $_SERVER keys (issue #94):
    PHP_SELF and REQUEST_URI carry the request path, HTTP_REFERER and
    HTTP_USER_AGENT are attacker-controlled headers, so echoing any of
    them unescaped is reflected XSS — e.g. <form action="<?php echo
    $_SERVER['PHP_SELF']; ?>">.
    """
    # $_SERVER keys an attacker can influence (issue #94).
    server_keys = r"(PHP_SELF|REQUEST_URI|HTTP_REFERER|HTTP_USER_AGENT)"
    server = r"\$_SERVER\[['\"]?" + server_keys + r"['\"]?\]"
    pats = {"php": [r"<\?=\s*\$_(GET|POST|REQUEST|COOKIE)\b",
                    r"\b(echo|print)\s+[^;]*\$_(GET|POST|REQUEST|COOKIE)\b",
                    r"<\?=\s*" + server,
                    r"\b(echo|print)\s*\(?\s*[^;]*" + server]}
    super_pat = r"(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|" + server + r")"
    esc_call = r"\b(?:htmlspecialchars|htmlentities)\s*\("
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        matched = False
        for pat in pats["php"]:
            m = re.search(pat, line)
            if not m:
                continue
            matched = True
            if "htmlspecialchars" in line or "htmlentities" in line:
                break  # escaped: safe
            findings.append(ctx.hit(
                "XSS004", "high", "Unescaped echo of user input (PHP)", i,
                "Printing $_GET/$_POST — or the attacker-influenced "
                "$_SERVER keys PHP_SELF, REQUEST_URI, HTTP_REFERER and "
                "HTTP_USER_AGENT — directly reflects attacker input into "
                "the page: reflected XSS.",
                "Escape with htmlspecialchars($v, ENT_QUOTES, 'UTF-8')."))
            break
        if matched:
            continue
        code = _code_line(line, "php")
        if re.search(esc_call, code):
            continue
        m = re.search(r"(?:<\?=|\b(?:echo|print))\s*(?:\(\s*)?([^;?\s][^;?]*)",
                      code)
        if not m:
            continue
        expr = m.group(1)
        taint_var, taint_src = ctx.flow(expr, i)
        if not taint_var or not taint_src:
            continue
        if not re.search(re.escape(taint_var) + r"(?!\w)(?!\s*(?:->|::))",
                         expr):
            continue
        src_code = _code_line(taint_src, "php").strip()
        # super_pat is a fixed pattern, not user input.
        direct_src = re.match(r"^\(?\s*" + super_pat,  # loophalt: skip=REDOS002
                              src_code) is not None
        str_built = (re.match(r"""^['"]""", src_code) is not None
                     and re.search(super_pat, src_code) is not None
                     and re.search(esc_call, src_code) is None)
        if direct_src or str_built:
            findings.append(ctx.hit(
                "XSS004", "high", "Unescaped echo of user input (PHP)", i,
                "Printing a variable holding user input directly reflects "
                "attacker input into the page: reflected XSS.",
                "Escape with htmlspecialchars($v, ENT_QUOTES, 'UTF-8').",
                taint=_taint_note(taint_var, taint_src, "echo")))
    return findings


# ---------------------------------------------------------------------------
# CMD — command injection
# ---------------------------------------------------------------------------

CMD_WHY = ("Passing user-influenced strings to a shell lets attackers append "
           "commands (`; rm -rf /`, `$(...)`, `&& ...`) that run with the "
           "app's privileges — full server compromise.")
CMD_FIX = ("Avoid shells entirely: use execFile/spawn with an argument array "
           "(no shell), or shlex.quote() / escapeshellarg(). Never "
           "concatenate input into a command string.")


def _cmd_dynamic(args, tainted):
    if args is None:
        return False, None
    if is_string_literal(args):
        return False, None
    taint_var = tainted_in_call(args, tainted)
    # variable / concat / interpolation present
    if (re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|`[^`]*\$\{", args)
            or taint_var
            or re.search(r"[A-Za-z_$][\w$]*", args)):
        return True, taint_var
    return False, None


def rule_CMD001(ctx):
    """JS child_process exec/spawn with dynamic command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for func in (r"(?:child_process\.|cp\.)?(exec|execSync)\b",
                     r"(?:child_process\.|cp\.)?(spawn|spawnSync)\b"):
            if not re.search(func + r"\s*\(", line):
                continue
            args = call_args(line, func)
            if args is None:
                continue
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            shell_true = re.search(r"shell\s*:\s*true", args) is not None
            # the *command* (first arg) must be dynamic to be injectable;
            # execFile("ls") with a literal is safe
            dynamic = (not is_string_literal(first)
                       or "${" in first
                       or taint_var is not None)
            if dynamic or (shell_true and taint_var):
                out.append(ctx.hit(
                    "CMD001", "critical",
                    "Command injection via child_process (JS/TS)", i,
                    CMD_WHY, CMD_FIX,
                    taint=_taint_note(taint_var, taint_src, "exec")))
                break
    return out


def rule_CMD002(ctx):
    """Python os.system / shell=True with dynamic command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for func in (r"os\.system", r"os\.popen",
                     r"subprocess\.(call|run|Popen|check_output)"):
            args = call_args(line, func)
            if args is None:
                continue
            if "subprocess" in func and not re.search(
                    r"shell\s*=\s*True", args):
                continue  # list-form subprocess without shell: safe
            asof = ctx.taint_asof(i)
            dyn, taint_var = _cmd_dynamic(args, asof)
            if dyn:
                out.append(ctx.hit(
                    "CMD002", "critical",
                    "Command injection via shell (Python)", i,
                    CMD_WHY,
                    "Use subprocess.run([...]) with an argument list and "
                    "shell=False (the default).",
                    taint=(f"{ctx.tainted[taint_var] if taint_var in ctx.tainted else asof[taint_var]} -> {func.split('.')[-1]}"
                           if taint_var else None)))
                break
    return out


def rule_CMD003(ctx):
    """Go exec.Command with dynamic args / sh -c."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"exec\.Command")
        if args is None:
            continue
        taint_var, taint_src = ctx.flow(args, i)
        if re.search(r'"sh"\s*,\s*"-c"', args) and (
                taint_var or re.search(r",\s*[a-zA-Z_]\w*\s*\)?\s*$", args)):
            out.append(ctx.hit(
                "CMD003", "critical", "Shell invocation via exec.Command (Go)",
                i, CMD_WHY,
                "Call the binary directly with exec.Command(name, args...) "
                "and never route user input through sh -c.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
        elif taint_var:
            out.append(ctx.hit(
                "CMD003", "high", "Tainted arg to exec.Command (Go)", i,
                "User input reaches a process argument. Lower risk than "
                "sh -c, but argument injection is still possible.",
                "Validate/allowlist the argument; avoid sh -c entirely.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
    return out


def _strip_php_shell_sanitizers(expr):
    """Remove escapeshellarg()/escapeshellcmd() calls from an expression.

    Both functions quote a value so it cannot break out of its shell
    argument, so whatever they wrap is safe for the CMD rule family
    (issue #263). Parentheses are balanced and quoted strings are
    skipped, so a `)` inside a string literal does not end the call.
    """
    pat = re.compile(r"(?i)\bescapeshell(?:arg|cmd)\s*\(")
    out = []
    i = 0
    while True:
        m = pat.search(expr, i)
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i:m.start()])
        depth = 0
        in_str = None
        j = m.end() - 1
        while j < len(expr):
            ch = expr[j]
            if in_str:
                if ch == "\\":
                    j += 1
                elif ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        i = j + 1
    return "".join(out)


def _php_var_shell_safe(ctx, var, upto):
    """True when a PHP variable's last assignment before line `upto`
    builds its value only from string literals, numbers and
    escapeshellarg()/escapeshellcmd() calls — e.g.
    $cmd = "convert " . escapeshellarg($_GET["f"]) . " out.png";
    """
    rhs = None
    for line in ctx.lines[:upto - 1]:
        m = re.match(r"\s*" + re.escape(var) + r"\s*=\s*(.+?)\s*$", line)
        if m:
            rhs = m.group(1)
    if rhs is None:
        return False
    cleaned = _strip_php_shell_sanitizers(rhs)
    cleaned = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "", cleaned)
    cleaned = cleaned.replace(".", " ").strip().rstrip(";").strip()
    return cleaned == "" or cleaned.isdigit()


def rule_CMD004(ctx):
    """PHP exec/system/shell_exec/passthru with dynamic command."""
    pats = {"php": [r"(?i)\b(exec|system|shell_exec|passthru|popen|"
                    r"proc_open)\s*\("]}
    out = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(pats["php"][0], line)
        if not m:
            continue
        args = call_args(line, r"(?i)\b" + m.group(1))
        if args is None or is_string_literal(args):
            continue
        # escapeshellarg()/escapeshellcmd() sanitise what they wrap, so
        # strip those calls before judging the arguments (issue #263).
        clean_args = _strip_php_shell_sanitizers(args)
        bare = re.fullmatch(r"\s*(\$[A-Za-z_]\w*)\s*", clean_args)
        if bare and _php_var_shell_safe(ctx, bare.group(1), i):
            continue
        args = clean_args
        taint_var, taint_src = ctx.flow(args, i)
        if "$" in args or taint_var:
            out.append(ctx.hit(
                "CMD004", "critical",
                f"Command injection via {m.group(1)}() (PHP)", i,
                CMD_WHY,
                "Use escapeshellarg() on every argument, or avoid shell "
                "functions entirely.",
                taint=_taint_note(taint_var, taint_src,
                                     m.group(1) + "()")))
    return out


def rule_CMD005(ctx):
    """Ruby system/backticks/exec/Open3 with interpolated or tainted command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        # backtick / %x() shell execution: `cmd #{x}`, %x[cmd #{x}]
        for m in re.finditer(r"`([^`]*)`", code):
            inner = m.group(1)
            if _rb_interp_present(inner, shell=True):
                taint_var, taint_src = _rb_interp_flow(ctx, inner, i)
            else:
                # No interpolation: Ruby never substitutes a variable
                # into the literal text, so a tainted name appearing as
                # an ordinary shell word (e.g. `ls name`) is not a flow.
                taint_var, taint_src = None, None
            if _rb_interp_present(inner, shell=True) or taint_var or taint_src:
                out.append(ctx.hit(
                    "CMD005", "critical",
                    "Command injection via backticks (Ruby)", i,
                    CMD_WHY,
                    "Avoid shell execution with dynamic input; call the "
                    "binary directly with an argument array, or "
                    "shellescape every argument.",
                    taint=_taint_note(taint_var, taint_src, "``")))
                break
        else:
            # %x(...) / %x[...] / %x!...! — delimiter-aware scan: the
            # content may hold brackets itself (params[:msg]), so a plain
            # character class would stop at the first ].
            inner = _rb_percent_x(code)
            if inner is not None:
                if _rb_interp_present(inner, shell=True):
                    taint_var, taint_src = _rb_interp_flow(ctx, inner, i)
                else:
                    taint_var, taint_src = None, None
                if _rb_interp_present(inner, shell=True) or taint_var or taint_src:
                    out.append(ctx.hit(
                        "CMD005", "critical",
                        "Command injection via %x() (Ruby)", i,
                        CMD_WHY,
                        "Avoid shell execution with dynamic input; call "
                        "the binary directly with an argument array, or "
                        "shellescape every argument.",
                        taint=_taint_note(taint_var, taint_src, "%x()")))
                    continue
            # system / exec / spawn / Open3.* — only a dynamic FIRST
            # argument runs a shell: system("ls", dir) is the safe
            # array form (no shell), system(cmd) is not.
            pat = (r"(?:(?:Kernel\.)?\b(system|exec|spawn)"
                   r"|Open3\.(capture2|capture3|capture2e|popen2|popen2e|"
                   r"popen3|pipeline|pipeline_r|pipeline_rw|pipeline_start|"
                   r"pipeline_w))")
            for m, args in _rb_call_args(ctx, i, pat):
                name = m.group(1) or m.group(2)
                # is_string_literal() does not know Ruby #{...}
                # interpolation, so check it first: "ls #{dir}" is
                # dynamic, not a literal.
                first = _first_arg(args).strip()
                if _rb_interp_present(first):
                    taint_var, taint_src = _rb_interp_flow(ctx, first, i)
                else:
                    taint_var, taint_src = ctx.flow(args, i)
                first_tainted = (
                    (taint_var is not None and word_in(first, taint_var))
                    or (taint_src is not None and word_in(first, taint_src)))
                shell_c = re.search(r"['\"]-c['\"]", args) is not None
                if _rb_interp_present(first) or first_tainted or (
                        shell_c and (taint_var or taint_src
                                     or _rb_interp_present(args))):
                    out.append(ctx.hit(
                        "CMD005", "critical",
                        f"Command injection via {name}() (Ruby)", i,
                        CMD_WHY,
                        "Use the array form (system(\"ls\", dir)) with no "
                        "shell, or shellescape every argument.",
                        taint=_taint_note(taint_var, taint_src, name + "()")))
                elif re.search(r"[A-Za-z_]\w*", first) \
                        and not is_single_string_literal(first):
                    # bare variable / non-literal first arg of unknown
                    # origin, e.g. system(cmd): still a shell invocation.
                    # A single string literal (even concatenated with
                    # nothing else) is constant and stays silent.
                    out.append(ctx.hit(
                        "CMD005", "high",
                        f"Dynamic command via {name}() (Ruby)", i,
                        CMD_WHY,
                        "Use the array form (system(\"ls\", dir)) with no "
                        "shell, or shellescape every argument.",
                        taint=_taint_note(taint_var, taint_src, name + "()")))
    return out


# ---------------------------------------------------------------------------
# PATH — path traversal / local file inclusion
# ---------------------------------------------------------------------------

FILE_SINKS = {
    "js": [r"(?:fs\.)?(readFile|readFileSync|writeFile|writeFileSync|"
           r"createReadStream|createWriteStream)\s*\("],
    "py": [r"(?<![\w.])open\s*\("],
    "go": [r"(?:os|ioutil)\.(Open|OpenFile|ReadFile|WriteFile|Create)\s*\("],
    "php": [r"(?i)\b(file_get_contents|file_put_contents|fopen|readfile|"
            r"include|include_once|require|require_once)\s*\(?"],
    "rb": [r"\b(?:File\.(?:read|open|write|foreach)|IO\.read)\b",
           r"\bsend_file\b"],
}


def rule_PATH001(ctx):
    """File operation on user-influenced path."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file; / require "x.php";
                # Ruby does too: send_file params[:file] / File.read name.
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if args is None:
                continue
            if ctx.lang == "rb":
                # Only the first argument is the path: File.write's
                # second argument is content, send_file's extras are
                # options — taint there is not a path traversal.
                first = _first_arg(args).strip()
                if _rb_interp_present(first):
                    # "uploads/#{params[:name]}": interpolation builds
                    # the path from code — flag it only when the
                    # interpolated expression is actually tainted.
                    taint_var, taint_src = _rb_interp_flow(ctx, first, i)
                    if taint_var or taint_src:
                        out.append(ctx.hit(
                            "PATH001", "high",
                            "File access with user-influenced path", i,
                            "An attacker-controlled path reaches a file "
                            "operation: read arbitrary files (/etc/passwd), "
                            "overwrite code, or include remote/local "
                            "payloads.",
                            "Resolve against an allowlisted base directory "
                            "(realpath + startswith check), reject '..' and "
                            "absolute paths, map input through an allowlist.",
                            taint=_taint_note(taint_var, taint_src,
                                             fname + "()")))
                        break
                    continue
                if first in ctx.formatted_asof(i):
                    # path = "data/#{params[:id]}.txt" then File.read(path)
                    out.append(ctx.hit(
                        "PATH001", "high",
                        "File access with user-influenced path", i,
                        "An attacker-controlled path reaches a file "
                        "operation: read arbitrary files (/etc/passwd), "
                        "overwrite code, or include remote/local payloads.",
                        "Resolve against an allowlisted base directory "
                        "(realpath + startswith check), reject '..' and "
                        "absolute paths, map input through an allowlist.",
                        taint=_taint_note(None, None, fname + "()")))
                    break
                args = first
            if is_string_literal(args):
                continue
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (taint_var is not None or taint_src is not None
                       or re.search(r"\+\s*|\.\s*\$|\$\{", args)
                       is not None)
            if dynamic and ".." not in args:
                out.append(ctx.hit(
                    "PATH001", "high",
                    "File access with user-influenced path", i,
                    "An attacker-controlled path reaches a file operation: "
                    "read arbitrary files (/etc/passwd), overwrite code, or "
                    "include remote/local payloads.",
                    "Resolve against an allowlisted base directory "
                    "(realpath + startswith check), reject '..' and absolute "
                    "paths, map input through an allowlist.",
                    taint=_taint_note(taint_var, taint_src, fname + "()")))
                break
    return out


def rule_PATH002(ctx):
    """'..' traversal sequence combined with user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file;
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if args is None or ".." not in args:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            if taint_var or taint_src or re.search(
                    r"\+\s*|\.\s*\$|\$\{", args):
                out.append(ctx.hit(
                    "PATH002", "medium",
                    "Directory traversal ('..') with user input", i,
                    "'..' sequences let attackers escape the intended "
                    "directory and read/write files elsewhere on disk.",
                    "Canonicalize the path (realpath) and verify it stays "
                    "inside the intended base directory.",
                    taint=_taint_note(taint_var, taint_src, fname + "()")))
                break
    return out


def rule_PATH003(ctx):
    """tempfile.mktemp() returns a predictable name (race/symlink attack)."""
    if ctx.lang != "py":
        return []
    imported = any(
        re.search(r"^\s*import\s+tempfile\b", line)
        or re.search(r"^\s*from\s+tempfile\s+import\b", line)
        for line in ctx.lines
    )
    if not imported:
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if (re.search(r"\btempfile\.mktemp\s*\(", line)
                or re.search(r"(?<![\w.])mktemp\s*\(", line)):
            out.append(ctx.hit(
                "PATH003", "high",
                "Predictable temporary file name (tempfile.mktemp)",
                i,
                "tempfile.mktemp() returns a name without creating the "
                "file, so an attacker who can write to that directory can "
                "win the race with a symlink and make the application "
                "write through it.",
                "Create the file atomically with tempfile.mkstemp() or "
                "tempfile.NamedTemporaryFile(delete=False), which open "
                "with O_EXCL."))
    return out


# ---------------------------------------------------------------------------
# RAND — insecure randomness
# ---------------------------------------------------------------------------

def rule_RAND001(ctx):
    """Math.random() used for security-sensitive values (JS/TS)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"Math\.random\s*\(\)", line):
            continue
        context = line if i == 1 else ctx.lines[i - 2] + chr(10) + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                         r"session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND001", "medium",
            "Math.random() for security-sensitive value", i,
            "Math.random() is predictable (not cryptographically secure). "
            "Tokens/sessions built on it can be guessed.",
            "Use crypto.randomUUID(), crypto.randomBytes() or "
            "crypto.randomInt() from node:crypto / WebCrypto."))
    return out


def rule_RAND002(ctx):
    """random module used for secrets (Python)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"\brandom\.(random|randint|choice|randrange|"
                         r"uniform)\s*\(", line):
            continue
        if "secrets" in line:
            continue
        context = line if i == 1 else ctx.lines[i - 2] + chr(10) + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                         r"session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND002", "medium",
            "random module for security-sensitive value (Python)", i,
            "The random module is deterministic/Mersenne-Twister based — "
            "unsuitable for tokens, passwords or salts.",
            "Use the secrets module: secrets.token_urlsafe(), "
            "secrets.randbelow(), secrets.choice()."))
    return out


def rule_RAND003(ctx):
    """math/rand used for secrets (Go)."""
    out = []
    # rand.X resolves to crypto/rand when that is the only rand import
    imports_crypto = any('"crypto/rand"' in l for l in ctx.lines)
    imports_math = any('"math/rand"' in l for l in ctx.lines)
    if imports_crypto and not imports_math:
        return out
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"\brand\.(Intn|Int|Float64|Read|Shuffle)\s*\(",
                         line):
            continue
        if "crypto/rand" in line:
            continue
        context = line if i == 1 else ctx.lines[i - 2] + "\n" + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|otp|"
                         r"session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND003", "medium",
            "math/rand for security-sensitive value (Go)", i,
            "math/rand is predictable. Tokens built on it can be brute-"
            "forced.",
            "Use crypto/rand: rand.Int(rand.Reader, big.NewInt(n))."))
    return out


# ---------------------------------------------------------------------------
# CRY — weak crypto
# ---------------------------------------------------------------------------

def _rb_hash_code(lines):
    """Join Ruby lines after removing line and block comments.

    `_rb_code_line` preserves string contents while stripping `#` comments.
    Ruby's `=begin`/`=end` block comments are removed here too, preserving
    one output line per input line so finding locations remain stable.
    """
    source = "\n".join(lines)
    spans = _rb_string_spans(source)
    code = []
    in_block_comment = False
    offset = 0
    for line in lines:
        stripped = line.lstrip()
        first = offset + len(line) - len(stripped)
        in_string = any(start <= first < end for start, end, _ in spans)
        if in_block_comment:
            if re.match(r"=end(?:\s|$)", stripped):
                in_block_comment = False
            code.append(" " * len(line))
        elif not in_string and re.match(r"=begin(?:\s|$)", stripped):
            in_block_comment = True
            code.append(" " * len(line))
        else:
            for match in re.finditer("#", line):
                if not any(start <= offset + match.start() < end
                           for start, end, _ in spans):
                    line = line[:match.start()] + " " * (len(line) - match.start())
                    break
            code.append(line)
        offset += len(line) + 1
    return "\n".join(code)


def _rb_password_digest_findings(ctx, rule_id, digest, title, why, fix):
    """Find weak Ruby password digests across lines, excluding comments."""
    code_lines = _rb_hash_code(ctx.lines).split("\n")
    call_pattern = (r"Digest::" + re.escape(digest)
                    + r"\s*\.\s*hexdigest\b")
    findings = []
    seen_lines = set()
    for line in range(1, len(code_lines) + 1):
        for _, args in _rb_call_args(ctx, line, call_pattern, code_lines):
            if re.search(r"password", args, re.IGNORECASE) and line not in seen_lines:
                seen_lines.add(line)
                findings.append(ctx.hit(rule_id, "high", title, line, why, fix))
    return findings


def rule_CRY001(ctx):
    """MD5 used with passwords."""
    pats = {
        "js": [r"(?i)(md5|createHash\s*\(\s*['\"]md5['\"]).{0,60}password|"
               r"password.{0,60}(md5|createHash\s*\(\s*['\"]md5['\"])"],
        "py": [r"(?i)(hashlib\.md5|md5\s*\().{0,60}password|"
               r"password.{0,60}(hashlib\.md5|\bmd5\s*\()"],
        "go": [r"(?i)(md5\.New|md5\.Sum).{0,60}password|"
               r"password.{0,60}(md5\.New|md5\.Sum)"],
        "php": [r"(?i)(md5\s*\().{0,60}password|"
               r"password.{0,60}\bmd5\s*\("],
    }
    findings = regex_rule(
        ctx, "CRY001", "high", "MD5 used for password hashing", pats,
        "MD5 is broken (collisions in seconds) and far too fast — password "
        "hashes fall to brute force almost instantly.",
        "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords.")
    if ctx.lang == "rb":
        findings.extend(_rb_password_digest_findings(
            ctx, "CRY001", "MD5", "MD5 used for password hashing",
            "MD5 is broken (collisions in seconds) and far too fast — password "
            "hashes fall to brute force almost instantly.",
            "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords."))
    return findings


def rule_CRY002(ctx):
    """SHA-1 used with passwords."""
    pats = {
        "js": [r"(?i)(sha1|createHash\s*\(\s*['\"]sha1['\"]).{0,60}password|"
               r"password.{0,60}(sha1|createHash\s*\(\s*['\"]sha1['\"])"],
        "py": [r"(?i)(hashlib\.sha1|\bsha1\s*\().{0,60}password|"
               r"password.{0,60}(hashlib\.sha1|\bsha1\s*\()"],
        "go": [r"(?i)(sha1\.New|sha1\.Sum).{0,60}password|"
               r"password.{0,60}(sha1\.New|sha1\.Sum)"],
        "php": [r"(?i)(sha1\s*\().{0,60}password|"
               r"password.{0,60}\bsha1\s*\("],
    }
    findings = regex_rule(
        ctx, "CRY002", "high", "SHA-1 used for password hashing", pats,
        "SHA-1 is shattered (practical collisions) and too fast for password "
        "storage.",
        "Use bcrypt, scrypt or Argon2id for passwords.")
    if ctx.lang == "rb":
        findings.extend(_rb_password_digest_findings(
            ctx, "CRY002", "SHA1", "SHA-1 used for password hashing",
            "SHA-1 is shattered (practical collisions) and too fast for password "
            "storage.",
            "Use bcrypt, scrypt or Argon2id for passwords."))
    return findings


def rule_CRY003(ctx):
    """DES / 3DES / RC4 / deprecated ciphers."""
    pats = {
        "js": [r"createCipher\s*\(", r"(?i)['\"]des(-ede3?)?['\"]",  # loophalt: skip=CRY003
               r"(?i)['\"]rc4['\"]"],
        "py": [r"(?i)\bDES(\.new|_new)?\s*\(", r"(?i)\bARC4\s*\("],
        "go": [r"\bdes\.NewCipher\b", r"\bdes\.NewTripleDESCipher\b",
               r"\brc4\.NewCipher\b"],
        "php": [r"(?i)['\"]des(-ede3?)?['\"]", r"MCRYPT_DES\b"],  # loophalt: skip=CRY003
    }
    return regex_rule(
        ctx, "CRY003", "medium", "Weak cipher (DES/3DES/RC4)", pats,
        "DES has a 56-bit key (brute-forced); RC4 is biased and broken. "
        "Data encrypted with them is recoverable.",
        "Use AES-256-GCM (or ChaCha20-Poly1305) via a modern library.")


def _js_skip_space_comments(source, i, end):
    """Skip JavaScript whitespace and comments between tokens."""
    while i < end:
        if source[i].isspace():
            i += 1
        elif source.startswith("//", i):
            newline = source.find("\n", i + 2, end)
            i = end if newline < 0 else newline + 1
        elif source.startswith("/*", i):
            close = source.find("*/", i + 2, end)
            i = end if close < 0 else close + 2
        else:
            break
    return i


def _js_string_end(source, i, end):
    """Return the offset after a quoted JS string, or None if unterminated."""
    quote = source[i]
    i += 1
    while i < end:
        if source[i] == "\\":
            i += 2
        elif source[i] == quote:
            return i + 1
        else:
            i += 1
    return None


def _js_template_end(source, i, end):
    """Return the offset after a template literal, or None if unterminated."""
    i += 1
    while i < end:
        if source[i] == "\\":
            i += 2
        elif source[i] == "`":
            return i + 1
        else:
            i += 1
    return None


def _js_call_args(source, open_paren):
    """Split one JS call's arguments, ignoring strings, comments, and nesting."""
    end = len(source)
    args = []
    start = open_paren + 1
    stack = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    i = start
    while i < end:
        if source.startswith("//", i):
            newline = source.find("\n", i + 2)
            i = end if newline < 0 else newline + 1
        elif source.startswith("/*", i):
            close = source.find("*/", i + 2)
            if close < 0:
                return None
            i = close + 2
        elif source[i] in "'\"":
            i = _js_string_end(source, i, end)
            if i is None:
                return None
        elif source[i] == "`":
            i = _js_template_end(source, i, end)
            if i is None:
                return None
        elif source[i] in pairs:
            stack.append(pairs[source[i]])
            i += 1
        elif source[i] in ")]}":
            if stack:
                if source[i] != stack[-1]:
                    return None
                stack.pop()
                i += 1
            elif source[i] == ")":
                args.append((start, i))
                return args
            else:
                return None
        elif source[i] == "," and not stack:
            args.append((start, i))
            start = i + 1
            i += 1
        else:
            i += 1
    return None


def _js_static_string(source, start, end):
    """Return a static quoted string's contents, ignoring surrounding comments."""
    start = _js_skip_space_comments(source, start, end)
    if start >= end:
        return None
    if source[start] in "'\"":
        literal_end = _js_string_end(source, start, end)
        if literal_end is None or _js_skip_space_comments(source, literal_end, end) != end:
            return None
        return source[start + 1:literal_end - 1]
    if source[start] == "`":
        literal_end = _js_template_end(source, start, end)
        if (literal_end is None or "${" in source[start + 1:literal_end - 1]
                or _js_skip_space_comments(source, literal_end, end) != end):
            return None
        return source[start + 1:literal_end - 1]
    return None


def _js_hardcoded_cipher_ivs(source):
    """Yield (offset, algorithm) for static third arguments to
    createCipheriv calls; algorithm is the call's static first
    argument, or None when it is not a static string."""
    end = len(source)
    i = 0
    while i < end:
        if source.startswith("//", i):
            newline = source.find("\n", i + 2)
            i = end if newline < 0 else newline + 1
            continue
        if source.startswith("/*", i):
            close = source.find("*/", i + 2)
            i = end if close < 0 else close + 2
            continue
        if source[i] in "'\"":
            i = _js_string_end(source, i, end) or end
            continue
        if source[i] == "`":
            i = _js_template_end(source, i, end) or end
            continue
        if source[i].isalpha() or source[i] in "_$":
            token_start = i
            i += 1
            while i < end and (source[i].isalnum() or source[i] in "_$"):
                i += 1
            if source[token_start:i] != "createCipheriv":
                continue
            if token_start and (source[token_start - 1].isalnum()
                                or source[token_start - 1] in "_$"):
                continue
            open_paren = _js_skip_space_comments(source, i, end)
            if open_paren >= end or source[open_paren] != "(":
                continue
            args = _js_call_args(source, open_paren)
            if args and len(args) >= 3:
                arg_start, arg_end = args[2]
                value = _js_static_string(source, arg_start, arg_end)
                if value is not None and len(value) >= 8:
                    algorithm = _js_static_string(source, *args[0])
                    yield token_start, algorithm
            continue
        i += 1

# Sentinel for _cry004_cwe: no algorithm was supplied, so the call is
# not a createCipheriv finding and the nearby-lines heuristic applies.
_CRY004_NO_ALGORITHM = object()


def _cry004_cwe(ctx, lineno, line, algorithm=_CRY004_NO_ALGORITHM):
    """Per-finding CWE for CRY004: a hardcoded IV used with GCM is a
    reused nonce (CWE-323), not a predictable CBC IV (CWE-329).
    For a createCipheriv finding, `algorithm` is that call's own
    first argument, so an adjacent call can never override its mode;
    CWE-329 for CBC, CWE-323 for GCM, None (keep the rule default
    CWE-329) when the mode is unknown. Otherwise the mode is read
    from the matched line and its neighbours, since the cipher name
    usually sits on a nearby line; None when no mode is visible."""
    if algorithm is not _CRY004_NO_ALGORITHM:
        if isinstance(algorithm, str):
            mode = algorithm.lower()
            if "gcm" in mode:
                return "CWE-323"
            if "cbc" in mode:
                return "CWE-329"
        return None
    window = ctx.lines[max(0, lineno - 3):lineno + 2]
    if any(re.search(r"(?i)\bgcm\b", ln) for ln in window):
        return "CWE-323"
    return None


def rule_CRY004(ctx):
    """Hardcoded initialization vector."""
    pats = {
        "js": [r"(?i)\biv\s*=\s*['\"][0-9a-fA-F]{16,}['\"]"],
        "py": [r"(?i)\biv\s*=\s*[b]?['\"][^'\"]{8,}['\"]"],
        "go": [r"(?i)\biv\s*:?=\s*\[\]byte\s*\(\s*\"[^\"]{8,}\""],
        "php": [r"(?i)\$iv\s*=\s*['\"][^'\"]{8,}['\"]"],
    }
    findings = regex_rule(
        ctx, "CRY004", "medium", "Hardcoded IV", pats,
        "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for "
        "GCM, can destroy confidentiality entirely.",
        "Generate a fresh random IV per encryption (crypto.randomBytes / "
        "os.urandom / crypto/rand) and store it with the ciphertext.",
        cwe_cb=_cry004_cwe)
    if ctx.lang == "js":
        source = "\n".join(ctx.lines)
        for offset, algorithm in _js_hardcoded_cipher_ivs(source):
            line = source.count("\n", 0, offset) + 1
            findings.append(ctx.hit(
                "CRY004", "medium", "Hardcoded IV", line,
                "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for GCM, can destroy confidentiality entirely.",
                "Generate a fresh random IV per encryption (crypto.randomBytes / os.urandom / crypto/rand) and store it with the ciphertext.",
                cwe=_cry004_cwe(ctx, line, ctx.lines[line - 1],
                                algorithm=algorithm)))
    return findings


# ---------------------------------------------------------------------------
# EVAL — dynamic code execution
# ---------------------------------------------------------------------------

def rule_EVAL001(ctx):
    """eval() / exec() / compile() with dynamic input (exec/compile: Python only)."""
    out = []
    # eval() everywhere; exec()/compile() are Python builtins — in JS exec
    # means child_process (CMD001's territory) and PHP has no such builtins.
    sinks = [("eval", r"(?<![\w.])eval")]
    if ctx.lang == "py":
        sinks += [("exec", r"(?<![\w.])exec"),
                  ("compile", r"(?<![\w.])compile")]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not re.search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            # compile() executes its FIRST argument; the filename/mode
            # arguments are inert, and a constant pattern string stays clean.
            check = _first_arg(args) if name == "compile" else args
            if is_string_literal(check):
                continue  # eval("1+1") / exec("x = 1") — smelly but not exploitable
            taint_var, taint_src = ctx.flow(check, i)
            if re.search(r"\$\w+|\+\s*['\"]|['\"]\s*\+|\$\{|%s|f['\"]", check) \
                    or taint_var or taint_src or re.search(r"[A-Za-z_$][\w$]*", check):
                out.append(ctx.hit(
                    "EVAL001", "critical", f"{name}() with dynamic input", i,
                    f"{name}() runs attacker-controlled strings as code in "
                    "the app's context — arbitrary code execution.",
                    f"Never {name}() dynamic input. Use JSON.parse, "
                    "ast.literal_eval, or a proper parser instead.",
                    taint=_taint_note(taint_var, taint_src, f"{name}()")))
    return out


def rule_EVAL002(ctx):
    """new Function() with dynamic input (JS/TS)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(r"\bnew\s+Function\s*\(", line)
        if not m:
            continue
        args = call_args(line, r"\bnew\s+Function")
        if args is None or is_string_literal(args):
            continue
        taint_var, taint_src = ctx.flow(args, i)
        out.append(ctx.hit(
            "EVAL002", "high", "new Function() with dynamic input", i,
            "new Function() compiles strings to code — same arbitrary-code-"
            "execution risk class as eval().",
            "Refactor to static functions or a lookup table.",
            taint=_taint_note(taint_var, taint_src, "new Function()")))
    if ctx.lang in ("js", "ts"):
        # Issue #87: setTimeout / setInterval with a string first argument
        # compile it as code, exactly like eval. A function reference or
        # arrow function is the normal modern usage and must stay silent.
        for name in ("setTimeout", "setInterval"):
            for i, line in enumerate(ctx.lines, 1):
                m = re.search(r"\b" + name + r"\s*\(", line)  # loophalt: skip=REDOS002
                if not m:
                    continue
                args = call_args(line, r"\b" + name)
                if args is None:
                    continue
                first = _first_arg(args)
                if first is None:
                    continue
                f = first.strip()
                if not f:
                    continue
                if f.startswith("function") or "=>" in f:
                    continue  # arrow / function expression: safe
                if re.fullmatch(r"[A-Za-z_$][\w$]*", f):
                    continue  # plain function reference, e.g. setTimeout(tick, 10)
                taint_var, taint_src = ctx.flow(first, i)
                dynamic = (
                    taint_var is not None or taint_src is not None
                    or re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|%s", f) is not None
                    or (("." in f or "[" in f) and re.search(r"[A-Za-z_$]", f) is not None)
                )
                if not dynamic and is_string_literal(f):
                    inner = f.strip()[1:-1]
                    dynamic = re.search(r"[();=]|\breturn\b", inner) is not None
                if not dynamic:
                    continue
                out.append(ctx.hit(
                    "EVAL002", "high", name + "() with string / dynamic code", i,
                    name + "() compiles a string first argument as code — "
                    "same arbitrary-code-execution risk class as eval().",
                    "Pass a function reference or arrow function instead of "
                    "a string.",
                    taint=_taint_note(taint_var, taint_src, name + "()")))
    return out


# ---------------------------------------------------------------------------
# EVAL004 — Ruby eval / instance_eval on dynamic input
# ---------------------------------------------------------------------------

def rule_EVAL004(ctx):
    """Ruby eval() / instance_eval() with dynamic input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        pat = (r"(?:\b[\w]+\.|(?<![\w.]))"
               r"(eval|instance_eval|class_eval|module_eval)\b")
        for m, args in _rb_call_args(ctx, i, pat):
            name = m.group(1)
            # is_string_literal() does not know Ruby #{...}
            # interpolation, so check it first: eval("x + #{y}") is
            # dynamic, not a literal. A single-quoted '#{...}' is
            # literal text, not interpolation. is_single_string_literal
            # (not is_string_literal) is needed here: "a" + x + "b"
            # starts and ends with a quote but is still dynamic.
            if not _rb_interp_present(args) and is_single_string_literal(args):
                continue  # eval("1+1") — smelly but not exploitable
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "EVAL004", "critical", f"{name}() with dynamic input", i,
                f"{name}() runs attacker-controlled strings as code in "
                "the app's context — arbitrary code execution.",
                f"Never {name}() dynamic input. Parse the data instead "
                "of evaluating it.",
                taint=_taint_note(taint_var, taint_src, f"{name}()")))
    return out


# ---------------------------------------------------------------------------
# DISP001 — Ruby dynamic dispatch: send / public_send / __send__ /
# constantize on user-controlled input
# ---------------------------------------------------------------------------

def _rb_allowlist_hit(code, name):
    """True if code checks name against an allowlist: `ALLOWED.include?(name)`,
    `name.in?(ALLOWED)` or `case name` (with or without call parens)."""
    tail = r"\b" if re.search(r"\w$", name) else ""
    if re.search(r"include\?\s*\(?\s*" + re.escape(name) + tail, code):
        return True
    if re.search(re.escape(name) + r"\s*\.\s*in\?\s*\(?\s*", code):
        return True
    if re.search(r"^\s*case\s+" + re.escape(name) + tail, code):
        return True
    return False


def _rb_allowlisted(ctx, expr, var, lineno):
    """True if expr (or its tainted variable var) was checked against an
    allowlist before the sink at lineno.

    A guard on an earlier comment-stripped line counts, as does a
    trailing `if`/`unless` modifier on the sink line itself
    (`obj.send(m) if ALLOWED.include?(m)`). A check after the call
    does not count: the name must be validated before it reaches
    the sink.
    """
    names = []
    for n in (var, expr.strip()):
        if n and n not in names:
            names.append(n)
    for j in range(lineno - 1):  # lines strictly before the sink
        code = _code_line(ctx.lines[j], "rb")
        if any(_rb_allowlist_hit(code, name) for name in names):
            return True
    code = _code_line(ctx.lines[lineno - 1], "rb")
    m = re.search(r"\b(?:if|unless)\b(.*)$", code)
    if m and any(_rb_allowlist_hit(m.group(1), name) for name in names):
        return True
    return False


def _disp_flow(ctx, expr, lineno):
    """Taint flow into a DISP001 argument or constantize receiver.

    A direct source in the expression itself (params[:x] in the
    argument) is reported as such, before consulting the tainted
    variables: the sink line's own assignment target
    (`klass = params[:klass].constantize`) shares its name with the
    hash key, and ctx.flow would otherwise report the target as a
    variable flowing into its own assignment. A tainted variable
    with no direct source in the expression falls through to
    ctx.flow as usual.
    """
    stripped = _rb_strip_literals(expr)
    for pat in TAINT_SOURCES["rb"]:
        m = re.search(pat, stripped)
        if m:
            return None, m.group(0)
    return ctx.flow(expr, lineno)


def rule_DISP001(ctx):
    """Ruby dynamic dispatch on user-controlled input: send /
    public_send / __send__ with a tainted method name, and
    String#constantize on a tainted class name."""
    if ctx.lang != "rb":
        return []
    out = []
    # String-literal contents are inert: a call mentioned only inside
    # one ("obj.send(params[:x])") must not fire, while live #{...}
    # interpolation inside a string is code and is kept. Comment
    # stripping comes first, so a commented-out call stays silent.
    stripped = [_rb_strip_literals(_code_line(l, "rb")) for l in ctx.lines]
    send_pat = (r"(?:\b[\w]+\.|(?<![\w.]))"
                r"(send|public_send|__send__)\b")
    for i, line in enumerate(ctx.lines, 1):
        for m, args in _rb_call_args(ctx, i, send_pat, stripped):
            name = m.group(1)
            first = _first_arg(args).strip() if args.strip() else ""
            if not first or first.startswith("="):
                # send() with no argument, or `send = x` — an
                # assignment to a variable named send, not a call.
                continue
            # Literal method names are safe: send(:name),
            # send("name"). is_single_string_literal() does not know
            # Ruby #{...} interpolation, so check it first: a dynamic
            # symbol (:"del_#{x}") is not a literal.
            if not _rb_interp_present(first) and (
                    first.startswith(":") or is_single_string_literal(first)):
                continue
            taint_var, taint_src = _disp_flow(ctx, first, i)
            if taint_var is None and taint_src is None:
                continue
            if _rb_allowlisted(ctx, first, taint_var, i):
                continue
            out.append(ctx.hit(
                "DISP001", "high",
                f"{name}() with user-controlled method name", i,
                f"{name}() turns a string into a method call, so a "
                "user-controlled method name hands the attacker every "
                "method on the object — including destructive ones.",
                "Only dispatch method names from an allowlist, or map "
                "the input to a fixed set of methods with a case "
                "statement.",
                taint=_taint_note(taint_var, taint_src, f"{name}()")))
    for i, code in enumerate(stripped, 1):
        for m in re.finditer(r"\.constantize\b", code):
            # Receiver: the expression feeding .constantize — text
            # after the last statement separator / assignment.
            receiver = re.split(r"[;=]", code[:m.start()])[-1].strip()
            if not receiver:
                continue
            taint_var, taint_src = _disp_flow(ctx, receiver, i)
            if taint_var is None and taint_src is None:
                continue
            if _rb_allowlisted(ctx, receiver, taint_var, i):
                continue
            out.append(ctx.hit(
                "DISP001", "high",
                "constantize() with user-controlled class name", i,
                "constantize() turns a string into a class, so a "
                "user-controlled class name hands the attacker "
                "arbitrary class instantiation.",
                "Only constantize class names from an allowlist, or "
                "map the input to a fixed set of classes.",
                taint=_taint_note(taint_var, taint_src, "constantize()")))
    return out


# ---------------------------------------------------------------------------
# EVAL003 — PHP extract / parse_str on request data (variable overwrite)
# ---------------------------------------------------------------------------

def rule_EVAL003(ctx):
    """extract() / parse_str() importing request data as variables (PHP)."""
    if ctx.lang != "php":
        return []
    out = []
    for name in ("extract", "parse_str"):
        for i, line in enumerate(ctx.lines, 1):
            # Skip method/static calls ($obj->extract(), Foo::extract()):
            # only the global function imports into the local scope.
            if re.search(r"(->|::)\s*" + name + r"\s*\(", line):  # loophalt: skip=REDOS002
                continue
            # Every extract()/parse_str() call starting on this line,
            # with its full argument list even when the call spans lines.
            for args in _iter_call_args(ctx.lines, i,
                                       r"(?<![\w>:])" + name):
                parts = _split_top_level_args(args)
                first = parts[0].strip() if parts else ""
                if not first:
                    continue
                if name == "parse_str" and len(parts) > 1:
                    # Two-argument form writes into an array: safe.
                    continue
                # Taint as of this call only: assignments after it, and
                # reassignments to trusted data before it, do not count.
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(first, tainted_here,
                                                ctx.lang)
                if taint_var is None and taint_src is None:
                    # $_SERVER['QUERY_STRING'] is the raw query string:
                    # attacker-controlled, but not a TAINT_SOURCES entry.
                    if re.search(
                            r"\$_SERVER\s*\[\s*['\"]QUERY_STRING['\"]\s*\]",
                            first):
                        taint_src = "$_SERVER['QUERY_STRING']"
                    elif re.fullmatch(r"\$[A-Za-z_]\w*", first):
                        # Variable holding the query string, assigned above.
                        for prev in ctx.lines[:i - 1]:
                            code = _strip_line_comment(prev, ("//", "#"))
                            m = re.search(
                                r"(\$[A-Za-z_]\w*)\s*=\s*(.+)", code)
                            if m and m.group(1) == first \
                                    and "QUERY_STRING" in m.group(2):
                                taint_src = "$_SERVER['QUERY_STRING']"
                                break
                if taint_var or taint_src:
                    if name == "extract":
                        out.append(ctx.hit(
                            "EVAL003", "high",
                            "extract() on request data (variable overwrite)",
                            i,
                            "extract() imports attacker-controlled array keys "
                            "as local variables, silently overwriting e.g. "
                            "$isAdmin or $config before the code that reads "
                            "them.",
                            "Never import request data into the local scope. "
                            "Read named keys explicitly (e.g. $id = "
                            "$_GET['id']).",
                            taint=_taint_note(taint_var, taint_src,
                                             "extract()")))
                    else:
                        out.append(ctx.hit(
                            "EVAL003", "high",
                            "parse_str() on request data (variable "
                            "overwrite)", i,
                            "parse_str() with a single argument imports "
                            "attacker-controlled query-string keys as local "
                            "variables, silently overwriting e.g. $isAdmin or "
                            "$config before the code that reads them.",
                            "Pass a second argument so the values land in an "
                            "array instead of the local scope, or read named "
                            "keys explicitly.",
                            taint=_taint_note(taint_var, taint_src,
                                             "parse_str()")))
    return out


# ---------------------------------------------------------------------------
# SSRF — server-side request forgery
# ---------------------------------------------------------------------------

def rule_SSRF001(ctx):
    """Outbound request to a user-influenced URL."""
    sinks = {
        "js": [r"(?<![\w.])fetch\s*\(", r"axios\.(get|post|request)\s*\(",
               r"request\s*\(\s*['\"]?https?",
               r"(?<![\w.])https?\.(get|request)\s*\("],
        "py": [r"requests\.(get|post|put|delete|request)\s*\(",
               r"httpx\.(get|post|put|delete|request|stream)\s*\(",
               r"urllib\.request\.urlopen\s*\("],
        "go": [r"http\.Get\s*\(", r"http\.Post\s*\(",
               r"http\.NewRequest\s*\("],
        "php": [r"curl_init\s*\(",
                r"file_get_contents\s*\(\s*['\"]https?://"],
    }
    pats = list(sinks[ctx.lang])
    # Client-object sinks, gated on the client library being imported so a
    # generic `session.get(...)` / `client.Get(...)` elsewhere is not matched.
    # The Python gate needs a real import line (not a comment or docstring),
    # and is skipped when the file also uses requests.Session, since a bare
    # `session.get(` is then ambiguous.
    if ctx.lang == "py":
        imports_aio = any(re.search(r"^\s*(import\s+aiohttp\b|from\s+aiohttp\b)", l)
                          for l in ctx.lines)
        uses_requests_session = any(re.search(r"\brequests\.[Ss]ession\s*\(", l)
                                    for l in ctx.lines)
        if imports_aio and not uses_requests_session:
            pats.append(r"\bsession\.(get|post|put|delete|request|ws_connect)\s*\(")
    if ctx.lang == "go" and any('"net/http"' in l for l in ctx.lines):
        # \b (not a lookbehind on '.') so selector receivers such as
        # `s.client.Get(...)` or `c.http.Do(...)` are matched too. A receiver
        # named `http` is an http.Client field; the package-level `http.Get`
        # is already a sink, and the loop reports one finding per line.
        pats.append(r"\b(client|http)\.(Get|Post|Do)\s*\(")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats:
            m = re.search(pat, line)
            if not m:
                continue
            fname = re.sub(r"\s*\($", "", m.group(0))
            args = call_args(line, re.escape(fname))
            if args is None:
                continue
            if is_string_literal(args):
                continue  # fixed URL: safe
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (taint_var is not None or taint_src is not None
                       or re.search(r"\+\s*['\"]|['\"]\s*\+|\.\s*\$|\$\{|"
                                   r"%\s*\(|f['\"]", args) is not None)
            if dynamic:
                out.append(ctx.hit(
                    "SSRF001", "high",
                    "SSRF: user-influenced URL in outbound request", i,
                    "An attacker-controlled URL makes the server issue "
                    "requests to internal services (169.254.169.254 cloud "
                    "metadata, intranet) — credential and network theft.",
                    "Validate against an allowlist of hosts/schemes, block "
                    "private/reserved IP ranges, disable redirects or "
                    "re-validate after each hop.",
                    taint=_taint_note(taint_var, taint_src,
                                                 fname + "()")))
                break
    return out


# ---------------------------------------------------------------------------
# AUTH — missing authentication (heuristic)
# ---------------------------------------------------------------------------

_SENSITIVE_PATH = re.compile(
    r"(?i)/(admin|administrator|private|internal|dashboard|manage|"
    r"management|settings|config|account)(/|$|\?)")

# Middleware / handler names that look like authentication, shared by the
# Go branch of AUTH001 (gin / chi / gorilla-mux).
_AUTH_SHAPED = re.compile(
    r"(?i)(auth|jwt|session|login|verifyToken|ensureAuth|checkAuth|"
    r"requireAuth|isAuthenticated|passport)")

# Route-registration methods: gin (GET/POST/...), chi (Get/Post/...),
# gorilla/mux (HandleFunc/Handle).
_GO_ROUTE_METHODS = (
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS",
    "Get", "Post", "Put", "Patch", "Delete", "Head", "Options",
    "HandleFunc", "Handle")


def _auth001_go(ctx):
    """Go branch of AUTH001: gin / chi / gorilla-mux routes.

    Two passes: first collect route groups (gin ``Group``, mux
    ``PathPrefix(...).Subrouter()``) and any ``.Use(auth...)`` middleware
    so a group defined after its routes still counts; then scan route
    registrations, resolving each route's full path through its group or
    enclosing chi ``Route`` block and flagging sensitive paths with no
    auth-shaped middleware on the line, the group, or the block.
    """
    out = []
    groups = {}      # var -> {"prefix": str, "auth": bool}
    authed_vars = set()
    for raw in ctx.lines:
        # trailing // comments must not count: a fixture note like
        # "// AUTH001" contains "auth" but is not middleware
        line = raw.split("//")[0]
        m = re.search(
            r"(\w+)\s*:?=\s*(\w+)\.Group\(\s*\"([^\"]*)\"\s*(?:,\s*(.*?))?\)",
            line)
        if m:
            recv = m.group(2)
            prefix = groups.get(recv, {}).get("prefix", "") + m.group(3)
            groups[m.group(1)] = {
                "prefix": prefix,
                "auth": bool(m.group(4)
                             and _AUTH_SHAPED.search(m.group(4))),
            }
            continue
        m = re.search(
            r"(\w+)\s*:?=\s*(\w+)\.PathPrefix\(\s*\"([^\"]*)\"\s*\)"
            r"\.Subrouter\(\)", line)
        if m:
            recv = m.group(2)
            prefix = groups.get(recv, {}).get("prefix", "") + m.group(3)
            groups[m.group(1)] = {"prefix": prefix, "auth": False}
            continue
        m = re.search(r"(\w+)\.Use\(\s*(.*)\)", line)
        if m and _AUTH_SHAPED.search(m.group(2)):
            if m.group(1) in groups:
                groups[m.group(1)]["auth"] = True
            else:
                authed_vars.add(m.group(1))
    methods = "|".join(_GO_ROUTE_METHODS)
    depth = 0
    blocks = []  # [prefix, auth, depth-after-opening-line]
    for i, raw in enumerate(ctx.lines, 1):
        line = raw.split("//")[0]
        while blocks and blocks[-1][2] > depth:
            blocks.pop()
        # chi Route / Group closure: r.Route("/admin", func(r chi.Router) {
        m = re.search(
            r"(\w+)\.Route\(\s*\"([^\"]*)\"\s*,\s*func\s*\(\s*(\w+)", line)
        if m:
            recv = m.group(1)
            prefix = groups.get(recv, {}).get("prefix", "") + m.group(2)
            blocks.append([prefix, False, 0])
        else:
            m = re.search(r"(\w+)\.Group\(\s*func\s*\(\s*(\w+)", line)
            if m:
                recv = m.group(1)
                blocks.append([groups.get(recv, {}).get("prefix", ""),
                               False, 0])
        # .Use(auth...) inside a block protects the whole block
        m = re.search(r"(\w+)\.Use\(\s*(.*)\)", line)
        if m and blocks and _AUTH_SHAPED.search(m.group(2)):
            blocks[-1][1] = True
        m = re.search(
            r"(\w+)\.(" + methods + r")\s*\(\s*\"([^\"]*)\"", line)
        if m:
            recv, path = m.group(1), m.group(3)
            full = path
            if blocks:
                full = blocks[-1][0] + path
            elif recv in groups:
                full = groups[recv]["prefix"] + path
            if _SENSITIVE_PATH.search(full):
                # auth may sit before the call (r.With(auth).Get(...)),
                # after the path (..., AuthMiddleware(), h), on the
                # group, or on the enclosing block — but never in the
                # path string itself.
                before, rest = line[:m.start()], line[m.end():]
                if not (_AUTH_SHAPED.search(before)
                        or _AUTH_SHAPED.search(rest)
                        or recv in authed_vars
                        or (recv in groups and groups[recv]["auth"])
                        or (blocks and blocks[-1][1])):
                    out.append(ctx.hit(
                        "AUTH001", "medium",
                        "Sensitive Go route without auth middleware?", i,
                        "A Go route under /admin (or similar) shows no auth "
                        "middleware in its handler chain or on its route "
                        "group — it may be exposed to anonymous users. "
                        "(Heuristic: verify manually.)",
                        "Add authentication middleware (e.g. "
                        "AuthMiddleware / RequireAuth) to the route or its "
                        "group."))
        # brace depth AFTER this line: a block stays open while the
        # current depth is at least the depth its opening line reached
        delta = line.count("{") - line.count("}")
        depth += delta
        if blocks and blocks[-1][2] == 0:
            blocks[-1][2] = depth
    return out


def rule_AUTH001(ctx):
    """Sensitive route without visible auth middleware (heuristic)."""
    out = []
    if ctx.lang == "go":
        return _auth001_go(ctx)
    for i, line in enumerate(ctx.lines, 1):
        # Express-style: app.get('/admin/...', handler) or with middleware
        m = re.search(
            r"(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*"
            r"['\"]([^'\"]+)['\"]\s*,(.*)", line)
        if m and ctx.lang == "js":
            path, rest = m.group(2), m.group(3)
            if _SENSITIVE_PATH.search(path) and not re.search(
                    r"(?i)(auth|requireAuth|isAuthenticated|ensureAuth|"
                    r"verifyToken|checkAuth|passport\.authenticate)", rest):
                # same-line arrow handler with no middleware
                out.append(ctx.hit(
                    "AUTH001", "medium",
                    "Sensitive route without auth middleware?", i,
                    "A route under /admin (or similar) shows no auth "
                    "middleware in its handler chain — it may be exposed to "
                    "anonymous users. (Heuristic: verify manually.)",
                    "Add authentication/authorization middleware "
                    "(e.g. requireAuth) before the handler."))
            continue
        # Flask-style: @app.route('/admin/...') — check decorator above  # loophalt: skip=AUTH001
        m2 = re.search(r"@(?:app|bp|blueprint)\.route\s*\(\s*['\"]([^'\"]+)['\"]",
                       line)
        if m2 and ctx.lang == "py":
            path = m2.group(1)
            if _SENSITIVE_PATH.search(path):
                # auth decorator may sit above the route OR between the
                # route and its def (Flask applies decorators top-down):
                #   @app.route('/admin') / @login_required / def view()
                nearby = "\n".join(ctx.lines[max(0, i - 4): i + 3])
                if not re.search(r"(?i)(login_required|requires_auth|"
                                 r"@auth\.|permission_required)", nearby):
                    out.append(ctx.hit(
                        "AUTH001", "medium",
                        "Sensitive route without auth decorator?", i,
                        "A Flask route under /admin (or similar) has no "
                        "@login_required (or equivalent) nearby. "
                        "(Heuristic: verify manually.)",
                        "Add @login_required plus a role/permission check."))
    return out


# ---------------------------------------------------------------------------
# CORS / JWT / TLS
# ---------------------------------------------------------------------------

def rule_CORS001(ctx):
    """Wildcard CORS origin."""
    pats = {
        "js": [r"(?i)Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]",
               r"origin\s*:\s*['\"]\*['\"]"],
        "py": [r"(?i)Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]",
               r"allow_origins\s*=\s*\[[^\]]*\*[^\]]*\]",
               r"CORS\s*\([^)]*origins\s*=\s*['\"]\*['\"]"],
        "go": [r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*",
               r"AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\""],
        "php": [r"Access-Control-Allow-Origin:\s*\*",
                r"header\s*\(\s*['\"]Access-Control-Allow-Origin:\s*\*"],
    }
    return regex_rule(
        ctx, "CORS001", "medium", "Wildcard CORS origin (*)", pats,
        "Any website can read responses from this API, enabling CSRF-style "
        "data theft when credentials are involved.",
        "Allowlist explicit origins instead of '*'.")


def rule_JWT001(ctx):
    """JWT decoded without verification."""
    pats = {
        "js": [r"(?i)\bjwt\.decode\s*\("],
        "py": [r"(?i)\bjwt\.decode\s*\("],
        "go": [],
        "php": [r"(?i)JWT::decode\s*\("],
    }
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats[ctx.lang]:
            if re.search(pat, line):
                # jwt.decode(..., {complete:true}) style is fine for header  # loophalt: skip=JWT001
                # peeking; flag the risky verify-less trust pattern
                out.append(ctx.hit(
                    "JWT001", "high", "JWT decoded without verification", i,
                    "jwt.decode() does NOT verify the signature. Trusting "  # loophalt: skip=JWT001
                    "its claims for auth lets attackers forge tokens "
                    "(alg=none / key confusion).",
                    "Always use jwt.verify() (or equivalent) with an "
                    "explicit algorithms allowlist."))
                break
    return out


def rule_TLS001(ctx):
    """TLS certificate verification disabled."""
    pats = {
        "js": [r"rejectUnauthorized\s*:\s*false"],
        "py": [r"\bverify\s*=\s*False\b"],
        "php": [r"CURLOPT_SSL_VERIFYPEER\s*,\s*false"],
        "rb": [r"\.\s*verify_mode\s*=(?:\s|\\\r?\n)*OpenSSL::SSL::VERIFY_NONE\b"],
    }
    why = ("Disabling certificate verification opens every HTTPS call to "
           "man-in-the-middle interception and credential theft.")
    fix = ("Keep verification enabled; pin or properly provision CA certs "
           "instead of disabling the check.")
    if ctx.lang == "rb":
        findings = []
        source = _rb_hash_code(ctx.lines)
        spans = _rb_string_spans(source)
        seen_lines = set()
        for match in re.finditer(pats["rb"][0], source):
            if any(start <= match.start() < end
                   for start, end, _interp in spans):
                continue
            line = source.count("\n", 0, match.start()) + 1
            if line not in seen_lines:
                findings.append(ctx.hit(
                    "TLS001", "high", "TLS verification disabled", line, why, fix))
                seen_lines.add(line)
        return findings
    return regex_rule(
        ctx, "TLS001", "high", "TLS verification disabled", pats, why, fix)


# ---------------------------------------------------------------------------
# DBG — debug mode / error leaks
# ---------------------------------------------------------------------------

def rule_DBG001(ctx):
    """Debug mode enabled."""
    pats = {
        "js": [r"(?i)\bdebug\s*:\s*true\b"],
        "py": [r"\bapp\.run\s*\([^)]*debug\s*=\s*True",
               r"(?i)^DEBUG\s*=\s*True"],
        "go": [],
        "php": [r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?1",
                r"(?i)\bdisplay_errors\s*=\s*On"],
    }
    return regex_rule(
        ctx, "DBG001", "medium", "Debug mode enabled", pats,
        "Debug mode exposes stack traces, the interactive debugger and "
        "config values to anyone who triggers an error.",
        "Disable debug in production (env-gated config, DEBUG=False).")


def rule_ERR001(ctx):
    """Stack traces / exception details sent to the client."""
    pats = {
        "js": [r"\.(send|json)\s*\([^)]*err\.stack",
               r"\.(send|json)\s*\([^)]*\.stack\b"],
        "py": [r"(return|send)[^;\n]*traceback\.format_exc\s*\("],
        "go": [r"(?i)(http\.Error|WriteHeader)[^;\n]*err\.Error\(\)"],
        "php": [r"\b(die|echo|print)\s*\(\s*\$e->getMessage\s*\(\s*\)",
                r"\becho\s+\$e->getMessage\s*\(\s*\)"],
    }
    return regex_rule(
        ctx, "ERR001", "medium", "Exception details leaked to client", pats,
        "Stack traces and raw exception messages disclose paths, library "
        "versions and internals that help attackers aim exploits.",
        "Log the full error server-side; return a generic message and "
        "correlation ID to the client.")


# ---------------------------------------------------------------------------
# PROTO — prototype pollution (JS/TS)
# ---------------------------------------------------------------------------

def rule_PROTO001(ctx):
    """Prototype pollution via deep-merge / assign of user-controlled keys."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        hit = False
        # lodash-style deep merges are the classic pollution vector
        if re.search(r"(?:_|\blodash)\.(?:merge|mergeWith|defaultsDeep|set)"
                     r"\s*\(", line):
            hit = True
        # Object.assign into a fresh object with request data flowing in
        args = call_args(line, r"Object\.assign")
        if args is not None and ctx.flow(args, i) != (None, None):
            hit = True
        # direct __proto__ writes
        if re.search(r"\.__proto__\b|\[\s*['\"]__proto__['\"]\s*\]", line):
            hit = True
        if hit:
            out.append(ctx.hit(
                "PROTO001", "high", "Possible prototype pollution (JS/TS)",
                i,
                "Deep-merging attacker-controlled JSON (keys like "
                "__proto__) mutates Object.prototype, corrupting every "
                "object in the process — auth checks and defaults can be "
                "silently rewritten.",
                "Never deep-merge untrusted input. Reject __proto__ / "
                "constructor / prototype keys, use Object.create(null) "
                "maps, or merge with a schema-validated allowlist."))
    return out


# ---------------------------------------------------------------------------
# DESER — unsafe deserialization
# ---------------------------------------------------------------------------

def rule_DESER001(ctx):
    """Untrusted data fed to native object deserializers."""
    out = []
    if ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\b(pickle|marshal|dill)\.loads?\s*\(", line) \
                    or re.search(r"\bcpickle\.loads?\s*\(", line):
                out.append(ctx.hit(
                    "DESER001", "high",
                    "Unsafe deserialization (pickle/marshal)", i,
                    "Unpickling attacker-controlled bytes is arbitrary "
                    "code execution — the pickle opcodes run during load, "
                    "before any validation can happen.",
                    "Never unpickle untrusted data. Use JSON (or sign the "
                    "payload with HMAC and verify before loading)."))
            elif re.search(r"\byaml\.load\s*\(", line) \
                    and not re.search(r"(SafeLoader|CSafeLoader)", line):
                out.append(ctx.hit(
                    "DESER001", "high", "yaml.load without SafeLoader", i,
                    "yaml.load with the default Loader constructs arbitrary "
                    "Python objects from YAML tags — code execution from a "
                    "crafted document.",
                    "Use yaml.safe_load(), or pass Loader=yaml.SafeLoader "
                    "explicitly."))
            elif re.search(r"\bshelve\.open\s*\(", line):
                args = call_args(line, r"\bshelve\.open")
                if args is None or is_string_literal(_first_arg(args)):
                    continue
                out.append(ctx.hit(
                    "DESER001", "high",
                    "shelve DB opened on dynamic path", i,
                    "shelve stores values pickled — opening a database "
                    "file chosen by user input lets an attacker point it "
                    "at a crafted db whose values execute code on read.",
                    "Never let untrusted input choose the shelve path — "
                    "use a fixed path under your data directory, and "
                    "prefer JSON or SQLite for untrusted data."))
    elif ctx.lang == "php":
        for i, line in enumerate(ctx.lines, 1):
            # Every unserialize() call starting on this line, with its
            # full argument list even when the call spans lines.
            for args in _iter_call_args(ctx.lines, i, r"\bunserialize"):
                first = _first_arg(args)
                rest = _split_top_level_args(args)
                # Only a locked-down options argument silences the call:
                # ['allowed_classes' => false]. Any other value (true,
                # a class list) — or the text appearing only in a
                # comment — leaves the payload reportable.
                if len(rest) > 1 and re.search(
                        r"""['"]allowed_classes['"]\s*=>\s*false\b""",
                        rest[1]):
                    continue
                if _is_constant_payload(first):
                    continue  # unserializing a constant string: inert
                # Taint as of this call only: assignments after it, and
                # reassignments to trusted data before it, do not count.
                # Flow is checked on the payload argument alone, so
                # tainted options cannot implicate a clean payload.
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(first, tainted_here,
                                                ctx.lang)
                if taint_var or taint_src:
                    # Confirmed user-controlled input (direct superglobal or
                    # a variable assigned from one): object injection.
                    out.append(ctx.hit(
                        "DESER001", "high",
                        "unserialize() on user-controlled input", i,
                        "PHP unserialize() on attacker-controlled strings "
                        "enables object injection — magic methods "
                        "(__wakeup/__unserialize) in any loaded class become "
                        "attacker-controlled.",
                        "Never unserialize user input; use json_decode/"
                        "json_encode, or sign the payload (HMAC) and verify "
                        "before unserializing.",
                        taint=_taint_note(taint_var, taint_src,
                                          "unserialize")))
                else:
                    # Dynamic data whose origin is not visible in this file:
                    # dangerous if it is ever attacker-controlled, so still
                    # flagged, at lower severity than confirmed taint.
                    out.append(ctx.hit(
                        "DESER001", "medium",
                        "unserialize() on dynamic data", i,
                        "PHP unserialize() on a string of unknown origin "
                        "enables object injection if the data is ever "
                        "attacker-controlled — magic methods "
                        "(__wakeup/__unserialize) in any loaded class become "
                        "attacker-controlled.",
                        "Use json_decode() for untrusted data, or pass "
                        "['allowed_classes' => false] to unserialize()."))
    elif ctx.lang == "js":
        pats = [r"\bserialize\.unserialize\s*\(",
                r"require\s*\(\s*['\"]node-serialize['\"]\s*\)"]
        out = regex_rule(
            ctx, "DESER001", "high",
            "Unsafe deserialization (node-serialize)", {"js": pats},
            "node-serialize's unserialize() evaluates embedded functions "
            "in the payload — remote code execution from a crafted string.",
            "Use JSON.parse() for untrusted data; never a deserializer "
            "that revives functions/objects.")
    return out


# ---------------------------------------------------------------------------
# NOSQL — NoSQL injection
# ---------------------------------------------------------------------------

_NOSQL_SINKS = {
    "js": r"\.(find|findOne|findById|updateOne|updateMany|deleteOne|"
          r"deleteMany|replaceOne|aggregate|countDocuments)\s*\(",
    "py": r"\.(find|find_one|update_one|update_many|delete_one|"
          r"delete_many|aggregate|count_documents)\s*\(",
    "php": r"->(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|"
           r"updateMany|deleteOne|deleteMany|replaceOne|aggregate|"
           r"countDocuments)\s*\(",
}

# PHP scalar casts of a superglobal read ((int)$_GET['x'], intval($_GET['x'])):
# the value is a scalar, so it cannot smuggle an operator array or $where.
_PHP_SCALAR_SRC_RE = re.compile(
    r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*"
    r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]*\]"
    r"|\b(?:intval|floatval|boolval)\s*\(\s*"
    r"\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]*\]\s*\)")
_PHP_SCALAR_ONLY_RE = re.compile(
    r"\s*(?:" + _PHP_SCALAR_SRC_RE.pattern + r")\s*;?\s*")


def rule_NOSQL001(ctx):
    """User input flowing into a MongoDB-style query."""
    out = []
    sink = _NOSQL_SINKS.get(ctx.lang)
    if not sink:
        return out
    # The PHP sink pattern is a bare method-name match, so it only applies
    # to files that use the MongoDB library (not e.g. Doctrine ORM repos).
    if ctx.lang == "php" and not any("MongoDB" in l for l in ctx.lines):
        return out
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(sink, line)
        if not m:
            continue
        args = line[m.start():]
        if ctx.lang == "php":
            args = _PHP_SCALAR_SRC_RE.sub("0", args)
        taint_var, taint_src = ctx.flow(args, i)
        if (ctx.lang == "php" and taint_var
                and _PHP_SCALAR_ONLY_RE.fullmatch(
                    ctx.taint_asof(i).get(taint_var, ""))):
            # $uid = (int)$_GET['id'] carries a scalar, not a structure
            taint_var = taint_src = None
        if taint_var or taint_src or "$where" in args:
            out.append(ctx.hit(
                "NOSQL001", "high", "NoSQL injection (query from input)",
                i,
                "Passing request data straight into a MongoDB-style query "
                "lets attackers inject operators ($ne, $gt, $where) — the "
                "classic login bypass is {user: x, pass: {$ne: null}}.",
                "Build queries from validated scalar values only; reject "
                "objects/arrays from request bodies (e.g. with a schema "
                "validator) and cast ids explicitly (ObjectId(...)).",
                taint=_taint_note(taint_var, taint_src, "find")))
    return out


# ---------------------------------------------------------------------------
# XXE — XML external entity
# ---------------------------------------------------------------------------

def rule_XXE001(ctx):
    """XML parsing with external entities enabled / not hardened."""
    out = []
    text = "\n".join(ctx.lines)
    if ctx.lang == "py":
        if "defusedxml" in text:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"lxml\.etree\.(parse|fromstring|XML|XMLParser)"
                         r"\s*\(", line) \
                    and "resolve_entities=False" not in line:
                out.append(ctx.hit(
                    "XXE001", "high", "lxml parsing (entities resolvable)",
                    i,
                    "lxml resolves external entities by default in several "
                    "entry points — a crafted XML file can read local files "
                    "(file:///etc/passwd) or hit internal services (SSRF).",
                    "Parse with resolve_entities=False, no_network=True — "
                    "or switch to defusedxml."))
            elif re.search(r"xml\.dom\.minidom\.(parse|parseString)\s*\(",
                           line) \
                    or re.search(r"xml\.sax\.(parse|parseString|make_parser)"
                                 r"\b", line):
                out.append(ctx.hit(
                    "XXE001", "high", "XML parser without XXE hardening", i,
                    "The stdlib SAX/minidom parsers can expand external "
                    "entities in untrusted XML — local file disclosure and "
                    "SSRF from an uploaded document.",
                    "Use defusedxml, or disable DTDs/external entities on "
                    "the parser before parsing untrusted XML."))
    elif ctx.lang == "php":
        hardened = "libxml_disable_entity_loader" in text \
            or "LIBXML_NONET" in text
        if hardened:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"simplexml_load_(string|file)\s*\(", line) \
                    or re.search(r"->\s*loadXML?\s*\(", line):
                out.append(ctx.hit(
                    "XXE001", "high", "XML load without XXE hardening", i,
                    "Loading untrusted XML without disabling external "
                    "entities lets a crafted document read local files or "
                    "call internal URLs (XXE / SSRF).",
                    "Pass LIBXML_NONET (and LIBXML_NOENT off) to the load "
                    "call, or disable the entity loader on PHP < 8."))
    return out


# ---------------------------------------------------------------------------
# REDIR — open redirect
# ---------------------------------------------------------------------------

_REDIR_SINKS = {
    "js": [r"\.redirect\s*\("],
    "py": [r"(?<![\w.])redirect\s*\(", r"HttpResponseRedirect\s*\(",
           r"RedirectResponse\s*\("],
    "php": [r"\bheader\s*\("],
    "go": [r"http\.Redirect\s*\("],
    "rb": [r"(?<![\w.])redirect_to\b"],
}


def rule_REDIR001(ctx):
    """Redirect target taken from user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "rb":
            line = _code_line(line, "rb")  # a sink named in a comment is silent
        for pat in _REDIR_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            args = line[m.start():]
            if ctx.lang == "php" and "Location:" not in args:
                continue
            if is_string_literal(_first_arg(
                    args[args.find("(") + 1:]) if "(" in args else args):
                continue  # fixed target: safe
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (taint_var or taint_src
                       or re.search(r"\+\s*['\"\$]|['\"]\s*\+\s*\$|\$\{"
                                    r"|%\s*\(|f['\"]|\.\s*\$", args))
            if dynamic:
                out.append(ctx.hit(
                    "REDIR001", "medium",
                    "Open redirect (target from user input)", i,
                    "Redirecting to a user-supplied URL turns your trusted "
                    "domain into a phishing springboard and can bypass "
                    "allowlist checks on OAuth/SSO flows.",
                    "Redirect only to paths from an allowlist, or require "
                    "the target to be a local path (starts with a single "
                    "'/' and contains no host).",
                    taint=_taint_note(taint_var, taint_src, "redirect")))
            break
    return out


# ---------------------------------------------------------------------------
# ZIP — Zip Slip (archive extraction path traversal)
# ---------------------------------------------------------------------------

_ZIP_GUARD = re.compile(
    r"(commonpath|abspath|is_within|resolve\s*\(\s*\)|startsWith\s*\(|"
    r"beginPath|canonical)")


def rule_ZIP001(ctx):
    """Archive extraction without validating member paths."""
    text = "\n".join(ctx.lines)
    guarded = _ZIP_GUARD.search(text) is not None
    out = []
    if ctx.lang == "py":
        if guarded:
            return out
        archive_ctx = "zipfile" in text or "tarfile" in text
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\.extractall\s*\(", line) \
                    or (archive_ctx and re.search(r"\.extract\s*\(", line)):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i,
                    "extractall()/extract() trust member names inside the "
                    "archive — a crafted zip/tar entry named '../../evil' "
                    "writes outside the destination folder (Zip Slip).",
                    "Validate each member: resolve its absolute target "
                    "path and require it to stay inside the destination "
                    "directory (os.path.commonpath check) before writing."))
    elif ctx.lang == "php":
        if guarded:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"->\s*extractTo\s*\(", line):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "ZipArchive::extractTo without path validation", i,
                    "extractTo() writes archive member names verbatim — "
                    "entries with '../' escape the target directory and "
                    "can overwrite application files.",
                    "Iterate entries, resolve each target path, and "
                    "reject any that escape the destination directory."))
    elif ctx.lang == "js":
        if guarded:
            return out
        pats = [r"\.extractAllTo\s*\(", r"extract-zip",
                r"createReadStream\s*\([^)]*\)\s*\.pipe\s*\(\s*unzip"]
        out = regex_rule(
            ctx, "ZIP001", "high",
            "Archive extraction without path validation (Zip Slip)",
            {"js": pats},
            "Bulk-extract helpers write member names verbatim — a "
            "crafted archive entry ('../../evil.js') escapes the target "
            "folder and overwrites files.",
            "Extract entry-by-entry, resolve each output path, and "
            "reject anything outside the destination directory.")
    return out


# ---------------------------------------------------------------------------
# CSRF — cross-site request forgery protection missing (app-level)
# ---------------------------------------------------------------------------

_CSRF_MARKERS = re.compile(
    r"(?i)(csurf|csrf|xsrf|flask_wtf|validate_on_submit|FlaskForm|"
    r"csrf_exempt_check|authenticity_token)")


def rule_CSRF001(ctx):
    """State-changing routes with no CSRF defence anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _CSRF_MARKERS.search(text):
        return []
    out = []
    if ctx.lang == "js":
        if not re.search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\.(post|put|patch|delete)\s*\(", line):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Express)",
                    i,
                    "This Express app mutates state on POST/PUT/DELETE "
                    "but no CSRF token middleware (csurf, csrf-csrf, …) "
                    "appears anywhere in the file — a malicious page can "
                    "ride a logged-in victim's session. (Heuristic.)",
                    "Add CSRF token middleware for cookie-authenticated "
                    "routes, or use SameSite=Lax/Strict cookies plus "
                    "origin checks."))
                break
    elif ctx.lang == "py":
        if "django" in text and "MIDDLEWARE" in text:
            for i, line in enumerate(ctx.lines, 1):
                if "MIDDLEWARE" in line \
                        and "CsrfViewMiddleware" not in text:
                    out.append(ctx.hit(
                        "CSRF001", "medium",
                        "Django MIDDLEWARE without CsrfViewMiddleware", i,
                        "Django's CSRF middleware is absent from "
                        "MIDDLEWARE — POST forms lose Django's built-in "
                        "forgery protection.",
                        "Restore 'django.middleware.csrf."
                        "CsrfViewMiddleware' to MIDDLEWARE."))
                    break
            return out
        if not re.search(r"Flask\s*\(", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"methods\s*=\s*\[[^\]]*(POST|PUT|PATCH|DELETE)",
                         line) or re.search(r"\.(post|put|delete)\s*\(",
                                             line):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Flask)",
                    i,
                    "This Flask app accepts state-changing requests but "
                    "no CSRF protection (Flask-WTF CSRFProtect, csrf "
                    "tokens, …) appears anywhere in the file. "
                    "(Heuristic.)",
                    "Enable Flask-WTF's CSRFProtect(app) or validate a "
                    "per-session CSRF token on every mutating route."))
                break
    return out


# ---------------------------------------------------------------------------
# UPL — file upload without type validation
# ---------------------------------------------------------------------------

_UPL_MARKERS = re.compile(
    r"(?i)(allowed_file|ALLOWED_EXTENSIONS|fileFilter|mimetype|"
    r"content_type|magic|finfo|getimagesize|pathinfo\s*\([^)]*PATHINFO_EXTENSION"
    r"|extension\s+in|allowedExtensions|DetectContentType|mime\.)")


def rule_UPL001(ctx):
    """Uploads accepted/saved with no file-type validation in the file."""
    text = "\n".join(ctx.lines)
    if _UPL_MARKERS.search(text):
        return []
    out = []
    if ctx.lang == "js":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bmulter\s*\(", line) \
                    or re.search(r"\.single\s*\(|\.array\s*\(", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload (multer) without type validation", i,
                    "multer is configured with no fileFilter and no type "
                    "allowlist anywhere in the file — attackers can upload "
                    "executable scripts or oversized files.",
                    "Add a fileFilter that allowlists extensions/MIME "
                    "types, set limits.fileSize, and store uploads "
                    "outside the web root with generated names."))
                break
    elif ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"request\.files\s*(\[|\.get\s*\()", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload saved without type validation", i,
                    "request.files is consumed with no extension/MIME "
                    "allowlist anywhere in the file — a visitor can "
                    "upload a script or malicious payload. "
                    "(secure_filename() alone only sanitizes the name.)",
                    "Validate against an extension allowlist "
                    "(allowed_file()), verify content type, cap size, "
                    "and save with a generated name outside the web root."))
                break
    elif ctx.lang == "php":
        if "$_FILES" not in text:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bmove_uploaded_file\s*\(", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "move_uploaded_file without type validation", i,
                    "$_FILES uploads are stored with no extension/MIME "
                    "validation anywhere in the file — the classic route "
                    "to uploading a web shell.",
                    "Allowlist extensions, verify with finfo/"
                    "mime_content_type, rename uploads randomly, and "
                    "store them outside the web root."))
                break
    elif ctx.lang == "go":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\.FormFile\s*\(", line) \
                    or re.search(r"ParseMultipartForm\s*\(", line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload (FormFile) without type validation", i,
                    "FormFile/ParseMultipartForm accepts an upload with "
                    "no extension/MIME allowlist anywhere in the file — "
                    "attackers can upload executable scripts.",
                    "Check the extension against an allowlist and sniff "
                    "the content type with http.DetectContentType, store "
                    "uploads outside the served tree, and save under a "
                    "randomised name."))
                break
    return out


# ---------------------------------------------------------------------------
# REDOS — catastrophic-backtracking regex
# ---------------------------------------------------------------------------

_REDOS_CONTEXT = {
    "js": re.compile(r"new\s+RegExp\s*\(|=\s*/[^/\n]+/[gimsuy]*|"
                     r"\.(test|match|replace|split)\s*\("),
    "py": re.compile(r"\bre\.(compile|match|search|fullmatch|findall|sub)"
                     r"\s*\("),
    "go": re.compile(r"regexp\.(Compile|MustCompile)\s*\("),
    "php": re.compile(r"preg_(match|replace|split|grep)\s*\("),
}


def _string_literals(line):
    """Contents of quoted literals on a line (quotes/backticks)."""
    lits = []
    i = 0
    in_str = None
    start = 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                lits.append(line[start:i])
                in_str = None
        elif ch in "\"'`":
            in_str = ch
            start = i + 1
        i += 1
    return lits


def _nested_quantifier(rx):
    """True when a (…) group holding + or * is itself repeated — the
    classic catastrophic-backtracking shape, e.g. (a+)+ or (\\w*)*."""
    i = 0
    while i < len(rx):
        if rx[i] == "(" and (i == 0 or rx[i - 1] != "\\"):
            depth = 1
            j = i + 1
            while j < len(rx) and depth:
                if rx[j] == "\\":
                    j += 2
                    continue
                if rx[j] == "(":
                    depth += 1
                elif rx[j] == ")":
                    depth -= 1
                j += 1
            if depth:
                return False
            body = rx[i + 1:j - 1]
            after = rx[j] if j < len(rx) else ""
            if after and after in "+*{":
                inner = re.sub(r"\[[^\]]*\]", "", body)
                inner = re.sub(r"\\.", "", inner)
                if "+" in inner or "*" in inner:
                    return True
            i = j
        else:
            i += 1
    return False


def rule_REDOS001(ctx):
    """Regex with nested quantifiers (ReDoS)."""
    out = []
    pat = _REDOS_CONTEXT[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not pat.search(line):
            continue
        candidates = _string_literals(line)
        m = re.search(r"=+\s*/(.+?)/[gimsuy]*", line)
        if m:
            candidates.append(m.group(1))
        if any(_nested_quantifier(c) for c in candidates):
            out.append(ctx.hit(
                "REDOS001", "medium",
                "ReDoS-prone regex (nested quantifiers)", i,
                "A repeated group that itself repeats — (a+)+, (\\w*)* — "
                "backtracks exponentially on near-miss input. One crafted "
                "string can pin a CPU and hang the process.",
                "Rewrite without nested quantifiers (possessive/atomic "
                "groups, character classes, or a bounded length + simple "
                "pattern), and cap input length."))
    return out


# ---------------------------------------------------------------------------
# REDOS002 — RegExp built from user input (pattern injection / ReDoS)
# ---------------------------------------------------------------------------

# Recognisable regex-escaping helpers: wrapping the user input in one of
# these is the safe idiom and stays silent (issue #92). Python's is
# re.escape() (issue #160).
_ESCAPE_REGEXP_HELPERS = re.compile(
    r"(?:escapeRegExp|escapeRegex|escapeRegexp|escapeStringRegexp|"
    r"escapeRegExpString|RegExp\.escape)\s*\(")
_RE_ESCAPE_HELPER = re.compile(r"\bre\.escape\s*\(")

# re.<func> calls whose first argument is the regex pattern — the same
# function set REDOS001 already uses for its _REDOS_CONTEXT["py"].
_REDOS_PY_FUNCS = r"\bre\.(compile|match|search|fullmatch|findall|sub)"


def rule_REDOS002(ctx):
    """new RegExp() constructed from user input (JS/TS); re.compile() etc. (Python)."""
    out = []
    if ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            m = re.search(_REDOS_PY_FUNCS + r"\s*\(", line)
            if not m:
                continue
            args = call_args(line, _REDOS_PY_FUNCS)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            # A literal pattern is always clean — but is_string_literal()
            # is fooled by concatenation, so use the strict check. An
            # f-string (f"...{x}...") is not a single literal either:
            # is_single_string_literal() leaves its `f` prefix behind.
            # Raw/bytes literals (r"...", rb'...') are plain literals too,
            # but their prefix also defeats that check — and the `{n,m}`
            # quantifiers inside them would then trip the `{` dynamic
            # check below. Strip a non-f prefix before testing.
            lit = re.sub(r"^[rRbBuU]{1,2}(?=[\"'])", "", f)
            if is_single_string_literal(lit):
                continue
            if _RE_ESCAPE_HELPER.search(f):
                continue  # re.escape()-wrapped: the safe idiom
            taint_var, taint_src = ctx.flow(f)
            # f-string interpolation ({...}), %-formatting (%s) and
            # .format() placeholders are all `{...}` in the raw text, so
            # one `{` check covers them. (A tainted argument still fires
            # through ctx.flow above, placeholder or not.)
            dynamic = (
                taint_var is not None or taint_src is not None
                or re.search(r"\+\s*['\"`]|['\"`]\s*\+|\{|%[sd]", f)
                is not None
            )
            if not dynamic:
                continue
            out.append(ctx.hit(
                "REDOS002", "high", "RegExp built from user input", i,
                "Building a regular expression out of request data hands the "
                "attacker control of a program that runs against server-side "
                "strings: a crafted pattern can cause catastrophic backtracking "
                "(ReDoS) or match far more than intended.",
                "Validate the input against an allowlist, or escape it with "
                "re.escape() before passing it to re.compile() / re.search() "
                "and friends.",
                taint=_taint_note(taint_var, taint_src, f"re.{m.group(1)}()")))
        return out
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(r"\bnew\s+RegExp\s*\(", line)
        if not m:
            continue
        args = call_args(line, r"\bnew\s+RegExp")
        if args is None:
            continue
        first = _first_arg(args)
        if first is None:
            continue
        f = first.strip()
        if not f:
            continue
        # A literal pattern is always clean — but is_string_literal() is
        # fooled by concatenation ('"a" + x + "b"' starts and ends with a
        # quote) and by template literals, so use the strict check and
        # reject interpolation explicitly.
        if is_single_string_literal(f) and "${" not in f:
            continue
        if _ESCAPE_REGEXP_HELPERS.search(f):
            continue  # escapeRegExp-wrapped: the safe idiom
        taint_var, taint_src = ctx.flow(f)
        dynamic = (
            taint_var is not None or taint_src is not None
            or re.search(r"\+\s*['\"`]|['\"`]\s*\+|\$\{", f) is not None
        )
        if not dynamic:
            continue
        out.append(ctx.hit(
            "REDOS002", "high", "RegExp built from user input", i,
            "Building a regular expression out of request data hands the "
            "attacker control of a program that runs against server-side "
            "strings: a crafted pattern can cause catastrophic backtracking "
            "(ReDoS) or match far more than intended.",
            "Validate the input against an allowlist, or escape it with an "
            "escapeRegExp helper before passing it to new RegExp().",
            taint=_taint_note(taint_var, taint_src, "new RegExp()")))
    return out


# ---------------------------------------------------------------------------
# JWT002 — JWT 'none' algorithm / weak secret accepted
# ---------------------------------------------------------------------------

def rule_JWT002(ctx):
    """JWT verification weakened: alg=none allowed or a trivial secret."""
    out = []
    none_pat = re.compile(
        r"(?i)algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]")
    weak_pat = re.compile(
        r"(?i)\bjwt(?:\.|::)(verify|decode|sign|encode)\b[^\n]*"
        r"['\"](secret|changeme|password|123456|key)['\"]")
    verify_off = re.compile(
        r"['\"]verify_signature['\"]\s*:\s*False")
    # Go (golang-jwt/jwt): 'none' explicitly allowed via
    # WithValidMethods, or claims validation switched off entirely
    # via WithoutClaimsValidation.
    go_none_pat = re.compile(
        r"(?i)WithValidMethods\s*\([^)]*['\"]none['\"]")
    go_no_validation_pat = re.compile(
        r"\bWithoutClaimsValidation\s*\(")
    if ctx.lang == "rb":
        # Recognize heredoc bodies before stripping comments: plain body
        # text is inert, but interpolation in an unquoted heredoc executes.
        code = _rb_mask_heredoc_bodies("\n".join(ctx.lines))
        code = _rb_mask_regex_literals(code)
        masked = _rb_mask_string_contents(code)
        call = re.compile(
            r"\bJWT\s*\.\s*(decode|encode)(?:\s*(\()|[ \t]+)")
        literal_none = re.compile(r"(?i)^\s*['\"]none['\"]\s*$")

        def split_args(start, parenthesized):
            args, masked_args, arg_start = [], [], start
            stack = []
            pairs = {"(": ")", "[": "]", "{": "}"}
            for pos in range(start, len(masked)):
                ch = masked[pos]
                if ch in pairs:
                    stack.append(pairs[ch])
                elif ch in ")]}":
                    if parenthesized and ch == ")" and not stack:
                        args.append(code[arg_start:pos].strip())
                        masked_args.append(masked[arg_start:pos].strip())
                        return args, masked_args, pos
                    if stack and stack[-1] == ch:
                        stack.pop()
                elif ch == "," and not stack:
                    args.append(code[arg_start:pos].strip())
                    masked_args.append(masked[arg_start:pos].strip())
                    arg_start = pos + 1
                elif (not parenthesized and ch in "\n;" and not stack
                      and not (ch == "\n"
                               and masked[start:pos].rstrip().endswith(","))):
                    args.append(code[arg_start:pos].strip())
                    masked_args.append(masked[arg_start:pos].strip())
                    return args, masked_args, pos
            if not parenthesized:
                args.append(code[arg_start:].strip())
                masked_args.append(masked[arg_start:].strip())
                return args, masked_args, len(masked)
            return [], [], len(masked)

        def algorithm_is_none(options, masked_options):
            # Only inspect each algorithms option's value, never neighboring
            # keyword metadata such as aud: 'none'.
            for option, masked_option in zip(options, masked_options):
                for m in re.finditer(
                        r"(?i)\balgorithms?\s*(?::|=>|=)\s*", option):
                    value = option[m.end():].lstrip()
                    shape = masked_option[m.end():].lstrip()
                    if value.startswith("%w") and len(value) > 2:
                        closing = {"[": "]", "(": ")", "{": "}",
                                   "<": ">"}.get(value[2])
                        if closing:
                            close = value.find(closing, 3)
                            words = value[3:close if close >= 0 else None]
                            if any(word.lower() == "none"
                                   for word in words.split()):
                                return True
                    elif value.startswith("["):
                        depth = 0
                        close = -1
                        for pos, ch in enumerate(shape):
                            if ch == "[":
                                depth += 1
                            elif ch == "]":
                                depth -= 1
                                if depth == 0:
                                    close = pos
                                    break
                        items = value[:close + 1] if close >= 0 else value
                        if re.search(r"(?i)['\"]none['\"]", items):
                            return True
                    else:
                        scalar = re.match(
                            r"(?is)^(['\"])(.*?)\1(?:\s*[,}]|$)", value)
                        if scalar and scalar.group(2).lower() == "none":
                            return True
            return False

        out = []
        weak = re.compile(
            r"(?i)^\s*(['\"])(?:secret|changeme|password|123456|key)\1\s*$")
        for match in call.finditer(masked):
            parenthesized = match.group(2) == "("
            args, masked_args, _end = split_args(match.end(), parenthesized)
            if not args:
                continue
            if not parenthesized:
                modifier = re.search(
                    r"\s+(?:if|unless|while|until|rescue)\b", masked_args[-1]
                )
                if modifier:
                    depth = []
                    closing = {")": "(", "]": "[", "}": "{"}
                    for char in masked_args[-1][:modifier.start()]:
                        if char in "([{":
                            depth.append(char)
                        elif char in closing and depth and depth[-1] == closing[char]:
                            depth.pop()
                    if not depth:
                        args[-1] = args[-1][:modifier.start()].strip()
                        masked_args[-1] = masked_args[-1][:modifier.start()].strip()
            kind = match.group(1).lower()
            disabled = kind == "decode" and len(args) >= 3 and re.fullmatch(
                r"(?i)\s*false\s*", args[2]) is not None
            none_alg = (kind == "encode" and len(args) >= 3
                        and literal_none.fullmatch(args[2]) is not None)
            none_alg = none_alg or algorithm_is_none(args[3:], masked_args[3:])
            weak_secret = len(args) > 1 and weak.fullmatch(args[1]) is not None
            if disabled or none_alg or weak_secret:
                line = masked.count("\n", 0, match.start()) + 1
                out.append(ctx.hit(
                    "JWT002", "high",
                    "JWT 'none' algorithm or weak secret accepted", line,
                    "Allowing the 'none' algorithm, disabling signature "
                    "verification, or signing with a guessable secret "
                    "('secret', 'changeme') lets anyone forge tokens for any "
                    "user — full authentication bypass.",
                    "Pin algorithms to ['HS256'] (or your RS256), remove "
                    "'none', keep verification on, and use a long random "
                    "secret from the environment / a KMS."))
        return out
    for i, line in enumerate(ctx.lines, 1):
        if none_pat.search(line) or weak_pat.search(line) \
                or verify_off.search(line) \
                or (ctx.lang == "go" and (
                    go_none_pat.search(line)
                    or go_no_validation_pat.search(line))):
            out.append(ctx.hit(
                "JWT002", "high",
                "JWT 'none' algorithm or weak secret accepted", i,
                "Allowing the 'none' algorithm, disabling signature "
                "verification, or signing with a guessable secret "
                "('secret', 'changeme') lets anyone forge tokens for any "
                "user — full authentication bypass.",
                "Pin algorithms to ['HS256'] (or your RS256), remove "
                "'none', keep verification on, and use a long random "
                "secret from the environment / a KMS."))
    return out


# ---------------------------------------------------------------------------
# TLS002 — weak / outdated TLS protocol versions
# ---------------------------------------------------------------------------

def rule_TLS002(ctx):
    """Outdated TLS protocol versions pinned or negotiated."""
    pats = {
        "js": [r"minVersion\s*:\s*['\"](TLSv1|TLSv1\.1|SSLv3)['\"]",
               r"secureProtocol\s*:\s*['\"](SSLv3|TLSv1)(_method)?['\"]"],
        "py": [r"PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b",
               r"ssl\.wrap_socket\s*\(",
               r"minimum_version\s*=\s*ssl\.TLSVersion\.TLSv1\b"],
        "go": [r"MinVersion\s*:\s*tls\.VersionTLS1[01]\b",
               r"MaxVersion\s*:\s*tls\.VersionTLS1[01]\b"],
        "php": [r"(?i)\bsslv3\b", r"(?i)\btlsv1\.0\b",
                r"STREAM_CRYPTO_METHOD_(SSLv|TLSv1_0)"],
    }
    return regex_rule(
        ctx, "TLS002", "medium", "Weak/outdated TLS version allowed", pats,
        "TLS 1.0/1.1 and SSLv3 are broken (BEAST, POODLE) and rejected by "
        "modern browsers and compliance regimes — pinning them downgrades "
        "every connection.",
        "Require TLS 1.2+ (prefer 1.3): ssl.PROTOCOL_TLS_CLIENT / "
        "MinVersion: tls.VersionTLS12 / minVersion: 'TLSv1.2'.")


# ---------------------------------------------------------------------------
# CRY005 — ECB mode / zero or static IV beyond CRY004's literal patterns
# ---------------------------------------------------------------------------

# Go zero-IV shapes: a zero slice assigned to a variable, later filled from
# crypto/rand (io.ReadFull(rand.Reader, iv) / rand.Read(iv)), and the CBC
# call sites that consume an IV.
_CRY005_GO_ZERO_IV_ASSIGN = re.compile(
    r"^\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*make\s*\(\s*\[\]byte\s*,")
_CRY005_GO_RAND_FILL = re.compile(
    r"(?:io\.ReadFull\s*\(\s*rand\.Reader\s*,|rand\.Read\s*\()"
    r"\s*([A-Za-z_]\w*)")
_CRY005_GO_CBC_CALL = re.compile(r"NewCBC(Encrypter|Decrypter)\s*\(")
_CRY005_GO_CBC_IV_ARG = re.compile(
    r"NewCBC(Encrypter|Decrypter)\s*\(\s*[^,]+,\s*([A-Za-z_]\w*)")
_CRY005_GO_INLINE_ZERO_IV = re.compile(
    r"NewCBC(Encrypter|Decrypter)\s*\([^)]*make\s*\(\s*\[\]byte\s*,")
_CRY005_GO_DES_CALL = re.compile(
    r"\bdes\.(NewCipher|NewTripleDESCipher)\s*\(")


def _rule_CRY005_go(ctx):
    """Go: zero IV into CBC, or DES cipher use (CRY003's des.NewCipher
    is also flagged here so the port's DES coverage is explicit)."""
    why = ("ECB encrypts identical plaintext blocks identically (the famous "
           "ECB penguin), and a zero or fixed IV destroys CBC/GCM "
           "confidentiality the same way a hardcoded one does.")
    fix = ("Generate a fresh random IV per message with "
           "io.ReadFull(rand.Reader, iv) (crypto/rand), or use AES-GCM "
           "(cipher.NewGCM) which handles nonces for you. Never encrypt "
           "with DES.")
    zero_iv_vars = set()
    filled_vars = set()
    for line in ctx.lines:
        m = _CRY005_GO_ZERO_IV_ASSIGN.search(line)
        if m:
            zero_iv_vars.add(m.group(1))
        m = _CRY005_GO_RAND_FILL.search(line)
        if m:
            filled_vars.add(m.group(1))
    unsafe_iv = zero_iv_vars - filled_vars
    findings = []
    for i, line in enumerate(ctx.lines, 1):
        if _CRY005_GO_DES_CALL.search(line):
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
            continue
        if not _CRY005_GO_CBC_CALL.search(line):
            continue
        # The call may span lines; check this line and the next.
        window = line
        if i < len(ctx.lines):
            window += "\n" + ctx.lines[i]
        if _CRY005_GO_INLINE_ZERO_IV.search(window):
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
            continue
        m = _CRY005_GO_CBC_IV_ARG.search(window)
        if m and m.group(2) in unsafe_iv:
            findings.append(ctx.hit(
                "CRY005", "medium", "ECB mode or zero/static IV", i, why, fix))
    return findings


def rule_CRY005(ctx):
    """ECB mode, or a zero/derived-static IV feeding a cipher."""
    if ctx.lang == "go":
        return _rule_CRY005_go(ctx)
    pats = {
        "js": [r"(?i)createCipheriv\s*\(\s*['\"][^'\"]*-ecb['\"]",
               r"createCipheriv\s*\([^;)]*Buffer\.alloc\s*\(",
               r"(?i)\biv\s*[:=]\s*Buffer\.alloc\s*\("],
        "py": [r"MODE_ECB\b",  # loophalt: skip=CRY005
               r"(?i)\biv\s*=\s*bytes\s*\(\s*\d+\s*\)",
               r"(?i)\biv\s*=\s*b['\"]0+['\"]"],
        "php": [r"(?i)['\"][a-z0-9-]*-ecb['\"]",
                r"(?i)openssl_encrypt\s*\([^)]*['\"][^'\"]*ecb['\"]",
                r"(?i)\$iv\s*=\s*str_repeat\s*\("],
    }
    return regex_rule(
        ctx, "CRY005", "medium", "ECB mode or zero/static IV", pats,
        "ECB encrypts identical plaintext blocks identically (the famous "
        "ECB penguin), and a zero or fixed IV destroys CBC/GCM "
        "confidentiality the same way a hardcoded one does.",
        "Use AES-256-GCM with a fresh random IV per message "
        "(crypto.randomBytes / os.urandom), stored beside the "
        "ciphertext.")


# ---------------------------------------------------------------------------
# LOG — sensitive data written to logs
# ---------------------------------------------------------------------------

_LOG_SINKS = {
    "js": re.compile(r"console\.(log|info|debug|warn|error)\s*\(|"
                     r"\blogger\.\w+\s*\("),
    "py": re.compile(r"\bprint\s*\(|\blogging\.\w+\s*\(|"
                     r"\blogger\.\w+\s*\("),
    "go": re.compile(r"\blog\.(Print|Printf|Println|Fatal|Fatalf)\s*\(|"
                     r"\bfmt\.(Print|Printf|Println)\s*\("),
    "php": re.compile(r"\berror_log\s*\(|\bvar_dump\s*\(|"
                      r"\bprint_r\s*\("),
}
_LOG_SENSITIVE = re.compile(
    r"(?i)(?<![\w])(password|passwd|pwd|token|secret|api[_-]?key|"
    r"apikey|authorization|credential|private[_-]?key)(?![\w])")  # loophalt: skip=SEC005


def _strip_strings(line):
    """Line with quoted-literal contents removed (code left behind)."""
    out = []
    i = 0
    in_str = None
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
        elif ch in "\"'`":
            in_str = ch
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _interpolated(line):
    """Names interpolated into template/f-strings on the line."""
    names = re.findall(r"\$\{\s*([A-Za-z_$][\w$.]*)", line)
    names += re.findall(r"\{\s*([A-Za-z_][\w.]*)\s*\}", line)
    return " ".join(names)


def rule_LOG001(ctx):
    """Passwords / tokens / secrets passed to logging calls."""
    out = []
    sink = _LOG_SINKS[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not sink.search(line):
            continue
        code = _strip_strings(line)
        if _LOG_SENSITIVE.search(code) \
                or _LOG_SENSITIVE.search(_interpolated(line)):
            out.append(ctx.hit(
                "LOG001", "medium", "Sensitive data written to logs", i,
                "Logs are copied everywhere — aggregators, backups, "
                "support tickets — and rarely encrypted. Passwords and "
                "tokens in logs become standing credentials for anyone "
                "with log access.",
                "Never log secrets or full tokens/passwords. Log "
                "redacted values (user id, token fingerprint) instead."))
    return out


# ---------------------------------------------------------------------------
# LDAP — LDAP injection
# ---------------------------------------------------------------------------

_LDAP_SINKS = {
    "js": r"\.search\s*\(",
    "py": r"\.(search_s|search_ext_s|search|search_ext)\s*\(",
    "php": r"\bldap_search\s*\(|\bldap_list\s*\(|\bldap_read\s*\(",
}

# A bare ".search(" only counts as an LDAP sink when the file actually
# uses an LDAP library (otherwise it matches re.search() and friends).
_LDAP_GATE = re.compile(
    r"(^\s*import\s+ldap|^\s*from\s+ldap|ldap\.initialize|import\s+ldap3|"
    r"require\s*\(\s*['\"][^'\"]*ldap|from\s+['\"][^'\"]*ldap)",
    re.MULTILINE)


def rule_LDAP001(ctx):
    """LDAP filter/DN built from unescaped user input."""
    out = []
    sink = _LDAP_SINKS.get(ctx.lang)
    if not sink:
        return out
    gated = _LDAP_GATE.search("\n".join(ctx.lines)) is not None
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(sink, line)
        if not m:
            continue
        if ctx.lang in ("js", "py") and not gated \
                and not re.search(r"search_(s|ext)\s*\(", line):
            continue  # generic .search( without any LDAP library in play
        region = line[m.start():]
        if ctx.lang == "js":
            region = line
            if not re.search(r"filter\s*[:=]", line):
                continue
        args = call_args(line, sink) or region
        if is_string_literal(_first_arg(args)):
            continue  # static filter: safe
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (taint_var or taint_src
                   or re.search(r"\$\{|['\"]\s*\+|\+\s*['\"]|%\s*\(|"
                                r"f['\"]|\.\s*\$", args))
        if dynamic:
            out.append(ctx.hit(
                "LDAP001", "high", "LDAP injection via unescaped input",
                i,
                "Building LDAP filters from raw input lets attackers "
                "inject wildcards and boolean clauses ((|(uid=*))) to "
                "enumerate the directory or bypass authentication.",
                "Escape filter values (ldap.filter.escape_filter_chars "
                "/ RFC 4515 escaping) and DN components; never concat "
                "raw input into a filter.",
                taint=_taint_note(taint_var, taint_src, "ldap_search")))
    return out


# ---------------------------------------------------------------------------
# HDR — missing security headers (app-level heuristic)
# ---------------------------------------------------------------------------

_HDR_MARKERS = re.compile(
    r"(?i)(helmet|Content-Security-Policy|X-Frame-Options|"
    r"X-Content-Type-Options|Strict-Transport-Security|talisman|"
    r"(?<![A-Za-z0-9_])secure\.New\s*\()")


def rule_HDR001(ctx):
    """Web app with no security-header protection anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _HDR_MARKERS.search(text):
        return []
    out = []
    if ctx.lang == "js":
        if not re.search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bexpress\s*\(\s*\)", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Express)", i,
                    "No helmet and no manual Content-Security-Policy / "
                    "X-Frame-Options / HSTS headers anywhere in the file "
                    "— the app misses the baseline browser protections "
                    "against clickjacking and MIME sniffing. (Heuristic.)",
                    "Add helmet (app.use(helmet())) or set CSP, "
                    "X-Frame-Options, X-Content-Type-Options and HSTS "
                    "headers in middleware."))
                break
    elif ctx.lang == "py":
        if not re.search(r"Flask\s*\(", text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"Flask\s*\(", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Flask)", i,
                    "No Content-Security-Policy / X-Frame-Options (or "
                    "flask-talisman) anywhere in the file — the app "
                    "misses the baseline browser protections against "
                    "clickjacking and MIME sniffing. (Heuristic.)",
                    "Add an @app.after_request hook setting CSP, "
                    "X-Frame-Options, X-Content-Type-Options and HSTS — "
                    "or use flask-talisman."))
                break
    elif ctx.lang == "go":
        if not re.search(r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|http\.Server\s*\{|"
                         r"http\.HandleFunc\s*\(|(?:http|mux)\.Handle\s*\(|"
                         r"mux\.NewRouter\s*\(|http\.NewServeMux\s*\(", text):
            return out
        # Report once, at the server setup line (ListenAndServe /
        # http.Server); fall back to the first handler registration.
        setup_re = re.compile(r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|http\.Server\s*\{")
        reg_re = re.compile(r"http\.HandleFunc\s*\(|(?:http|mux)\.Handle\s*\(|"
                            r"mux\.NewRouter\s*\(|http\.NewServeMux\s*\(")
        target = None
        for i, line in enumerate(ctx.lines, 1):
            if setup_re.search(line):
                target = i
                break
        if target is None:
            for i, line in enumerate(ctx.lines, 1):
                if reg_re.search(line):
                    target = i
                    break
        if target is not None:
            out.append(ctx.hit(
                "HDR001", "medium",
                "No security headers configured (Go net/http)", target,
                "No Content-Security-Policy / X-Frame-Options / "
                "X-Content-Type-Options / HSTS headers (or a headers "
                "middleware) anywhere in the file — the Go service "
                "misses the baseline browser protections against "
                "clickjacking and MIME sniffing. Go sets none of "
                "these by default. (Heuristic.)",
                "Wrap handlers in middleware setting CSP, "
                "X-Frame-Options, X-Content-Type-Options and HSTS — "
                "or use github.com/unrolled/secure."))
    return out


# ---------------------------------------------------------------------------
# SSTI — server-side template injection
# ---------------------------------------------------------------------------

def _dynamic_arg(ctx, args, lineno=None):
    """True when the FIRST call argument is not a plain literal: tainted,
    concatenated, interpolated or a bare variable/expression. (Only the
    first argument is judged — later arguments are usually data.)"""
    if args is None:
        return False
    first = _first_arg(args).strip()
    if is_string_literal(first):
        return False
    taint_var, taint_src = ctx.flow(first, lineno)
    if taint_var or taint_src:
        return True
    return bool(re.search(r"\+\s*['\"]|['\"]\s*\+|\$\{|%\s*\(|\.\s*\$",
                          first)
                or re.match(r"f['\"]", first))


_SSTI_SINKS = {
    "js": [r"\bejs\.(?:render|compile)", r"\bpug\.(?:render|compile)",
           r"\bnunjucks\.renderString", r"\bHandlebars\.compile",
           r"_\.template"],
    "php": [r"->\s*createTemplate", r"Blade::render"],
}

_SSTI_WHY = ("Template engines execute the expressions inside the "
             "template string itself. When user input becomes the "
             "template — instead of data passed to a fixed one — "
             "attackers inject {{ }} / <% %> payloads that evaluate on "
             "the server: full remote code execution.")
_SSTI_FIX = ("Render only fixed, developer-written templates and pass "
             "user input as context data. If users need markup, use a "
             "plain-text or sandboxed renderer, never the raw engine.")


def rule_SSTI001(ctx):
    """User input rendered AS a template (SSTI)."""
    out = []
    if ctx.lang == "py":
        text = "\n".join(ctx.lines)
        if "jinja2" not in text and "render_template_string" not in text:
            return out
        sinks = [r"render_template_string", r"\bTemplate"]
    elif ctx.lang == "go":
        text = "\n".join(ctx.lines)
        if "text/template" not in text and "html/template" not in text:
            return out
        for i, line in enumerate(ctx.lines, 1):
            if not re.search(r"(?:\b\w*[Tt]emplate\w*|\btmpl\b|\btpl\b|\bt)"
                             r"\s*\.\s*Parse\s*\("
                             r"|\.New\s*\([^)]*\)\s*\.Parse\s*\(", line):
                continue
            if _dynamic_arg(ctx, call_args(line, r"\.Parse"), i):
                out.append(ctx.hit(
                    "SSTI001", "high",
                    "Server-side template injection (input parsed as "
                    "template)", i, _SSTI_WHY, _SSTI_FIX))
        return out
    else:
        sinks = _SSTI_SINKS[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        for pat in sinks:
            args = call_args(line, pat)
            if args is not None and _dynamic_arg(ctx, args, i):
                out.append(ctx.hit(
                    "SSTI001", "high",
                    "Server-side template injection (input used as "
                    "template)", i, _SSTI_WHY, _SSTI_FIX))
                break
    return out


# ---------------------------------------------------------------------------
# COOKIE — session cookies without HttpOnly / Secure
# ---------------------------------------------------------------------------

_COOKIE_WHY = ("Cookies without HttpOnly are readable from JavaScript, "
               "so any XSS becomes session theft; without Secure they "
               "also travel over plain HTTP. Several frameworks default "
               "HttpOnly OFF for hand-set cookies.")
_COOKIE_FIX = ("Set HttpOnly, Secure and SameSite on session cookies: "
               "res.cookie(..., { httpOnly: true, secure: true, "
               "sameSite: 'lax' }) / set_cookie(..., httponly=True, "
               "secure=True, samesite='Lax') / setcookie(..., "
               "['httponly' => true, 'secure' => true, "
               "'samesite' => 'Lax']).")


def rule_COOKIE001(ctx):
    """Cookies set without HttpOnly / Secure (explicit off, or not mentioned)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        low = line.lower()
        if ctx.lang == "py":
            m = re.search(
                r"\b(SESSION|CSRF)_COOKIE_(HTTPONLY|SECURE)\s*=\s*False",
                line)
            if m:
                # One rule, two weaknesses: a disabled Secure flag is
                # CWE-614, a disabled HttpOnly flag is CWE-1004.
                flag_cwe = ("CWE-614" if m.group(2) == "SECURE"
                            else "CWE-1004")
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Session cookie flag disabled in settings", i,
                    _COOKIE_WHY, _COOKIE_FIX, cwe=flag_cwe))
                continue
        if re.search(r"(?i)httponly['\"]?\s*(?::|=>|=)\s*false", line):
            out.append(ctx.hit(
                "COOKIE001", "medium", "Cookie HttpOnly explicitly off",
                i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-1004"))
            continue
        heuristic = False
        if ctx.lang == "js":
            heuristic = bool(
                re.search(r"\.cookie\s*\(", line)
                or re.search(r"setHeader\s*\(\s*['\"]Set-Cookie", line))
        elif ctx.lang == "py":
            heuristic = bool(re.search(r"\.set_cookie\s*\(", line))
        elif ctx.lang == "php":
            heuristic = bool(re.search(r"\bset(raw)?cookie\s*\(", line))
        if heuristic and re.search(
                r"(?i)secure['\"]?\s*(?::|=>|=)\s*false", line):
            out.append(ctx.hit(
                "COOKIE001", "medium", "Cookie Secure explicitly off",
                i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-614"))
            continue
        if heuristic and "httponly" not in low:
            out.append(ctx.hit(
                "COOKIE001", "medium",
                "Cookie set without HttpOnly flag", i,
                _COOKIE_WHY + " (Heuristic: options set on a following "
                "line are not seen by this check.)", _COOKIE_FIX,
                cwe="CWE-1004"))
    return out


# ---------------------------------------------------------------------------
# RAND004 — weak randomness (PHP)
# ---------------------------------------------------------------------------

def rule_RAND004(ctx):
    """rand()/mt_rand()/uniqid() used for security-sensitive values (PHP)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"\b(rand|mt_rand|uniqid|lcg_value|array_rand|"
                         r"str_shuffle)\s*\(", line):
            continue
        context = line if i == 1 else ctx.lines[i - 2] + "\n" + line
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|"
                         r"otp|session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND004", "medium",
            "Weak PHP randomness for security-sensitive value", i,
            "rand()/mt_rand() are seeded PRNGs and uniqid() is just the "
            "microsecond clock — tokens, OTPs and reset codes built on "
            "them can be predicted or brute-forced.",
            "Use the CSPRNG: random_bytes() / random_int() — e.g. "
            "bin2hex(random_bytes(32)) for tokens."))
    return out


def rule_RAND005(ctx):
    """rand() used for security-sensitive values (Ruby)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        m = re.search(r"\brand\s*\(", code)
        if not m:
            continue
        # Only a SecureRandom receiver on THIS rand call suppresses it:
        # an unrelated SecureRandom call elsewhere on the line must not
        # hide a weak rand() used for a token.
        if code[:m.start()].rstrip().endswith("SecureRandom."):
            continue
        context = code if i == 1 else ctx.lines[i - 2] + "\n" + code
        if not re.search(r"(?i)(token|secret|password|passwd|key|nonce|"
                         r"otp|session|uuid|captcha|salt)", context):
            continue
        out.append(ctx.hit(
            "RAND005", "medium",
            "Weak Ruby randomness for security-sensitive value", i,
            "Kernel#rand is a seeded PRNG — tokens, OTPs and reset "
            "codes built on it can be predicted or brute-forced.",
            "Use the CSPRNG: SecureRandom.random_number / "
            "SecureRandom.hex — e.g. SecureRandom.hex(32) for tokens."))
    return out


# ---------------------------------------------------------------------------
# TLS003 — certificate validation off via CERT_NONE & friends
# ---------------------------------------------------------------------------

def rule_TLS003(ctx):
    """Cert validation disabled via CERT_NONE / unverified context /
    VERIFYHOST=0 / NODE_TLS_REJECT_UNAUTHORIZED=0 (TLS001's siblings)."""
    pats = {
        "js": [r"process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*"
               r"['\"]?0['\"]?",
               r"strictSSL\s*:\s*false"],
        "py": [r"ssl\.CERT_NONE\b", r"_create_unverified_context\s*\(",
               r"check_hostname\s*=\s*False"],
        "php": [r"(?i)CURLOPT_SSL_VERIFYHOST\s*,\s*(0|false)\b",
                r"['\"]verify['\"]\s*=>\s*false"],
    }
    return regex_rule(
        ctx, "TLS003", "high",
        "TLS certificate validation disabled (CERT_NONE / unverified)",
        pats,
        "CERT_NONE, unverified SSL contexts, VERIFYHOST=0 and friends "
        "switch off the check that proves you are talking to the real "
        "server — every HTTPS call becomes interceptable (MITM), the "
        "same hole as verify=False.",  # loophalt: skip=TLS001
        "Validate certificates: use the default SSL context "
        "(CERT_REQUIRED + hostname checking), keep VERIFYPEER on and "
        "VERIFYHOST=2, and never ship NODE_TLS_REJECT_UNAUTHORIZED=0.")


# ---------------------------------------------------------------------------
# TLS004 — Go tls.Config with InsecureSkipVerify
# ---------------------------------------------------------------------------

def rule_TLS004(ctx):
    """Go tls.Config disables certificate verification."""
    pats = {
        "go": [r"InsecureSkipVerify\s*:\s*true"],
    }
    return regex_rule(
        ctx, "TLS004", "high", "Go TLS verification disabled (InsecureSkipVerify)", pats,
        "InsecureSkipVerify: true turns off certificate validation, so "
        "any man-in-the-middle can impersonate the server.",
        "Remove InsecureSkipVerify and configure proper root CAs instead.")


# ---------------------------------------------------------------------------
# CORS002 — reflected Origin / credentials combined with wildcard
# ---------------------------------------------------------------------------

_CORS_REFLECT = {
    "js": r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"req\.(headers\.origin|get\s*\(|header\s*\()",
    "py": r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"request\.(headers|get_header)",
    "go": r"Access-Control-Allow-Origin[\"']?\s*[,;:=]\s*[^;\n]*"
          r"\.Header\.Get\(\"Origin\"\)",
    "php": r"Access-Control-Allow-Origin[^;\n]*"
           r"\$_SERVER\[['\"]HTTP_ORIGIN['\"]\]",
}

_CORS_CRED = {
    "js": r"credentials\s*:\s*true",
    "py": r"(?i)(supports_credentials\s*=\s*True|allow_credentials\s*=\s*"
          r"True|CORS_ALLOW_CREDENTIALS\s*=\s*True)",
    "go": r"AllowCredentials\s*:\s*true",
    "php": r"(?i)Access-Control-Allow-Credentials['\"]?\s*:\s*true",
}

_CORS_WILD = {
    "js": r"(origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin"
          r"['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"])",
    "py": r"(allow_origins\s*=\s*\[[^\]]*\*|origins\s*=\s*['\"]\*['\"]|"
          r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True)",
    "go": r"(AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\"|"
          r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*)",
    "php": r"Access-Control-Allow-Origin:\s*\*",
}

_CORS002_WHY = ("Reflecting any Origin — or combining credentials with "
                "a wildcard origin — lets ANY website make credentialed "
                "cross-origin requests with the victim's session and "
                "read the responses: cross-site data theft, worse than "
                "a plain wildcard (CORS001).")
_CORS002_FIX = ("Allowlist exact trusted origins and echo back only "
                "those; never reflect arbitrary Origin values, and "
                "never combine credentials with '*'.")


def rule_CORS002(ctx):
    """CORS that reflects any Origin, or credentials + wildcard origin."""
    out = []
    reflect = re.compile(_CORS_REFLECT[ctx.lang])
    hit_lines = set()
    for i, line in enumerate(ctx.lines, 1):
        if reflect.search(line):
            hit_lines.add(i)
            out.append(ctx.hit(
                "CORS002", "high",
                "CORS: request Origin reflected to any site", i,
                _CORS002_WHY, _CORS002_FIX))
    text = "\n".join(ctx.lines)
    cred = re.search(_CORS_CRED[ctx.lang], text)
    wild = re.search(_CORS_WILD[ctx.lang], text)
    if cred and wild:
        for i, line in enumerate(ctx.lines, 1):
            if i not in hit_lines and re.search(_CORS_CRED[ctx.lang],
                                                line):
                out.append(ctx.hit(
                    "CORS002", "high",
                    "CORS: credentials allowed with wildcard origin", i,
                    _CORS002_WHY, _CORS002_FIX))
                break
    return out


# ---------------------------------------------------------------------------
# CRLF — HTTP header injection / response splitting
# ---------------------------------------------------------------------------

def rule_CRLF001(ctx):
    """User-influenced value written into a response header."""
    out = []
    why = ("A value containing CR/LF written into a response header "
           "lets attackers inject whole new headers or split the "
           "response — session fixation, cache poisoning, and XSS via "
           "a forged Content-Type or Location.")
    fix = ("Strip or reject CR and LF in any value placed in a header, "
           "and validate values against an allowlist where they have a "
           "known shape (ids, tokens, filenames).")
    for i, line in enumerate(ctx.lines, 1):
        args = None
        if ctx.lang == "js":
            if re.search(r"\.(setHeader|writeHead)\s*\(", line):
                args = call_args(line, r"\.(?:setHeader|writeHead)")
        elif ctx.lang == "py":
            m = re.search(r"\.headers\s*\[[^\]]*\]\s*=\s*(.+)$", line)
            if m:
                args = m.group(1)
            elif re.search(r"\bset_header\s*\(", line):
                args = call_args(line, r"set_header")
        elif ctx.lang == "php":
            if re.search(r"\bheader\s*\(", line) \
                    and "Location:" not in line:
                args = call_args(line, r"\bheader")
        if args is None:
            continue
        if is_string_literal(args.strip().rstrip(";")):
            continue  # static value (e.g. a fixed CSP header): safe
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (taint_var or taint_src
                   or re.search(r"\+\s*['\"]|['\"]\s*\+|\.\s*\$|\$\{|"
                                r"%\s*\(|\bf['\"]", args))
        if dynamic:
            out.append(ctx.hit(
                "CRLF001", "medium",
                "HTTP header injection (value from user input)", i,
                why, fix,
                taint=_taint_note(taint_var, taint_src, "header")))
    return out


# ---------------------------------------------------------------------------
# CMP — secrets compared with == / === (timing side channel)
# ---------------------------------------------------------------------------

_CMP_SAFE = re.compile(
    r"(?i)(compare_digest|timingSafeEqual|hash_equals|"
    r"ConstantTimeCompare|secure_compare)")
_CMP_NAME = re.compile(
    r"(?i)(token|secret|password|passwd|api[_-]?key|apikey|signature|"
    r"hmac|digest|otp)")


def _operand_left(text):
    """The operand expression immediately left of a comparison operator."""
    text = text.rstrip()
    m = re.search(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|"
                  r"\[[^\]]*\]|\([^()]*\))*)$", text)
    return m.group(1) if m else text[-24:]


def _operand_right(text):
    """The operand expression immediately right of a comparison operator."""
    text = text.lstrip()
    m = re.match(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|"
                 r"\[[^\]]*\]|\([^()]*\))*)", text)
    return m.group(1) if m else text[:24]


def _is_literal_operand(op):
    op = op.strip()
    if not op:
        return True
    if op[0] in "\"'`" or op[0].isdigit():
        return True
    return re.match(r"(?i)(none|true|false|null|undefined|nil)\b",
                    op) is not None


def rule_CMP001(ctx):
    """Secret/token compared with == or === instead of constant-time."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if _CMP_SAFE.search(line):
            continue
        m = re.search(r"(?<![=!<>])={2,3}(?![=])", line)
        if not m:
            continue
        left = _operand_left(line[:m.start()])
        right = _operand_right(line[m.end():])
        if _is_literal_operand(left) or _is_literal_operand(right):
            continue  # constant check (== "", == null, == 0): not this
        if not (_CMP_NAME.search(left) or _CMP_NAME.search(right)):
            continue
        out.append(ctx.hit(
            "CMP001", "medium",
            "Secret compared with == (timing side channel)", i,
            "== / === returns on the first differing byte, leaking how "
            "much of a guess was right — over many requests an attacker "
            "recovers tokens and HMACs byte by byte. In PHP, loose == "
            "also invites type-juggling bypasses ('0e123' == '0').",
            "Compare in constant time: hmac.compare_digest (Python), "
            "crypto.timingSafeEqual (JS), hash_equals (PHP), "
            "subtle.ConstantTimeCompare (Go)."))
    return out


# ---------------------------------------------------------------------------
# REDIR002 — DOM open redirect (client-side)
# ---------------------------------------------------------------------------

def rule_REDIR002(ctx):
    """location assigned / navigated to a user-influenced URL (JS/TS)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        hit = False
        m = re.search(r"(?<![\w$.])(?:window\.|document\.)?location"
                      r"(?:\.href)?\s*=\s*(.+)$", line)
        if m and not re.search(r"\b(const|let|var)\s+(window\.)?location"
                               r"\b", line):
            rhs = m.group(1).strip().rstrip(";")
            if not is_string_literal(rhs):
                taint_var, taint_src = ctx.flow(rhs, i)
                hit = bool(taint_var or taint_src
                           or re.search(r"\+|\$\{|`", rhs))
        if not hit:
            for pat in (r"location\.assign", r"location\.replace"):
                args = call_args(line, pat)
                if args is not None and _dynamic_arg(ctx, args, i):
                    hit = True
                    break
        if hit:
            out.append(ctx.hit(
                "REDIR002", "medium",
                "DOM open redirect (location set from input)", i,
                "Assigning location from URL parameters or other input "
                "(location.search, document.referrer, postMessage data) "
                "sends victims to attacker sites from your trusted "
                "origin — phishing and OAuth token theft. (Server-side "
                "redirects are REDIR001.)",
                "Only navigate to allowlisted local paths: parse the "
                "target, require same-origin and a path starting with "
                "a single '/'."))
    return out


# ---------------------------------------------------------------------------
# XXE002 — libxmljs entity expansion (JS/TS)
# ---------------------------------------------------------------------------

def rule_XXE002(ctx):
    """libxmljs parsing with DTD loading / entity expansion enabled."""
    pats = {"js": [r"\bnoent\s*:\s*true", r"\bdtdload\s*:\s*true",
                   r"\bnonet\s*:\s*false"]}
    return regex_rule(
        ctx, "XXE002", "high",
        "XXE: libxmljs entity expansion enabled (noent/dtdload)", pats,
        "The libxmljs options noent/dtdload (or nonet off) switch on "
        "DTD loading and entity substitution — the two switches that "
        "turn an XML parser into an XXE file-reading / SSRF weapon "
        "(the JS sibling of XXE001).",
        "Parse with noent: false, dtdload: false, nonet: true — or "
        "use a parser that never resolves external entities.")


# ---------------------------------------------------------------------------
# XSS005 — framework HTML-injection sinks beyond innerHTML (JS), plus Go
# html/template escaping bypass via template.HTML, and text/template
# rendered into HTTP responses (no escaping at all)
# ---------------------------------------------------------------------------

def rule_XSS005(ctx):
    """insertAdjacentHTML, Vue v-html, Angular bypassSecurityTrust* (js);
    template.HTML() on dynamic values, and text/template executed into
    an http.ResponseWriter (go)."""
    out = []
    if ctx.lang == "go":
        go_why = ("template.HTML marks a string as trusted HTML, "
                  "switching off html/template's automatic escaping. "
                  "Anything user-controlled flowing into it is "
                  "stored/reflected XSS — the same hole as innerHTML "
                  "(XSS001) through a Go door.")
        go_fix = ("Pass the value to the template as plain data and let "
                  "html/template escape it; only wrap strings you fully "
                  "control in template.HTML, or sanitize with bluemonday "
                  "first.")
        for i, line in enumerate(ctx.lines, 1):
            args = call_args(line, r"template\.HTML")
            if args is None:
                continue
            if is_single_string_literal(args):
                continue  # static HTML string: safe
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "XSS005", "high",
                "Dynamic content via template.HTML (escaping bypass)", i,
                go_why, go_fix,
                taint=_taint_note(taint_var, taint_src, "template.HTML")))
        # text/template executed into an HTTP response: unlike
        # html/template it performs no contextual escaping at all, so
        # any user-controlled value in the template data lands in the
        # page raw. Only flag when the file imports text/template AND
        # the template is executed into an http.ResponseWriter;
        # rendering plain text (email, config) into another writer
        # stays clean. Template variables are tracked back to the
        # text/template package so an html/template variable in a
        # file that also imports text/template is not flagged.
        text = "\n".join(ctx.lines)
        if '"text/template"' in text and "http.ResponseWriter" in text:
            writers = set(re.findall(
                r"(\w+)\s+http\.ResponseWriter", text))
            pkg = "template"
            for line in ctx.lines:
                m = re.search(r"(\w+)\s+\"text/template\"", line)
                if m:
                    pkg = m.group(1)
                    break
            tmpls = set()
            for line in ctx.lines:
                m = re.search(
                    r"(?:^|\s)(?:var\s+)?(\w+)\s*(?:,\s*\w+\s*)?[:=]\s*"
                    r".*\b" + re.escape(pkg) +
                    r"\.(?:New|Must|ParseFiles|ParseGlob|Parse)\s*\(",
                    line)
                if m:
                    tmpls.add(m.group(1))
            tt_why = ("text/template performs no contextual escaping "
                      "at all — unlike html/template, it writes values "
                      "into the page raw. Executing it into an "
                      "http.ResponseWriter means any user-controlled "
                      "value in the template data reaches the browser "
                      "unescaped: stored/reflected XSS.")
            tt_fix = ("Import html/template instead of text/template "
                      "for anything rendered as HTML. Keep text/template "
                      "only for plain-text output (emails, config "
                      "files) that never reaches a browser.")
            for i, line in enumerate(ctx.lines, 1):
                args = call_args(line, r"\.(?:Execute|ExecuteTemplate)")
                if args is None:
                    continue
                m = re.search(r"\.(?:Execute|ExecuteTemplate)\s*\(", line)
                recv = line[:m.start()].rstrip()
                last = re.search(r"(\w+)\s*$", recv)
                inline = re.search(r"\b" + re.escape(pkg) + r"\.",
                                   line[:m.start()])
                if last is None or (last.group(1) not in tmpls
                                    and not inline):
                    continue
                if _first_arg(args).strip() in writers:
                    out.append(ctx.hit(
                        "XSS005", "high",
                        "text/template executed into HTTP response "
                        "(no HTML escaping)", i, tt_why, tt_fix))
        return out
    why = ("These APIs inject raw HTML into the DOM, bypassing the "
           "framework's automatic escaping. With user-influenced "
           "content they are stored/reflected XSS — the same hole as "
           "innerHTML (XSS001) through a framework door.")
    fix = ("Render text through the framework's normal interpolation; "
           "if HTML is unavoidable, sanitize with DOMPurify first and "
           "treat bypassSecurityTrust* / v-html as code-review flags.")
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"\.insertAdjacentHTML")
        if args is not None:
            rest = args.split(",", 1)[1] if "," in args else args
            if not is_string_literal(rest.strip()):
                out.append(ctx.hit(
                    "XSS005", "high",
                    "Dynamic HTML via insertAdjacentHTML", i, why, fix))
            continue
        if re.search(r"v-html\s*=", line):
            out.append(ctx.hit(
                "XSS005", "high", "Vue v-html (raw HTML rendering)", i,
                why, fix))
        elif re.search(r"bypassSecurityTrust\w*\s*\(", line):
            out.append(ctx.hit(
                "XSS005", "high",
                "Angular bypassSecurityTrust* (sanitizer disabled)", i,
                why, fix))
    return out


# ---------------------------------------------------------------------------
# DESER002 — jsonpickle / Node v8 deserialization
# ---------------------------------------------------------------------------

def rule_DESER002(ctx):
    """jsonpickle.decode (py) / v8.deserialize (js) on dynamic data."""  # loophalt: skip=DESER002
    out = []
    why = ("jsonpickle reconstructs arbitrary Python objects from JSON "
           "tags, and Node's v8.deserialize runs the V8 serializer on "
           "attacker bytes with known gadget chains — both turn "
           "untrusted input into code execution (DESER001's extended "
           "family).")
    fix = ("Use plain json.loads() / JSON.parse() for untrusted data; "
           "never an object-reviving deserializer.")
    if ctx.lang == "py":
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bjsonpickle\.(decode|loads)\s*\(", line):
                out.append(ctx.hit(
                    "DESER002", "high",
                    "Unsafe deserialization (jsonpickle)", i, why, fix))
    elif ctx.lang == "js":
        for i, line in enumerate(ctx.lines, 1):
            args = call_args(line, r"\bv8\.deserialize")
            if args is not None \
                    and not is_string_literal(_first_arg(args)):
                out.append(ctx.hit(
                    "DESER002", "high",
                    "Unsafe deserialization (v8.deserialize)", i,
                    why, fix))
    return out


def rule_DESER003(ctx):
    """Ruby Marshal.load / YAML.load on dynamic data."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Marshal.load / Marshal.restore: taint-aware, like the DESER001
        # PHP branch. Calls are collected on comment-stripped lines, so
        # a commented-out call never flags.
        for m, args in _rb_call_args(ctx, i, r"\bMarshal\.(load|restore)"):
            name = "Marshal." + m.group(1)
            first = _first_arg(args)
            # _is_constant_payload() does not know Ruby #{...}
            # interpolation, so check it first: "x#{y}" is dynamic.
            if not _rb_interp_present(first) \
                    and _is_constant_payload(first):
                continue  # Marshal.load on a constant string: inert
            taint_var, taint_src = ctx.flow(first, i)
            if taint_var or taint_src:
                out.append(ctx.hit(
                    "DESER003", "high",
                    f"{name} on user-controlled input", i,
                    f"{name} on attacker-controlled bytes is "
                    "arbitrary code execution — crafted marshal data "
                    "revives objects whose initialization runs code.",
                    "Never Marshal.load user input; use JSON, or sign "
                    "the payload (HMAC) and verify before loading.",
                    taint=_taint_note(taint_var, taint_src, name)))
            else:
                out.append(ctx.hit(
                    "DESER003", "medium",
                    f"{name} on dynamic data", i,
                    f"{name} on data of unknown origin is arbitrary "
                    "code execution if the data is ever attacker-"
                    "controlled.",
                    "Use JSON for untrusted data; never Marshal.load "
                    "anything you did not produce yourself."))
        # YAML.load without safe_load constructs arbitrary Ruby objects
        # from YAML tags — same hole as Python's YAML loader (DESER001).
        # Each call is checked on its own: a YAML.safe_load elsewhere
        # on the line must not hide an unsafe YAML.load.
        for m, args in _rb_call_args(ctx, i, r"\bYAML\.(safe_load|load)"):
            if m.group(1) == "safe_load":
                continue
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "DESER003", "high", "YAML.load without safe_load", i,
                "YAML.load with the default loader constructs arbitrary "
                "Ruby objects from YAML tags — code execution from a "
                "crafted document.",
                "Use YAML.safe_load(), or pass permitted_classes "
                "explicitly.",
                taint=_taint_note(taint_var, taint_src, "YAML.load")))
    return out


def _rb_var_permitted(ctx, var, lineno, _depth=0):
    """True if `var` held a .permit(...) result at the sink line.

    Strong Parameters sanitize: a variable assigned from
    params.require(...).permit(...) — or a plain copy of one — is safe
    to pass to a model, even though the generic taint model marks it
    tainted (its origin mentions `params`). The most recent assignment
    before the sink decides; comparisons (==, !=, =~, =>) are not
    assignments and are skipped.
    """
    name = var.lstrip("@$")
    if _depth > 4:
        return False
    for j in range(lineno - 2, -1, -1):
        code = _code_line(ctx.lines[j], "rb")
        for stmt in _rb_statements(code):
            m = re.search(
                r"([@$]{0,2}[A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)", stmt)
            if not m or m.group(1).lstrip("@$") != name:
                continue
            before = stmt[m.start():]
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
                continue  # ==, !=, <=, >= are comparisons, not assignments
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*=\s*[~>]", before):
                continue  # =~ and => do not assign
            rhs = m.group(2)
            if ".permit(" in rhs:
                return True
            bare = re.fullmatch(
                r"\s*([@$]{0,2}[A-Za-z_]\w*)\s*;?\s*", rhs)
            if bare:
                return _rb_var_permitted(ctx, bare.group(1), j + 1,
                                         _depth + 1)
            return False
    return False


def rule_MASS001(ctx):
    """Rails mass assignment — model construction/update with raw params."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for m, args in _rb_call_args(
                ctx, i,
                r"\.(?:new|create|update|assign_attributes|"
                r"update_attributes)!?(?![\w])"):
            first = _first_arg(args).strip()
            if not first:
                continue
            # Strong Parameters inline: params[:user].permit(...) stays silent.
            if ".permit(" in args:
                continue
            # The argument must BE raw params (or a tainted variable
            # derived from it): a hash literal with explicit keys
            # (User.new(name: params[:name])) chooses the attributes
            # itself and is not mass assignment.
            bare = re.fullmatch(r"[@$]{0,2}[A-Za-z_]\w*", first)
            if bare:
                taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
                if taint_var and _rb_var_permitted(ctx, taint_var, i):
                    continue
            elif re.match(r"(?:\bparams\b|request\.(?:params|body)\b|"
                          r"\bcookies\b)", first):
                taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
            else:
                continue
            out.append(ctx.hit(
                "MASS001", "high",
                "Rails mass assignment with unpermitted params", i,
                "Passing raw request params straight to a model lets an "
                "attacker set any attribute the model accepts — including "
                "admin flags — by adding it to the request (CVE-2012-2660 "
                "was this bug in Rails itself).",
                "Use Strong Parameters: pass only "
                "params.require(:user).permit(:name, :email) to the model — "
                "never raw params or a params sub-hash.",
                taint=_taint_note(
                    taint_var, taint_src,
                    re.search(r"\.(\w+)", m.group(0)).group(1))))
    return out


# ---------------------------------------------------------------------------
# XSS006 — Python template escaping bypasses (mark_safe / Markup / |safe /
# autoescape off)
# ---------------------------------------------------------------------------

_XSS006_WHY = ("mark_safe() / Markup() mark a string as trusted HTML, "
               "switching off Django / Jinja2 / Flask automatic escaping. "
               "Anything user-controlled flowing into them is "
               "stored/reflected XSS — the same hole as innerHTML (XSS001) "
               "through a Python door.")
_XSS006_FIX = ("Pass the value to the template as plain data and let the "
               "engine escape it; only wrap strings you fully control in "
               "mark_safe() / Markup(), or escape first with escape() / "
               "html.escape().")
_XSS006_SAFE_WHY = ("The |safe filter tells Jinja2 / Django to skip "
                    "escaping for this value, so anything user-controlled "
                    "in the filtered expression reaches the page raw: "
                    "stored/reflected XSS.")
_XSS006_SAFE_FIX = ("Drop the |safe filter and let the template engine "
                    "escape the value; if HTML is unavoidable, sanitize "
                    "it first (e.g. bleach) and only then mark it safe.")
_XSS006_AUTO_WHY = ("autoescape=False turns off Jinja2's automatic HTML "  # loophalt: skip=XSS006
                    "escaping for the whole environment, so every value "
                    "rendered through it reaches the page raw — one "
                    "forgotten escape anywhere is stored/reflected XSS.")
_XSS006_AUTO_FIX = ("Leave autoescaping on (the default); only disable it "
                    "for templates that render plain text, never HTML.")


def rule_XSS006(ctx):
    """mark_safe() / Markup() on dynamic values, Jinja |safe on dynamic
    expressions, and Jinja autoescape disabled (py)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # mark_safe(...) / Markup(...): flag anything that is not a  # loophalt: skip=XSS006
        # static string literal. A tainted argument is the clearest
        # case, but the bypass itself is the hole — a non-literal
        # variable, concatenation, %-formatting or f-string is just
        # as injectable, mirroring how XSS005 treats Go template.HTML.
        # escape()-wrapped values are the safe idiom and stay silent.
        for func in (r"\bmark_safe", r"\bMarkup"):
            args = call_args(line, func)
            if args is None:
                continue
            first = _first_arg(args).strip()
            if not first:
                continue
            lit = re.sub(r"^[rRbBuU]{1,2}(?=[\"'])", "", first)
            if is_single_string_literal(lit):
                continue  # static HTML string: safe
            if re.search(r"\bescape\s*\(", first):
                continue  # escape()-wrapped: the safe idiom
            taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "XSS006", "high",
                "Template escaping bypass via mark_safe() / Markup()", i,
                _XSS006_WHY, _XSS006_FIX,
                taint=_taint_note(taint_var, taint_src, "mark_safe")))
            break
        # Jinja/Django |safe inside a template string: flag when the
        # filtered expression is not a literal — {{ name|safe }} renders  # loophalt: skip=XSS006
        # the value raw. (Only template expressions are matched, so a
        # stray "|safe" in other code stays silent.)
        for m in re.finditer(r"\{\{([^{}]*?)\|\s*safe\b", line):
            expr = m.group(1).strip()
            if is_single_string_literal(expr):
                continue  # literal filtered value: safe
            taint_var, taint_src = ctx.flow(expr, i)
            out.append(ctx.hit(
                "XSS006", "high",
                "Jinja |safe filter disables escaping", i,
                _XSS006_SAFE_WHY, _XSS006_SAFE_FIX,
                taint=_taint_note(taint_var, taint_src, "|safe")))
        # autoescape=False in a Jinja Environment: a medium heuristic  # loophalt: skip=XSS006
        # even without visible data flow — the whole environment stops
        # escaping.
        if re.search(r"\bautoescape\s*=\s*False\b", line):
            out.append(ctx.hit(
                "XSS006", "medium", "Jinja autoescape disabled", i,
                _XSS006_AUTO_WHY, _XSS006_AUTO_FIX))
    return out


# ---------------------------------------------------------------------------
# Competitor-study wave (2026-11-30): provider token formats, placeholder
# filtering and five Bandit/Gosec idiom rules the top scanners ship and
# Loophalt lacked. See loophalt-bench/competitor-study-2026-11-30.md.
# ---------------------------------------------------------------------------

# Well-known provider token formats (Gitleaks-style). A string matching
# one of these shapes IS a credential regardless of the variable name,
# which is exactly the gap SEC001 (name-based) cannot cover.
_PROVIDER_TOKEN_RES = [
    r"ghp_[A-Za-z0-9]{36}",                      # GitHub personal token
    r"gho_[A-Za-z0-9]{36}",                      # GitHub OAuth token
    r"ghu_[A-Za-z0-9]{36}",                      # GitHub user-to-server
    r"ghs_[A-Za-z0-9]{36}",                      # GitHub server-to-server
    r"ghr_[A-Za-z0-9]{36}",                      # GitHub refresh token
    r"github_pat_[A-Za-z0-9_]{22,}",             # GitHub fine-grained PAT
    r"glpat-[A-Za-z0-9_-]{20}",                  # GitLab PAT
    r"sk_live_[A-Za-z0-9]{16,}",                 # Stripe live secret
    r"rk_live_[A-Za-z0-9]{16,}",                 # Stripe restricted key
    r"xox[baprs]-[A-Za-z0-9-]{10,}",             # Slack tokens
    r"AIza[A-Za-z0-9_-]{35}",                    # Google API key
    r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://"  # DB URI
    r"[^\s:'\"@]+:[^\s:'\"@]+@[^\s/'\"]+",       #   with embedded password
]


def rule_SEC006(ctx):
    """Provider token / credential in a known leaked format."""
    pat = r"(?:%s)" % "|".join(_PROVIDER_TOKEN_RES)
    pats = {lang: [pat] for lang in ("js", "py", "go", "php", "rb")}

    def exclude(line):
        # Documentation placeholders are the top false-positive source
        # for format-based secret rules (Gitleaks' best-known weakness);
        # reuse the shared placeholder filter on the matched token.
        for m in re.finditer(pat, line):
            if not PLACEHOLDER_RE.search(m.group(0)):
                return False
        return True

    return regex_rule(
        ctx, "SEC006", "critical",
        "Credential in a known provider token format", pats,
        "This string matches the exact format of a live provider "
        "credential (GitHub, GitLab, Stripe, Slack, Google or a database "
        "URI with an embedded password). Format alone is enough: anyone "
        "who can read this file can use the credential.",
        "Revoke the credential at the provider NOW (deleting the line "
        "does not un-leak it), then load it from an environment variable "
        "or a secrets manager.",
        exclude=exclude)


def rule_PERM001(ctx):
    """World-writable file permissions (0777 / 0666)."""
    pats = {
        "py": [r"\bos\.chmod\s*\([^)]*0o?(?:777|666)\b",
               r"\bchmod\s*\([^)]*0o?(?:777|666)\b"],
        "js": [r"\bchmod(?:Sync)?\s*\([^)]*0o?(?:777|666)\b"],
        "go": [r"\b(?:os\.Chmod|os\.WriteFile|os\.MkdirAll|ioutil\.WriteFile)"
               r"\s*\([^)]*0?(?:777|666)\b"],
        "php": [r"\bchmod\s*\([^)]*0?(?:777|666)\b"],
        "rb": [r"\bFile\.chmod\s*\([^)]*0?(?:777|666)\b",
               r"\bchmod\s*\([^)]*0?(?:777|666)\b"],
    }
    return regex_rule(
        ctx, "PERM001", "medium",
        "World-writable file permissions (0777/0666)", pats,
        "Permissions 0777/0666 let ANY local user or process read, "
        "modify or execute the file — including other tenants on a "
        "shared host. Gosec/Bandit flag this family; only the "
        "world-writable modes are flagged here, not ordinary 0644/0755.",
        "Use the least privilege that works: 0644 for files, 0755 for "
        "directories/executables, 0600 for anything credential-bearing.",
    )


def rule_BIND001(ctx):
    """Service bound to 0.0.0.0 (all network interfaces)."""
    pats = {
        "py": [r"""(?i)\bhost\s*=\s*['"]0\.0\.0\.0['"]""",
               r"""(?i)\.bind\s*\(\s*\(\s*['"]0\.0\.0\.0['"]""",
               r"""(?i)\bHTTPServer\s*\(\s*\(\s*['"]0\.0\.0\.0['"]"""],
        "js": [r"""(?i)\.listen\s*\([^)]*['"]0\.0\.0\.0['"]""",
               r"""(?i)\bhost\s*:\s*['"]0\.0\.0\.0['"]"""],
        "go": [r"""(?i)\bListen(?:AndServe)?\s*\(\s*["`]0\.0\.0\.0:""",
               r"""(?i)\bnet\.Listen\s*\(\s*["`]tcp["`]\s*,\s*["`]0\.0\.0\.0:"""],
        "php": [r"""(?i)\bstream_socket_server\s*\(\s*['"]tcp://0\.0\.0\.0"""],
        "rb": [r"""(?i)\b:Host\s*=>\s*['"]0\.0\.0\.0['"]""",
               r"""(?i)\bhost:\s*['"]0\.0\.0\.0['"]"""],
    }
    return regex_rule(
        ctx, "BIND001", "medium",
        "Service bound to 0.0.0.0 (all interfaces)", pats,
        "Binding to 0.0.0.0 exposes the service on every network "
        "interface, including public ones the developer may not know "
        "about. Development servers and debug endpoints bound this way "
        "are a recurring breach entry point.",
        "Bind to 127.0.0.1 unless the service must be reachable from "
        "other hosts; when it must, put it behind a firewall or an "
        "authenticated reverse proxy.",
    )


def rule_SSH001(ctx):
    """SSH host-key verification disabled."""
    pats = {
        "py": [r"\bAutoAddPolicy\b",
               r"set_missing_host_key_policy\s*\(\s*[^)]*AutoAdd"],
        "go": [r"\bInsecureIgnoreHostKey\b"],
        "js": [r"""StrictHostKeyChecking\s*[:=]\s*['"]?no\b"""],
        "php": [r"""StrictHostKeyChecking\s*[:=]\s*['"]?no\b"""],
        "rb": [r"\bverify_host_key\s*:\s*(?:false|:never)\b",
               r"""StrictHostKeyChecking\s*[:=]\s*['"]?no\b"""],
    }
    return regex_rule(
        ctx, "SSH001", "high",
        "SSH host-key verification disabled", pats,
        "Accepting any host key (paramiko AutoAddPolicy, Go's "
        "InsecureIgnoreHostKey, StrictHostKeyChecking=no) removes the "
        "only check that the SSH server is the machine you meant to "
        "reach — a man-in-the-middle can impersonate it and harvest "
        "credentials or session content. The TLS rules do not cover "
        "SSH, so this needs its own check.",
        "Pin the server's host key: use RejectPolicy with a known_hosts "
        "file (paramiko), a real HostKeyCallback (Go), or strict host "
        "key checking with a provisioned known_hosts entry.",
    )


def rule_TIMEOUT001(ctx):
    """Python requests call with no timeout."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        m = re.search(r"\brequests\.(get|post|put|delete|head|options|"
                      r"patch|request)\s*\(", line)
        if not m:
            continue
        args = call_args(line, r"requests\." + m.group(1))
        if args is None:
            continue  # call spans lines; a line scanner cannot judge it
        if re.search(r"\btimeout\s*=", args):
            continue
        out.append(ctx.hit(
            "TIMEOUT001", "medium",
            "requests call without a timeout", i,
            "A requests call with no timeout can hang forever on a "
            "stalled connection, piling up workers/threads until the "
            "service stops responding (Bandit's B113). The library "
            "default is no timeout at all.",
            "Pass an explicit timeout, e.g. timeout=(3.05, 10) for "
            "connect/read, sized to the slowest legitimate response."))
    return out


# JS trivia (whitespace and comments) and an empty block made only of it.
_JS_TRIVIA = r"(?:\s|//[^\n]*|/\*[\s\S]*?\*/)*"
_JS_EMPTY_BLOCK = r"\{" + _JS_TRIVIA + r"\}"
_JS_EMPTY_CATCH = re.compile(
    # A catch clause follows the try block's closing brace, which keeps a
    # method that happens to be named `catch() {}` out:
    #   } catch (e) { }   /   } catch { }
    r"\}" + _JS_TRIVIA + r"(?P<clause>catch)" + _JS_TRIVIA
    + r"(?:\([^()]*\)" + _JS_TRIVIA + r")?" + _JS_EMPTY_BLOCK
    # promise.catch(() => {}) / .catch(({ code }) => {}) / .catch(function (e) {})
    + r"|\.(?P<method>catch)" + _JS_TRIVIA + r"\(" + _JS_TRIVIA
    + r"(?:(?:async" + _JS_TRIVIA + r")?(?:\([^()]*\)|[\w$]+)" + _JS_TRIVIA + r"=>"
    + r"|(?:async" + _JS_TRIVIA + r")?function\b" + _JS_TRIVIA + r"[\w$]*" + _JS_TRIVIA
    + r"\([^()]*\))" + _JS_TRIVIA + _JS_EMPTY_BLOCK + _JS_TRIVIA + r"\)")
# PHP: `} catch (Exception $e) {}` (PHP 8 also allows `catch (Exception) {}`).
# PHP comments include `#`, and it has no promise-style .catch() handlers.
# Comments and quoted strings are masked before this expression is used, so
# trivia is whitespace only and cannot backtrack across comment boundaries.
_PHP_TRIVIA = r"\s*"
_PHP_EMPTY_CATCH = re.compile(
    r"(?<=\})" + _PHP_TRIVIA + r"(?P<clause>catch)" + _PHP_TRIVIA
    + r"\([^()]*\)" + _PHP_TRIVIA
    + r"\{" + _PHP_TRIVIA + r"\}", re.IGNORECASE)


def _php_mask_strings_and_comments(text):
    """Replace PHP comments and quoted strings with spaces, preserving offsets."""
    masked = list(text)
    i = 0

    def blank(start, end):
        for pos in range(start, end):
            if text[pos] not in "\r\n":
                masked[pos] = " "

    while i < len(text):
        if text.startswith("<<<", i):
            opener = re.match(
                r"<<<[ \t]*(?:'(?P<nowdoc>[A-Za-z_]\w*)'|"
                r'"(?P<quoted>[A-Za-z_]\w*)"|(?P<plain>[A-Za-z_]\w*))'
                r"[ \t]*\r?\n", text[i:])
            if opener:
                label = (opener.group("nowdoc") or opener.group("quoted")
                         or opener.group("plain"))
                start = i
                body_start = i + opener.end()
                terminator = re.compile(
                    r"(?m)^[ \t]*" + re.escape(label)
                    + r"(?=\s*(?:;|,|\)|\]|\}|$))").search(
                        text, body_start)
                i = terminator.end() if terminator else len(text)
                blank(start, i)
                continue
        if text.startswith(("//", "/*"), i):
            start = i
            if text.startswith("//", i):
                newline = text.find("\n", i + 2)
                i = len(text) if newline < 0 else newline
            else:
                close = text.find("*/", i + 2)
                i = len(text) if close < 0 else close + 2
            blank(start, i)
            continue
        if text[i] == "#" and not text.startswith("#[", i):
            start = i
            newline = text.find("\n", i + 1)
            i = len(text) if newline < 0 else newline
            blank(start, i)
            continue
        if text[i] in "'\"`":
            start = i
            quote = text[i]
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == quote:
                    i += 1
                    break
                else:
                    i += 1
            i = min(i, len(text))
            blank(start, i)
            continue
        i += 1
    return "".join(masked)


def rule_EXC001(ctx):
    """Exception silently swallowed: Python except: pass, JS empty catch."""
    out = []
    lines = ctx.lines
    if ctx.lang in ("js", "php"):
        # Only an empty body (whitespace or comments) counts, so a catch
        # that logs, rethrows or handles the error stays silent. The
        # finding goes on the line of the `catch` keyword.
        text = "\n".join(lines)
        line_starts = [0]
        for pos, char in enumerate(text):
            if char == "\n":
                line_starts.append(pos + 1)
        if ctx.lang == "php":
            text = _php_mask_strings_and_comments(text)
        pat = _JS_EMPTY_CATCH if ctx.lang == "js" else _PHP_EMPTY_CATCH
        for m in pat.finditer(text):
            at = m.start("clause") if m.group("clause") else m.start("method")
            out.append(ctx.hit(
                "EXC001", "medium",
                "Exception silently swallowed (empty catch)",
                bisect.bisect_right(line_starts, at),
                "An empty catch block (or a .catch() handler that does "
                "nothing) hides bugs, failed writes and security errors "
                "alike — the program continues as if the operation "
                "succeeded, and a rejected promise vanishes without a "
                "trace.",
                "Handle the error, rethrow it, or at minimum log it with "
                "enough context to debug later."))
        return out
    for i, line in enumerate(lines, 1):
        m = re.match(r"\s*except\b[^:]*:\s*(pass)?\s*$", line)
        if not m:
            continue
        if m.group(1):
            swallowed = True
        else:
            swallowed = False
            for nxt in lines[i:]:
                if not nxt.strip():
                    continue
                swallowed = nxt.strip() == "pass"
                break
        if swallowed:
            out.append(ctx.hit(
                "EXC001", "medium",
                "Exception silently swallowed (except: pass)", i,
                "Catching an exception and doing nothing hides bugs, "
                "failed writes and security errors alike — the program "
                "continues as if the operation succeeded (Bandit's "
                "B110 try/except/pass).",
                "Handle the error, re-raise it, or at minimum log it "
                "with enough context to debug later."))
    return out


def rule_ASSERT001(ctx):
    """Python assert used as runtime input validation."""
    out = []
    pat = re.compile(
        r"^\s*assert\b.*\b(req\.|request\.|input\b|params?\b|args\b|"
        r"headers\b|cookies?\b|session\b|user\b|auth|token)", re.I)
    for i, line in enumerate(ctx.lines, 1):
        if pat.search(line):
            out.append(ctx.hit(
                "ASSERT001", "medium",
                "assert used as runtime validation", i,
                "Python strips assert statements entirely when run "
                "with -O / PYTHONOPTIMIZE, so a check guarding user "
                "input, auth or permissions silently disappears in "
                "optimized production runs (Bandit's B101).",
                "Validate with a real if/raise: if not condition: "
                "raise ValueError(...). Keep assert for internal "
                "invariants that must never fail."))
    return out


def rule_CLEAR001(ctx):
    """Cleartext FTP/Telnet protocol use."""
    pats = {
        "py": [r"\bimport\s+(?:ftplib|telnetlib)\b",
               r"\b(?:ftplib\.FTP|telnetlib\.Telnet)\s*\("],
        "php": [r"\bftp_connect\s*\(", r"\bftp_login\s*\("],
        "js": [r"\brequire\s*\(\s*['\"](?:ftp|telnet-client)['\"]\s*\)",
               r"\bfrom\s+['\"](?:ftp|telnet-client)['\"]"],
        "go": [r"\"net/textproto\".*telnet|\"github\.com/.*telnet"],
        "rb": [r"\brequire\s*\(?\s*['\"]net/(?:ftp|telnet)['\"]",
               r"\bNet::(?:FTP|Telnet)\s*\.\s*(?:new|open)\b"],
    }
    return regex_rule(
        ctx, "CLEAR001", "medium",
        "Cleartext FTP/Telnet protocol", pats,
        "FTP and Telnet send credentials and data in cleartext — "
        "anyone on the network path can read or modify them, and both "
        "protocols are blocked by most modern compliance baselines "
        "(Bandit B321/B401/B402).",
        "Use the encrypted equivalent: SFTP/FTPS instead of FTP, "
        "SSH instead of Telnet, HTTPS instead of HTTP for anything "
        "sensitive.")


# ---------------------------------------------------------------------------
# Dockerfile rules (competitor study §1.9): a new file type. KICS and
# Checkov made Dockerfile scanning table stakes for org adoption; the
# checks are line-based and need no taint model.
# ---------------------------------------------------------------------------

def rule_DOCK001(ctx):
    """Dockerfile with no USER instruction (container runs as root)."""
    for line in ctx.lines:
        if re.match(r"(?i)\s*USER\s+\S+", line):
            return []
    return [ctx.hit(
        "DOCK001", "medium",
        "Dockerfile has no USER — container runs as root", 1,
        "Without a USER instruction the container's processes run as "
        "root, so a single application compromise is a root compromise "
        "inside the container, with a much shorter path to the host.",
        "Create an unprivileged user in the image and add "
        "`USER <name>` before the entrypoint.")]


def rule_DOCK002(ctx):
    """Base image unpinned or tagged :latest."""
    out = regex_rule(
        ctx, "DOCK002", "medium",
        "Base image unpinned or :latest",
        {"docker": [r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?[\w./-]+:(?:latest)\b"]},
        "A :latest (or moving) base tag makes builds non-reproducible "
        "and silently pulls whatever upstream publishes next — "
        "including compromised images.",
        "Pin the base image to a specific version tag or, better, a "
        "digest: FROM image:1.2.3@sha256:…")
    # Untagged FROM (no colon at all) is also unpinned.
    for i, line in enumerate(ctx.lines, 1):
        m = re.match(r"(?i)\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", line)
        if m and ":" not in m.group(1) and "@" not in m.group(1) \
                and m.group(1).lower() != "scratch":
            out.append(ctx.hit(
                "DOCK002", "medium",
                "Base image unpinned or :latest", i,
                "This FROM line names no tag or digest, which means "
                ":latest — builds are non-reproducible and silently "
                "pull whatever upstream publishes next.",
                "Pin the base image to a specific version tag or, "
                "better, a digest: FROM image:1.2.3@sha256:…"))
    return out


def rule_DOCK003(ctx):
    """Secret-looking value baked into ENV/ARG."""
    pats = {"docker": [
        r"(?i)^\s*(?:ENV|ARG)\s+[\w.-]*(?:password|passwd|secret|token|"
        r"api[_-]?key|private[_-]?key)[\w.-]*\s*[= ]\s*\S+",
    ]}
    return regex_rule(
        ctx, "DOCK003", "high",
        "Secret value in Dockerfile ENV/ARG", pats,
        "Values set with ENV/ARG are visible to anyone who can pull "
        "the image (docker history / image inspect) — the secret ships "
        "with every copy of the image.",
        "Pass secrets at runtime (orchestrator secrets, --env-file on "
        "a trusted host) or use BuildKit secret mounts; never bake "
        "them into the image.")


def rule_DOCK004(ctx):
    """Remote script piped straight into a shell."""
    pats = {"docker": [
        r"(?i)\b(?:curl|wget)\b[^|&;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
        r"(?i)^\s*ADD\s+https?://",
    ]}
    out = regex_rule(
        ctx, "DOCK004", "high",
        "Remote content fetched and executed / added unverified", pats,
        "Piping a remote script into a shell (or ADD-ing a remote "
        "file) executes whatever the server returns at build time — "
        "no signature, no checksum, no review.",
        "Download the artifact, verify its published checksum or "
        "signature, and COPY the verified file into the image.")
    return out


def rule_DOCK005(ctx):
    """Container runs a shell-form entrypoint / sudo present."""
    pats = {"docker": [
        r"(?i)^\s*RUN\s+.*\bapt-get\s+install\s+[^&;]*\bsudo\b",
        r"(?i)^\s*RUN\s+.*\bapk\s+add\s+[^&;]*\bsudo\b",
    ]}
    return regex_rule(
        ctx, "DOCK005", "medium",
        "sudo installed in the image", pats,
        "sudo inside a container exists to escalate from the app user "
        "to root — the exact step DOCK001's USER instruction is meant "
        "to make hard. Images should not carry privilege-escalation "
        "tools the app does not need.",
        "Drop sudo from the image; run privileged setup steps as root "
        "during build, then switch to the unprivileged USER for the "
        "entrypoint.")


# ---------------------------------------------------------------------------
# IaC wave (giants study 2026-12-01): the Snyk IaC / Checkmarx KICS /
# Sonar IaC lesson — misconfiguration scanning is pattern work a
# single file can do offline. Terraform + Kubernetes checks below;
# commented-out lines never fire (both formats comment with '#').
# ---------------------------------------------------------------------------

def _iac_lines(ctx):
    """(lineno, line) pairs with blank and comment lines removed."""
    for i, line in enumerate(ctx.lines, 1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            yield i, line


def rule_TF001(ctx):
    """S3 bucket with a public ACL."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"""\bacl\s*=\s*"(?:public-read|public-read-write)\"""",
                     line):
            out.append(ctx.hit(
                "TF001", "high", "S3 bucket with a public ACL", i,
                "A public-read or public-read-write ACL makes every "
                "object in the bucket readable (and possibly writable) "
                "by anyone on the internet — the classic S3 breach shape.",
                "Remove the public ACL, keep Block Public Access on, "
                "and grant access through bucket policies scoped to "
                "specific principals."))
    return out


def rule_TF002(ctx):
    """Security-group ingress open to the whole internet."""
    out = []
    lines = list(_iac_lines(ctx))
    for pos, (i, line) in enumerate(lines):
        if not re.search(r"\b(?:cidr_blocks|cidr_ipv4)\b", line):
            continue
        if "0.0.0.0/0" not in line and "::/0" not in line:
            continue
        # only ingress is exposure; a route table's cidr_block (no
        # 's') never matches above, and an egress block in the lines
        # just above cancels the ingress reading
        window = [text for _, text in lines[max(0, pos - 8):pos]]
        last_block = None
        for text in window:
            if re.search(r"\bingress\b", text):
                last_block = "ingress"
            elif re.search(r"\begress\b", text):
                last_block = "egress"
        if last_block == "ingress" or any(
                '"ingress"' in text or "type = \"ingress\"" in text
                for text in window):
            out.append(ctx.hit(
                "TF002", "high", "Security group ingress open to 0.0.0.0/0",
                i,
                "An ingress rule open to the whole internet exposes the "
                "attached instances to scanning and attack from any "
                "source address, on every port the rule covers.",
                "Restrict cidr_blocks to the networks that legitimately "
                "connect (office, VPN, load balancer), one rule per "
                "port."))
    return out


def rule_TF003(ctx):
    """RDS instance with storage encryption explicitly off."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\bstorage_encrypted\s*=\s*false\b", line):
            out.append(ctx.hit(
                "TF003", "medium", "RDS storage encryption disabled", i,
                "storage_encrypted = false leaves the database volume, "
                "backups and snapshots unencrypted at rest — anyone "
                "with storage-layer access reads the data directly.",
                "Set storage_encrypted = true (the AWS default for new "
                "instances) and recreate pre-encryption instances from "
                "an encrypted snapshot."))
    return out


def rule_TF004(ctx):
    """IAM policy granting wildcard actions."""
    out = []
    for i, line in _iac_lines(ctx):
        if (re.search(r""""Action"\s*:\s*"\*"|'Action'\s*:\s*'\*'""", line)
                or re.search(r"""\bactions\s*=\s*\[\s*"\*"\s*\]""", line)):
            out.append(ctx.hit(
                "TF004", "medium", "IAM policy allows all actions (*)", i,
                "Action \"*\" grants every API operation the policy "
                "attaches to — combined with a broad Resource it is "
                "full administrative access, far beyond least privilege.",
                "List the specific actions the workload calls "
                "(e.g. \"s3:GetObject\") and scope Resource to the "
                "exact ARNs."))
    return out


def rule_KUB001(ctx):
    """Privileged container."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\bprivileged:\s*true\b", line):
            out.append(ctx.hit(
                "KUB001", "high", "Privileged container (privileged: true)",
                i,
                "A privileged container gets nearly all host "
                "capabilities and device access — a compromise of the "
                "app is effectively a compromise of the node.",
                "Set privileged: false and grant only the specific "
                "capabilities the workload needs via add: [...]."))
    return out


def rule_KUB002(ctx):
    """Privilege escalation explicitly allowed."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\ballowPrivilegeEscalation:\s*true\b", line):
            out.append(ctx.hit(
                "KUB002", "medium",
                "allowPrivilegeEscalation: true", i,
                "With privilege escalation allowed, a process can gain "
                "more privileges than its parent (setuid binaries, "
                "file capabilities), weakening the container boundary.",
                "Set allowPrivilegeEscalation: false in the "
                "container's securityContext."))
    return out


def rule_KUB003(ctx):
    """Pod sharing a host namespace."""
    out = []
    for i, line in _iac_lines(ctx):
        if re.search(r"\bhost(?:Network|PID|IPC):\s*true\b", line):
            out.append(ctx.hit(
                "KUB003", "medium", "Pod shares a host namespace", i,
                "hostNetwork / hostPID / hostIPC put the pod in the "
                "node's own namespace — it can see and reach host "
                "traffic and processes that isolation exists to hide.",
                "Remove the host* flag; expose the workload through a "
                "Service instead of the host network."))
    return out


def rule_KUB004(ctx):
    """Container image unpinned or :latest (the DOCK002 lesson, for
    Kubernetes manifests)."""
    out = []
    for i, line in _iac_lines(ctx):
        m = re.match(r"\s*-?\s*image:\s*(\S+)", line)
        if not m:
            continue
        image = m.group(1).strip("\"'")
        if "@sha256:" in image or "${" in image or "{{" in image:
            continue
        last = image.rsplit("/", 1)[-1]
        if ":" not in last or last.endswith(":latest"):
            out.append(ctx.hit(
                "KUB004", "medium",
                "Container image unpinned or :latest", i,
                "An untagged or :latest image makes deploys "
                "non-reproducible and silently pulls whatever upstream "
                "publishes next — including compromised images.",
                "Pin the image to a specific version tag or, better, "
                "a digest: image: app:1.2.3@sha256:…"))
    return out


# ---------------------------------------------------------------------------
# Wave 3 (competitor study §3 remainder): Brakeman's Rails XSS idiom,
# Bearer-style browser-storage / postMessage checks, Gosec's pprof
# exposure, and archive extraction without a path filter.
# ---------------------------------------------------------------------------

def rule_XSS007(ctx):
    """Rails html_safe / raw() on dynamic content (Brakeman's check)."""
    pats = {"rb": [
        r"\.html_safe\b",
        r"\braw\s*\(\s*(?!['\":%])",
        r"<%==?\s*[^%]*\.html_safe",
    ]}
    return regex_rule(
        ctx, "XSS007", "high",
        "Rails html_safe / raw() bypasses output escaping", pats,
        "html_safe and raw() mark a string as trusted HTML, disabling "
        "Rails' automatic escaping — if any user input reaches the "
        "string, it renders as live markup (stored/reflected XSS). "
        "This is Brakeman's signature Rails check.",
        "Let Rails escape output by default; sanitize rich text with "
        "sanitize() and an allowlist instead of marking it safe.")


def rule_LS001(ctx):
    """Tokens/secrets stored in localStorage/sessionStorage."""
    pats = {"js": [
        r"\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['\"][^'\"]*"
        r"(?:token|jwt|secret|password|passwd|auth|session|api[_-]?key)",
        r"\b(?:localStorage|sessionStorage)\s*(?:\[|\.)\s*\[?\s*['\"]?"
        r"(?:access[_-]?token|refresh[_-]?token|id[_-]?token|jwt)",
    ]}
    return regex_rule(
        ctx, "LS001", "medium",
        "Token or secret stored in web storage", pats,
        "localStorage/sessionStorage is readable by every script on "
        "the page, so one XSS anywhere exfiltrates stored tokens — "
        "and unlike cookies, storage entries cannot be marked "
        "HttpOnly.",
        "Keep session tokens in HttpOnly, Secure, SameSite cookies; "
        "store only non-sensitive preferences in web storage.")


def rule_MSG001(ctx):
    """postMessage sent without a target origin."""
    pats = {"js": [
        r"\.postMessage\s*\([^,]+,\s*['\"]\*['\"]\s*\)",
    ]}
    return regex_rule(
        ctx, "MSG001", "medium",
        "postMessage with wildcard target origin", pats,
        "postMessage(data, '*') delivers the message to any window "
        "that holds a reference — a malicious frame or popup receives "
        "whatever the message carries, including tokens.",
        "Pass the exact expected origin as the second argument, and "
        "validate event.origin in every message listener.")


def rule_PPROF001(ctx):
    """Go net/http/pprof exposed."""
    pats = {"go": [
        r"_\s+\"net/http/pprof\"",
        r"\bpprof\.(?:Handler|Index|Cmdline|Profile|Symbol|Trace)\b",
    ]}
    return regex_rule(
        ctx, "PPROF001", "medium",
        "Go pprof debug endpoints exposed", pats,
        "net/http/pprof serves heap/goroutine profiles and the "
        "command line over HTTP — in production it leaks memory "
        "contents (often secrets) and enables profiling-based DoS.",
        "Import pprof only in debug builds, or serve it on a "
        "separate authenticated admin listener — never the public "
        "mux.")


def rule_EXTRACT001(ctx):
    """Archive extraction without a path-traversal filter."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "py" and re.search(r"\.extractall\s*\(", line) \
                and "filter=" not in line:
            out.append(ctx.hit(
                "EXTRACT001", "medium",
                "zip/tar extractall without a path filter", i,
                "extractall() without filter='data' (Python 3.12+) "
                "extracts entries exactly as named in the archive — "
                "a crafted ../ member writes outside the target "
                "directory (zip-slip), overwriting code or config.",
                "Pass filter='data' to extractall, or validate every "
                "member name resolves inside the destination before "
                "extracting."))
        elif ctx.lang == "js" and re.search(
                r"\bextractall\s*\(|\bunzipper\s*\.\s*Extract\b", line):
            out.append(ctx.hit(
                "EXTRACT001", "medium",
                "Archive extraction without path validation", i,
                "Extracting an archive without validating member "
                "paths allows zip-slip: a ../ entry writes outside "
                "the destination directory.",
                "Validate each entry path resolves inside the "
                "destination (or use a library that does) before "
                "writing it."))
    return out


# ---------------------------------------------------------------------------
# Rule registry — 99 rules

# ---------------------------------------------------------------------------

RULES = [
    # id,       languages,        check function
    ("SEC001", ("js", "py", "go", "php"), rule_SEC001),
    ("SEC002", ("js", "py", "go", "php"), rule_SEC002),
    ("SEC003", ("js", "py", "go", "php"), rule_SEC003),
    ("SEC004", ("js", "py", "go", "php"), rule_SEC004),
    ("SEC005", ("js", "py", "go", "php"), rule_SEC005),
    ("SQLI001", ("js",), _sqli_js),
    ("SQLI002", ("py",), _sqli_py),
    ("SQLI003", ("go",), _sqli_go),
    ("SQLI004", ("php",), _sqli_php),
    ("SQLI005", ("rb",), _sqli_rb),
    ("XSS001", ("js",), rule_XSS001),
    ("XSS002", ("js",), rule_XSS002),
    ("XSS003", ("js",), rule_XSS003),
    ("XSS004", ("php",), rule_XSS004),
    ("CMD001", ("js",), rule_CMD001),
    ("CMD002", ("py",), rule_CMD002),
    ("CMD003", ("go",), rule_CMD003),
    ("CMD004", ("php",), rule_CMD004),
    ("CMD005", ("rb",), rule_CMD005),
    ("PATH001", ("js", "py", "go", "php", "rb"), rule_PATH001),
    ("PATH002", ("js", "py", "go", "php"), rule_PATH002),
    ("PATH003", ("py",), rule_PATH003),
    ("RAND001", ("js",), rule_RAND001),
    ("RAND002", ("py",), rule_RAND002),
    ("RAND003", ("go",), rule_RAND003),
    ("CRY001", ("js", "py", "go", "php", "rb"), rule_CRY001),
    ("CRY002", ("js", "py", "go", "php", "rb"), rule_CRY002),
    ("CRY003", ("js", "py", "go", "php"), rule_CRY003),
    ("CRY004", ("js", "py", "go", "php"), rule_CRY004),
    ("EVAL001", ("js", "py", "go", "php"), rule_EVAL001),
    ("EVAL002", ("js",), rule_EVAL002),
    ("EVAL003", ("php",), rule_EVAL003),
    ("EVAL004", ("rb",), rule_EVAL004),
    ("SSRF001", ("js", "py", "go", "php"), rule_SSRF001),
    ("AUTH001", ("js", "py", "go"), rule_AUTH001),
    ("CORS001", ("js", "py", "go", "php"), rule_CORS001),
    ("JWT001", ("js", "py", "php"), rule_JWT001),
    ("TLS001", ("js", "py", "php", "rb"), rule_TLS001),
    ("DBG001", ("js", "py", "php"), rule_DBG001),
    ("ERR001", ("js", "py", "go", "php"), rule_ERR001),
    ("PROTO001", ("js",), rule_PROTO001),
    ("DESER001", ("js", "py", "php"), rule_DESER001),
    ("NOSQL001", ("js", "py", "php"), rule_NOSQL001),
    ("XXE001", ("py", "php"), rule_XXE001),
    ("REDIR001", ("js", "py", "go", "php", "rb"), rule_REDIR001),
    ("ZIP001", ("js", "py", "php"), rule_ZIP001),
    ("CSRF001", ("js", "py"), rule_CSRF001),
    ("UPL001", ("js", "py", "php", "go"), rule_UPL001),
    ("REDOS001", ("js", "py", "go", "php"), rule_REDOS001),
    ("REDOS002", ("js", "py"), rule_REDOS002),
    ("JWT002", ("js", "py", "php", "go", "rb"), rule_JWT002),
    ("TLS002", ("js", "py", "go", "php"), rule_TLS002),
    ("CRY005", ("js", "py", "php", "go"), rule_CRY005),
    ("LOG001", ("js", "py", "go", "php"), rule_LOG001),
    ("LDAP001", ("js", "py", "php"), rule_LDAP001),
    ("HDR001", ("js", "py", "go"), rule_HDR001),
    ("SSTI001", ("js", "py", "go", "php"), rule_SSTI001),
    ("COOKIE001", ("js", "py", "php"), rule_COOKIE001),
    ("RAND004", ("php",), rule_RAND004),
    ("RAND005", ("rb",), rule_RAND005),
    ("TLS003", ("js", "py", "php"), rule_TLS003),
    ("TLS004", ("go",), rule_TLS004),
    ("CORS002", ("js", "py", "go", "php"), rule_CORS002),
    ("CRLF001", ("js", "py", "php"), rule_CRLF001),
    ("CMP001", ("js", "py", "go", "php"), rule_CMP001),
    ("REDIR002", ("js",), rule_REDIR002),
    ("XXE002", ("js",), rule_XXE002),
    ("XSS005", ("js", "go"), rule_XSS005),
    ("DESER002", ("js", "py"), rule_DESER002),
    ("XSS006", ("py",), rule_XSS006),
    ("DESER003", ("rb",), rule_DESER003),
    ("MASS001", ("rb",), rule_MASS001),
    ("DISP001", ("rb",), rule_DISP001),
    ("SEC006", ("js", "py", "go", "php", "rb"), rule_SEC006),
    ("PERM001", ("js", "py", "go", "php", "rb"), rule_PERM001),
    ("BIND001", ("js", "py", "go", "php", "rb"), rule_BIND001),
    ("SSH001", ("js", "py", "go", "php", "rb"), rule_SSH001),
    ("TIMEOUT001", ("py",), rule_TIMEOUT001),
    ("EXC001", ("py", "js", "php"), rule_EXC001),
    ("ASSERT001", ("py",), rule_ASSERT001),
    ("CLEAR001", ("js", "py", "go", "php", "rb"), rule_CLEAR001),
    ("DOCK001", ("docker",), rule_DOCK001),
    ("DOCK002", ("docker",), rule_DOCK002),
    ("DOCK003", ("docker",), rule_DOCK003),
    ("DOCK004", ("docker",), rule_DOCK004),
    ("DOCK005", ("docker",), rule_DOCK005),
    ("XSS007", ("rb",), rule_XSS007),
    ("LS001", ("js",), rule_LS001),
    ("MSG001", ("js",), rule_MSG001),
    ("PPROF001", ("go",), rule_PPROF001),
    ("EXTRACT001", ("py", "js"), rule_EXTRACT001),
    ("TF001", ("tf",), rule_TF001),
    ("TF002", ("tf",), rule_TF002),
    ("TF003", ("tf",), rule_TF003),
    ("TF004", ("tf",), rule_TF004),
    ("KUB001", ("yaml",), rule_KUB001),
    ("KUB002", ("yaml",), rule_KUB002),
    ("KUB003", ("yaml",), rule_KUB003),
    ("KUB004", ("yaml",), rule_KUB004),

]


# ---------------------------------------------------------------------------
# CWE identifiers (Issue #31)
#
# Every rule in RULES maps to exactly one CWE id. RULE_CWE is the
# single source of truth: rule_cwe() is the only lookup, used by
# Finding (so JSON findings carry it), --rules, --explain, SARIF
# (taxa + rule metadata), the HTML report and the GitLab identifiers
# — the id can never drift between outputs. The selftest asserts
# every registry rule has a non-empty, well-formed CWE-<number> id,
# so a future rule cannot ship without one.
# ---------------------------------------------------------------------------

RULE_CWE = {
    # Secrets / hardcoded credentials (CWE-798); private keys (CWE-321).
    "SEC001": "CWE-798", "SEC002": "CWE-798", "SEC003": "CWE-321",
    "SEC004": "CWE-798", "SEC005": "CWE-798", "SEC006": "CWE-798",
    # World-writable permissions (CWE-732); all-interfaces bind
    # (CWE-200); SSH host-key verification off (CWE-295); HTTP call
    # with no timeout (CWE-400); swallowed exception (CWE-703).
    "PERM001": "CWE-732", "BIND001": "CWE-200", "SSH001": "CWE-295",
    "TIMEOUT001": "CWE-400", "EXC001": "CWE-703",
    # assert as validation (CWE-617); cleartext protocols (CWE-319);
    # Dockerfile: root user (CWE-250), unpinned/remote content (CWE-829),
    # baked-in secrets (CWE-798).
    "ASSERT001": "CWE-617", "CLEAR001": "CWE-319",
    "DOCK001": "CWE-250", "DOCK002": "CWE-829", "DOCK003": "CWE-798",
    "DOCK004": "CWE-829", "DOCK005": "CWE-250",
    # wave 3: Rails XSS (CWE-79), web-storage tokens (CWE-922),
    # postMessage origin (CWE-707), pprof exposure (CWE-489 family —
    # debug code in production), zip-slip extraction (CWE-22).
    "XSS007": "CWE-79", "LS001": "CWE-922", "MSG001": "CWE-707",
    "PPROF001": "CWE-489", "EXTRACT001": "CWE-22",
    # IaC wave (2026-12-01): public ACL (CWE-732), open ingress and
    # host namespaces (CWE-200), unencrypted storage (CWE-311),
    # wildcard IAM (CWE-284), privileged containers (CWE-250),
    # unpinned images (CWE-829).
    "TF001": "CWE-732", "TF002": "CWE-200", "TF003": "CWE-311",
    "TF004": "CWE-284", "KUB001": "CWE-250", "KUB002": "CWE-250",
    "KUB003": "CWE-200", "KUB004": "CWE-829",
    # SQL injection (CWE-89).
    "SQLI001": "CWE-89", "SQLI002": "CWE-89", "SQLI003": "CWE-89",
    "SQLI004": "CWE-89", "SQLI005": "CWE-89",
    # Cross-site scripting (CWE-79).
    "XSS001": "CWE-79", "XSS002": "CWE-79", "XSS003": "CWE-79",
    "XSS004": "CWE-79", "XSS005": "CWE-79", "XSS006": "CWE-79",
    # OS command injection (CWE-78).
    "CMD001": "CWE-78", "CMD002": "CWE-78", "CMD003": "CWE-78",
    "CMD004": "CWE-78", "CMD005": "CWE-78",
    # Path traversal / Zip Slip (CWE-22).
    "PATH001": "CWE-22", "PATH002": "CWE-22", "ZIP001": "CWE-22",
    # Predictable temporary file (CWE-377; merged into main after the
    # PR base, so the map covers it to stay complete on rebase).
    "PATH003": "CWE-377",
    # Weak randomness (CWE-338).
    "RAND001": "CWE-338", "RAND002": "CWE-338", "RAND003": "CWE-338",
    "RAND004": "CWE-338", "RAND005": "CWE-338",
    # Weak / broken crypto (CWE-327); hardcoded IV (CWE-329);
    # password hashing (CWE-916).
    "CRY001": "CWE-916", "CRY002": "CWE-916", "CRY003": "CWE-327",
    "CRY004": "CWE-329", "CRY005": "CWE-327",
    # Code / eval injection (CWE-95); PHP external variable
    # modification (CWE-473); template injection (CWE-1336).
    "EVAL001": "CWE-95", "EVAL002": "CWE-95", "EVAL003": "CWE-473", "EVAL004": "CWE-95", "SSTI001": "CWE-1336",
    "SSRF001": "CWE-918",
    "AUTH001": "CWE-306",
    "CORS001": "CWE-942", "CORS002": "CWE-942",
    # JWT signature handling (CWE-347).
    "JWT001": "CWE-347", "JWT002": "CWE-347",
    # TLS: certificate validation (CWE-295), weak protocol (CWE-327).
    "TLS001": "CWE-295", "TLS002": "CWE-327", "TLS003": "CWE-295",
    "TLS004": "CWE-295",
    "DBG001": "CWE-489",
    "ERR001": "CWE-209",
    "PROTO001": "CWE-1321",
    "DESER001": "CWE-502", "DESER002": "CWE-502", "DESER003": "CWE-502",
    # Mass assignment (CWE-915).
    "MASS001": "CWE-915",
    # Unsafe reflection: externally-controlled input selecting
    # classes or code (CWE-470).
    "DISP001": "CWE-470",
    "NOSQL001": "CWE-943",
    "XXE001": "CWE-611", "XXE002": "CWE-611",
    "REDIR001": "CWE-601", "REDIR002": "CWE-601",
    "CSRF001": "CWE-352",
    "UPL001": "CWE-434",
    "REDOS001": "CWE-1333",
    # RegExp built from user input (CWE-1333; merged into main after
    # the PR base, so the map covers it to stay complete on rebase).
    "REDOS002": "CWE-1333",
    "LOG001": "CWE-532",
    "LDAP001": "CWE-90",
    "HDR001": "CWE-693",
    "COOKIE001": "CWE-614",
    "CRLF001": "CWE-113",
    "CMP001": "CWE-208",
}

# Short names for the CWEs used above (MITRE titles, shortened).
# Used for the SARIF taxa entries.
_CWE_NAMES = {
    "CWE-200": "Exposure of Sensitive Information to an "
               "Unauthorized Actor",
    "CWE-284": "Improper Access Control",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-617": "Reachable Assertion",
    "CWE-707": "Improper Neutralization",
    "CWE-922": "Insecure Storage of Sensitive Information",
    "CWE-703": "Improper Check or Handling of Exceptional Conditions",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-829": "Inclusion of Functionality from Untrusted Control "
               "Sphere",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted "
              "Directory ('Path Traversal')",
    "CWE-78": "Improper Neutralization of Special Elements used in an "
              "OS Command ('OS Command Injection')",
    "CWE-79": "Improper Neutralization of Input During Web Page "
              "Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in an "
              "SQL Command ('SQL Injection')",
    "CWE-90": "Improper Neutralization of Special Elements used in an "
              "LDAP Query ('LDAP Injection')",
    "CWE-94": "Improper Control of Generation of Code "
              "('Code Injection')",
    "CWE-95": "Improper Neutralization of Directives in Dynamically "
              "Evaluated Code ('Eval Injection')",
    "CWE-113": "Improper Neutralization of CRLF Sequences in HTTP "
               "Headers ('HTTP Response Splitting')",
    "CWE-208": "Observable Timing Discrepancy",
    "CWE-209": "Generation of Error Message Containing Sensitive "
               "Information",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-321": "Use of Hard-coded Cryptographic Key",
    "CWE-323": "Reusing a Nonce, Key Pair in Encryption",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-329": "Generation of Predictable IV with CBC Mode",
    "CWE-338": "Use of Cryptographically Weak Pseudo-Random Number "
               "Generator (PRNG)",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-377": "Insecure Temporary File",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-470": "Use of Externally-Controlled Input to Select Classes "
               "or Code ('Unsafe Reflection')",
    "CWE-473": "PHP External Variable Modification",
    "CWE-489": "Active Debug Code",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-614": "Sensitive Cookie in HTTPS Session Without 'Secure' "
               "Attribute",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-915": "Improperly Controlled Modification of "
               "Dynamically-Determined Object Attributes",
    "CWE-916": "Use of Password Hash With Insufficient Computational "
               "Effort",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-943": "Improper Neutralization of Special Elements in Data "
               "Query Logic",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1321": "Improperly Controlled Modification of Object "
                "Prototype Attributes ('Prototype Pollution')",
    "CWE-1333": "Inefficient Regular Expression Complexity",
    "CWE-1336": "Improper Neutralization of Special Elements Used in "
                "a Template Engine",
}

_CWE_ID_RE = re.compile(r"^CWE-\d+$")

# Stable GUID of the CWE taxonomy component in SARIF output (see
# write_sarif): rule relationships and result taxa reference the
# taxonomy through this guid, so consumers can resolve every CWE.
_CWE_TAXONOMY_GUID = "8601c8ac-675e-4b83-93d8-421527d6c754"


def rule_cwe(rule_id):
    """CWE identifier for one rule id, e.g. "CWE-89"; "" when unknown."""
    return RULE_CWE.get(rule_id, "")


def cwe_help_uri(cwe_id):
    """MITRE CWE page for one CWE id, e.g. CWE-89."""
    return f"https://cwe.mitre.org/data/definitions/{cwe_id[4:]}.html"


def cwe_taxa(findings=()):
    """SARIF taxa entries, one per distinct CWE used by RULES.

    In RULES order, each with an id, name, shortDescription and a
    MITRE helpUri, so SARIF consumers can resolve every finding's
    CWE. Per-finding CWE overrides (e.g. COOKIE001 CWE-1004,
    CRY004 CWE-323) are appended after the rule defaults, so a
    finding's CWE always has a taxonomy index; findings with an
    empty CWE are skipped and stay valid. Returns a list of
    (cwe_id, taxa_entry) pairs in order.
    """
    order = []
    for rid, _langs, _fn in RULES:
        cwe = rule_cwe(rid)
        if cwe and cwe not in order:
            order.append(cwe)
    for finding in findings:
        cwe = getattr(finding, "cwe", None)
        if cwe and cwe not in order:
            order.append(cwe)
    return [(cwe, {"id": cwe,
                   "name": _CWE_NAMES.get(cwe, cwe),
                   "shortDescription": {
                       "text": _CWE_NAMES.get(cwe, cwe)},
                   "helpUri": cwe_help_uri(cwe)})
            for cwe in order]


# ---------------------------------------------------------------------------
# Rule metadata for `scan --explain`
#
# The rule functions are the single source of truth for their own
# metadata: each one passes its title, severity, why and fix to
# ctx.hit() or regex_rule(). The helpers below re-read those literals
# from this file's AST at runtime, so the text --explain prints can
# never drift from what a scan actually reports.
# ---------------------------------------------------------------------------

def _unparse(node):
    """Source text for an AST expression node.

    ``ast.unparse()`` exists only from Python 3.9 onward. On 3.8 the
    common expression shapes are rendered by hand so ``_static_str()``
    keeps working (rule metadata uses f-strings, and ``--explain`` must
    still print a non-empty Why/Fix there); anything exotic falls back
    to ``ast.dump()``. The text is only shown inside ``{...}``
    placeholders, so it must stay readable, not byte-perfect.
    """
    if hasattr(ast, "unparse"):
        return ast.unparse(node)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Attribute):
        return _unparse(node.value) + "." + node.attr
    if isinstance(node, ast.Call):
        args = [_unparse(a) for a in node.args]
        for kw in node.keywords:
            if kw.arg is None:
                args.append("**" + _unparse(kw.value))
            else:
                args.append(kw.arg + "=" + _unparse(kw.value))
        return _unparse(node.func) + "(" + ", ".join(args) + ")"
    if isinstance(node, ast.Subscript):
        return _unparse(node.value) + "[" + _unparse(node.slice) + "]"
    if isinstance(node, ast.Index):  # Python 3.8 wraps slices in Index
        return _unparse(node.value)
    if isinstance(node, ast.ExtSlice):  # Python 3.8 multi-dim slices
        return ", ".join(_unparse(d) for d in node.dims)
    if isinstance(node, ast.Slice):
        parts = ["" if node.lower is None else _unparse(node.lower),
                 "" if node.upper is None else _unparse(node.upper)]
        if node.step is not None:
            parts.append(_unparse(node.step))
        return ":".join(parts)
    if isinstance(node, ast.BinOp):
        ops = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*",
               ast.Div: "/", ast.Mod: "%", ast.Pow: "**",
               ast.LShift: "<<", ast.RShift: ">>", ast.BitOr: "|",
               ast.BitXor: "^", ast.BitAnd: "&", ast.FloorDiv: "//"}
        return _unparse(node.left) + " " + ops[type(node.op)] + " " + _unparse(node.right)
    if isinstance(node, ast.UnaryOp):
        ops = {ast.USub: "-", ast.UAdd: "+", ast.Not: "not ", ast.Invert: "~"}
        return ops[type(node.op)] + _unparse(node.operand)
    if isinstance(node, ast.BoolOp):
        sep = " and " if isinstance(node.op, ast.And) else " or "
        return sep.join(_unparse(v) for v in node.values)
    if isinstance(node, ast.Compare):
        ops = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<",
               ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
               ast.Is: "is", ast.IsNot: "is not",
               ast.In: "in", ast.NotIn: "not in"}
        text = _unparse(node.left)
        for op, comp in zip(node.ops, node.comparators):
            text += " " + ops[type(op)] + " " + _unparse(comp)
        return text
    if isinstance(node, ast.IfExp):
        return (_unparse(node.body) + " if " + _unparse(node.test) +
                " else " + _unparse(node.orelse))
    if isinstance(node, ast.JoinedStr):
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append("{" + _unparse(val.value) + "}")
            else:
                return ast.dump(node)
        return 'f"' + "".join(parts) + '"'
    if isinstance(node, ast.Tuple):
        return "(" + ", ".join(_unparse(e) for e in node.elts) + ")"
    if isinstance(node, ast.List):
        return "[" + ", ".join(_unparse(e) for e in node.elts) + "]"
    if isinstance(node, ast.Dict):
        items = []
        for k, v in zip(node.keys, node.values):
            if k is None:
                items.append("**" + _unparse(v))
            else:
                items.append(_unparse(k) + ": " + _unparse(v))
        return "{" + ", ".join(items) + "}"
    if isinstance(node, ast.Starred):
        return "*" + _unparse(node.value)
    return ast.dump(node)


def _static_str(node, consts, local):
    """Best-effort static string for an AST node, else None.

    Handles plain literals, implicit concatenation, f-strings (with
    {expr} kept visible), names bound to string constants and
    "a" + "b" joins. Anything else returns None.
    """
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append("{" + _unparse(val.value) + "}")
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.Name):
        if node.id in local:
            return local[node.id]
        return consts.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_str(node.left, consts, local)
        right = _static_str(node.right, consts, local)
        if left is not None and right is not None:
            return left + right
        return None
    return None


class _RuleMetaVisitor(ast.NodeVisitor):
    """Collect (severity, title, why, fix) variants from one rule
    function, in source order. Nested function definitions are not
    descended into, so their locals cannot leak into the rule's own
    metadata. Local string assignments seen before a hit call are
    used to resolve names such as `why` and `fix`."""

    def __init__(self, consts, rule_id):
        self.consts = consts
        self.rule_id = rule_id
        self.local = {}
        self.variants = []

    def visit_FunctionDef(self, node):
        return

    def visit_AsyncFunctionDef(self, node):
        return

    def visit_Lambda(self, node):
        return

    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = _static_str(node.value, self.consts, self.local)
            if val is not None:
                self.local[node.targets[0].id] = val
        self.generic_visit(node)

    def _arg(self, call, pos, name):
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
        if len(call.args) > pos:
            return call.args[pos]
        return None

    def _record(self, rule_id, severity, title, why, fix):
        if not (severity and title and why and fix):
            return
        variant = {"severity": severity, "title": title,
                   "why": why, "fix": fix}
        if variant not in self.variants:
            self.variants.append(variant)

    def visit_Call(self, node):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "hit":
            rid = _static_str(self._arg(node, 0, "rule_id"),
                              self.consts, self.local)
            sev = _static_str(self._arg(node, 1, "severity"),
                              self.consts, self.local)
            title = _static_str(self._arg(node, 2, "title"),
                                self.consts, self.local)
            why = _static_str(self._arg(node, 4, "why"),
                              self.consts, self.local)
            fix = _static_str(self._arg(node, 5, "fix"),
                              self.consts, self.local)
            if rid == self.rule_id:
                self._record(rid, sev, title, why, fix)
        elif isinstance(func, ast.Name) and func.id == "regex_rule":
            rid = _static_str(self._arg(node, 1, "rule_id"),
                              self.consts, self.local)
            sev = _static_str(self._arg(node, 2, "severity"),
                              self.consts, self.local)
            title = _static_str(self._arg(node, 3, "title"),
                                self.consts, self.local)
            why = _static_str(self._arg(node, 5, "why"),
                              self.consts, self.local)
            fix = _static_str(self._arg(node, 6, "fix"),
                              self.consts, self.local)
            if rid == self.rule_id:
                self._record(rid, sev, title, why, fix)
        self.generic_visit(node)


_ALL_RULE_META = None


def _load_all_rule_meta():
    """Metadata variants for every rule in RULES, parsed once.

    Returns {rule_id: [{severity, title, why, fix}, ...]} in source
    order. The rule functions stay the single source of truth — the
    literals are re-read from this file's AST — but the file is parsed
    a single time and the result cached, so emitting SARIF (which needs
    all 99 rules, fired or not) stays fast. Returns {} when the file
    cannot be read.
    """
    global _ALL_RULE_META
    if _ALL_RULE_META is not None:
        return _ALL_RULE_META
    meta = {}
    try:
        with open(__file__, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
    except OSError:
        _ALL_RULE_META = meta
        return meta
    consts = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            val = _static_str(node.value, consts, {})
            if val is not None:
                consts[node.targets[0].id] = val
    funcs = {node.name: node for node in tree.body
             if isinstance(node, ast.FunctionDef)}
    for rule_id, _langs, func in RULES:
        node = funcs.get(func.__name__)
        if node is None:
            continue
        visitor = _RuleMetaVisitor(consts, rule_id)
        for stmt in node.body:
            visitor.visit(stmt)
        if visitor.variants:
            meta[rule_id] = visitor.variants
    _ALL_RULE_META = meta
    return meta


def _extract_rule_meta(func, rule_id):
    """Variants of one rule function, in source order.

    Returns a list of {severity, title, why, fix} dicts read from the
    ctx.hit() / regex_rule() calls inside the function, or [] when
    nothing could be extracted. Only hits for this rule's own ID are
    kept. Backed by the single-parse cache in _load_all_rule_meta().
    """
    return list(_load_all_rule_meta().get(rule_id, []))


def _custom_rule_info(rule):
    """get_rule_info()-shaped metadata for a rule from a config file.

    A custom rule has exactly one variant: its own severity, title,
    why and fix. Config files carry no CWE, so "cwe" is "" — the same
    value rule_cwe() gives a built-in with no mapping, which keeps
    explain_rule()'s `if info["cwe"]` working for both branches.
    """
    severity = rule.get("severity", "")
    return {"id": str(rule.get("id", "")),
            "languages": list(rule.get("languages", [])),
            "severity": severity,
            "cwe": "",
            "description": "",
            "custom": True,
            "variants": [{"severity": severity,
                          "title": rule.get("title", ""),
                          "why": rule.get("why", ""),
                          "fix": rule.get("fix", "")}]}


def get_rule_info(rule_id, custom_rules=None):
    """Metadata for one rule ID, or None when the ID is unknown.

    Returns id, languages, severity (the first variant's severity),
    description (the rule function's docstring, or "") and variants,
    a list of {severity, title, why, fix} in source order. Rules from
    a config file are searched after the built-ins, so `--explain`
    knows every id `--rules` lists (issue #200).
    """
    rid = rule_id.strip().upper()
    for _rid, langs, func in RULES:
        if _rid != rid:
            continue
        doc = (func.__doc__ or "").strip()
        variants = _extract_rule_meta(func, rid)
        return {"id": rid, "languages": list(langs),
                "severity": variants[0]["severity"] if variants else "",
                "cwe": rule_cwe(rid),
                "description": doc,
                "variants": variants}
    for rule in custom_rules or ():
        if str(rule.get("id", "")).strip().upper() == rid:
            return _custom_rule_info(rule)
    return None


def explain_rule(rule_id, custom_rules=None):
    """Print one rule's detail for `scan --explain`. Returns exit code."""
    info = get_rule_info(rule_id, custom_rules)
    if info is None:
        valid = [r for r, _, _ in RULES]
        valid += [str(r.get("id", "")) for r in custom_rules or ()]
        close = difflib.get_close_matches(rule_id.strip().upper(), valid,
                                          n=3, cutoff=0.6)
        print(f"loophalt: unknown rule '{rule_id}'", file=sys.stderr)
        if close:
            print(f"did you mean: {', '.join(close)}?", file=sys.stderr)
        print("run `loophalt scan --rules` to list all rule IDs.",
              file=sys.stderr)
        return 2
    if not info["variants"]:
        print(f"loophalt: no metadata found for rule {info['id']} "
              "(internal error)", file=sys.stderr)
        return 2
    print(info["id"] + ("  (custom)" if info.get("custom") else ""))
    print(f"  Languages: {', '.join(info['languages'])}")
    print(f"  Severity: {info['severity']}")
    if info["cwe"]:
        print(f"  CWE: {info['cwe']} ({cwe_help_uri(info['cwe'])})")
    if info["description"]:
        print(f"  Description: {info['description']}")
    if len(info["variants"]) == 1:
        variant = info["variants"][0]
        print(f"  Title: {variant['title']}")
        print(f"  Why: {variant['why']}")
        print(f"  Fix: {variant['fix']}")
    else:
        for i, variant in enumerate(info["variants"], 1):
            print(f"  [{i}] {variant['title']} — {variant['severity']}")
            print(f"      Why: {variant['why']}")
            print(f"      Fix: {variant['fix']}")
    return 0


def rule_catalogue_entry(rule_id):
    """One machine-readable catalogue entry for a rule ID (issue #149).

    The five fields `scan --rules --json` emits, taken from the same
    source `--explain` uses: id, languages, severity and title (the
    first variant's, matching get_rule_info) and help_uri. Returns
    None when the ID is unknown or the rule has no metadata.
    """
    info = get_rule_info(rule_id)
    if info is None or not info["variants"]:
        return None
    return {"id": info["id"],
            "languages": info["languages"],
            "severity": info["severity"],
            "title": info["variants"][0]["title"],
            "help_uri": rule_help_uri(info["id"])}


def write_rules_json(out_path):
    """Write the rule catalogue (issue #149): one JSON object per
    built-in rule, in RULES order. Returns the path written."""
    catalogue = []
    for rule_id, _langs, _func in RULES:
        entry = rule_catalogue_entry(rule_id)
        if entry is not None:
            catalogue.append(entry)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(catalogue, fh, indent=2)
    return out_path


# ---------------------------------------------------------------------------
# Inline suppressions:
#   # loophalt: skip              -> every rule on the line
#   # loophalt: skip=SEC001,CRY003
#   // loophalt:ignore SEC001     -> space form, same effect ("ignore"
#                                    is an alias of "skip")
# A suppression comment may also sit on the line immediately ABOVE the
# finding (eslint disable-next-line style, issue #144): it silences the
# next line only, with the same id-list semantics, and stacks with a
# same-line comment (either one suppresses).
# ---------------------------------------------------------------------------

_SKIP_RE = re.compile(r"loophalt\s*:\s*(?:skip|ignore)\b(.*)",
                      re.IGNORECASE)
# Rule ids are LETTERS+DIGITS (SEC001) or underscore-joined words
# (ACME_CHECK): custom ids need not contain digits, so the token
# must not require them -- otherwise a digit-less id in skip=
# matches nothing and _suppressed() falls through to silencing
# the whole line.
_RULE_ID_TOKEN = re.compile(r"[A-Z]{2,}(?:_[A-Z0-9]+)+|[A-Z]{2,}[0-9]+")


def _suppressed(line, rule_id):
    """True when the line carries a loophalt skip/ignore comment that
    covers this rule."""
    m = _SKIP_RE.search(line)
    if not m:
        return False
    rest = m.group(1).strip().lstrip("=").strip()
    if not rest:
        return True  # bare skip/ignore silences every rule on the line
    ids = {t.upper() for t in _RULE_ID_TOKEN.findall(rest)}
    if not ids:
        return True  # free-text reason only ("ignore, because ...")
    return rule_id.upper() in ids


# ---------------------------------------------------------------------------
# Config file (.loophalt.json)
# ---------------------------------------------------------------------------

# Custom rule ids: uppercase, start with a letter (e.g. ACME001).
_CUSTOM_ID_RE = re.compile(r"[A-Z][A-Z0-9_]+$")


def _load_custom_rules(data, path):
    """Validate the `custom_rules` array from a config dict (issue #25).

    Returns a list of rule dicts {id, severity, languages, pattern
    (compiled), title, why, fix}. An invalid entry warns on stderr and
    is skipped — a broken custom rule must never kill a scan.
    """
    raw = data.get("custom_rules")
    if raw is None:
        return []
    if not isinstance(raw, list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"custom_rules {raw!r} (expected a list)", file=sys.stderr)
        return []
    known = {r for r, _, _ in RULES}
    langs = sorted(set(LANG_BY_EXT.values()))
    rules = []
    seen = set()
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            print(f"loophalt: warning: config {path}: ignoring invalid "
                  f"custom rule #{i} {entry!r} (expected an object)",
                  file=sys.stderr)
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not _CUSTOM_ID_RE.match(
                rid.strip().upper()):
            print(f"loophalt: warning: config {path}: ignoring custom "
                  f"rule #{i}: invalid id {rid!r} (use uppercase "
                  f"letters/digits, e.g. ACME001)", file=sys.stderr)
            continue
        rid = rid.strip().upper()
        label = f"custom rule {rid}"
        if rid in known:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: id collides with a built-in rule",
                  file=sys.stderr)
            continue
        if rid in seen:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: duplicate id", file=sys.stderr)
            continue
        severity = entry.get("severity", "medium")
        if not isinstance(severity, str) \
                or severity.strip().lower() not in SEV_ORDER:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: invalid severity {severity!r} (choose "
                  f"from critical, high, medium)", file=sys.stderr)
            continue
        severity = severity.strip().lower()
        entry_langs = entry.get("languages")
        if entry_langs is None:
            entry_langs = langs
        elif not isinstance(entry_langs, list) or not entry_langs \
                or any(not isinstance(x, str)
                       or x.strip().lower() not in langs
                       for x in entry_langs):
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: invalid languages {entry_langs!r} "
                  f"(choose from {', '.join(langs)})", file=sys.stderr)
            continue
        else:
            entry_langs = [x.strip().lower() for x in entry_langs]
        pattern = entry.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: missing or invalid 'pattern'",
                  file=sys.stderr)
            continue
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: invalid regex {pattern!r}: {exc}",
                  file=sys.stderr)
            continue
        title = entry.get("title", rid)
        why = entry.get("why", "")
        fix = entry.get("fix", "")
        if not isinstance(title, str) or not isinstance(why, str) \
                or not isinstance(fix, str):
            print(f"loophalt: warning: config {path}: ignoring "
                  f"{label}: 'title', 'why' and 'fix' must be strings",
                  file=sys.stderr)
            continue
        seen.add(rid)
        rules.append({"id": rid, "severity": severity,
                      "languages": entry_langs, "pattern": compiled,
                      "title": title, "why": why, "fix": fix})
    return rules


def load_config(explicit_path, root):
    """Load scan config: {"exclude": [...], "disable": [rule ids],
    "severity": {rule id: level}, "custom_rules": [...]}.

    --config wins; otherwise a .loophalt.json in the scanned root (or
    the scanned file's directory) is picked up automatically. A broken
    config warns on stderr and is ignored — a scan must never die
    because of its config file.
    """
    path = explicit_path
    if not path:
        base = root if os.path.isdir(root) else os.path.dirname(
            os.path.abspath(root))
        cand = os.path.join(base, ".loophalt.json")
        if not os.path.isfile(cand):
            legacy = os.path.join(base, ".loophole.json")
            if os.path.isfile(legacy):
                cand = legacy
        path = cand if os.path.isfile(cand) else None
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"loophalt: warning: cannot read config {path}: {exc}",
              file=sys.stderr)
        return {}
    if not isinstance(data, dict):
        print(f"loophalt: warning: config {path} is not a JSON object",
              file=sys.stderr)
        return {}
    cfg = {"exclude": [], "disable": set(), "severity": {},
           "custom_rules": []}
    if "exclude" in data and not isinstance(data["exclude"], list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"exclude {data['exclude']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("exclude"), list):
        cfg["exclude"] = [str(x) for x in data["exclude"]]
    if "disable" in data and not isinstance(data["disable"], list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"disable {data['disable']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("disable"), list):
        cfg["disable"] = {str(x).upper() for x in data["disable"]}
    # Load custom rules before the severity block: an override may
    # target a custom id, and it is not an "unknown rule" (issue #25).
    cfg["custom_rules"] = _load_custom_rules(data, path)
    if "severity" in data and not isinstance(data["severity"], dict):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"severity {data['severity']!r} (expected an object)",
              file=sys.stderr)
    elif isinstance(data.get("severity"), dict):
        known = {r for r, _, _ in RULES} | \
            {r["id"] for r in cfg["custom_rules"]}
        for rid, level in data["severity"].items():
            rule = str(rid).upper()
            norm = str(level).strip().lower()
            if rule not in known:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"unknown rule {rule}", file=sys.stderr)
            elif norm in SEV_ORDER:
                cfg["severity"][rule] = norm
            else:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"invalid severity {level!r} for rule "
                      f"{rule} (choose from critical, high, "
                      f"medium)", file=sys.stderr)
    return cfg


def load_ignore_patterns(root):
    """Read .loophaltignore from the scanned root (or the scanned
    file's directory): gitignore-style patterns, one per line. Blank
    lines and '#' comments are ignored. A leading '!' negates a
    pattern (see ignore_match): the last matching pattern wins. A
    broken file warns on stderr and is ignored — a scan must never
    die because of its ignore file. Returns the pattern list (empty
    when no file exists).
    """
    base = root if os.path.isdir(root) else os.path.dirname(
        os.path.abspath(root))
    path = os.path.join(base, ".loophaltignore")
    if not os.path.isfile(path):
        legacy = os.path.join(base, ".loopholeignore")
        if os.path.isfile(legacy):
            path = legacy
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        print(f"loophalt: warning: cannot read ignore file {path}: {exc}",
              file=sys.stderr)
        return []
    patterns = []
    for line in lines:
        pat = line.strip()
        if not pat or pat.startswith("#"):
            continue
        patterns.append(pat)
    return patterns


def _single_match(rel, parts, pat):
    """True if one gitignore-style pattern (without a leading '!')
    matches a '/'-separated path relative to the scanned root.

    - 'name' matches a file or directory name at any depth.
    - 'path/' matches everything under that directory.
    - '*', '?' globs match a path component ('*.min.js') or, when the
      pattern contains '/', the relative path ('generated/*').
    """
    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return rel == prefix or rel.startswith(prefix + "/")
    if "/" not in pat:
        if "*" in pat or "?" in pat:
            return any(fnmatch.fnmatch(p, pat) for p in parts)
        return pat in parts
    return fnmatch.fnmatch(rel, pat)


def ignore_match(rel, patterns):
    """True if a gitignore-style pattern matches a '/'-separated
    path relative to the scanned root, with the last matching pattern
    winning.

    - 'name' matches a file or directory name at any depth.
    - 'path/' matches everything under that directory.
    - '*', '?' globs match a path component ('*.min.js') or, when the
      pattern contains '/', the relative path ('generated/*').
    - '!pattern' negates: a path matching a '!' pattern is re-included
      unless a later ignore pattern matches it again.
    """
    parts = rel.split("/")
    ignored = False
    for pat in patterns:
        negate = pat.startswith("!")
        if negate:
            pat = pat[1:]
            if not pat:
                continue
        if _single_match(rel, parts, pat):
            ignored = not negate
    return ignored


def _negation_may_match(rel, patterns):
    """True if a '!' pattern could re-include a file at or under
    directory `rel` (a '/'-separated path relative to the scanned
    root), so the directory must still be walked instead of pruned.

    Conservative on purpose: a bare name pattern matches at any depth,
    and a path pattern counts whenever its components overlap the
    directory's path (globs included). Walking a little extra never
    misses a negated file; the per-file check in iter_source_files
    still skips everything that stays ignored.
    """
    rel_parts = rel.split("/")
    for pat in patterns:
        if not pat.startswith("!"):
            continue
        neg = pat[1:]
        if not neg:
            continue
        if neg.endswith("/"):
            prefix = neg.rstrip("/")
            if (rel == prefix or rel.startswith(prefix + "/")
                    or prefix.startswith(rel + "/")):
                return True
            continue
        if "/" not in neg:
            return True
        neg_parts = neg.split("/")
        if all(rp == np or fnmatch.fnmatch(rp, np)
               or fnmatch.fnmatch(np, rp)
               for rp, np in zip(rel_parts, neg_parts)):
            return True
    return False


def _count_scannable(path):
    """Count scannable source files under a directory (for the
    ignored tally when an ignored directory is pruned from the walk)."""
    n = 0
    for _dirpath, _dirnames, filenames in os.walk(path):
        for fn in filenames:
            if detect_lang(os.path.join(_dirpath, fn)):
                n += 1
    return n


SKIP_SNIFF_BYTES = 8192
DEFAULT_MAX_SIZE_KB = 1024


def utf16_encoding(sniff):
    """The UTF-16 codec `sniff` is written in, or None for anything else.

    UTF-16 text is NUL-dense — every ASCII character carries a \\x00
    partner — so the plain "a NUL means binary" test threw away
    perfectly ordinary Windows-authored source (issue #227).

    A BOM is decisive. Without one, ASCII-range text still keeps its
    NUL in the same half of every two-byte code unit, which no real
    binary format does across a whole 8 KB window; requiring that half
    to be entirely NUL and the other half to hold none keeps images and
    compiled output on the binary side.
    """
    if sniff.startswith(b"\xff\xfe\x00\x00"):
        return None  # UTF-32LE: a UTF-16 BOM by prefix, but not UTF-16
    if sniff.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"  # the codec reads the BOM and strips it
    pairs = sniff[:len(sniff) - len(sniff) % 2]
    if len(pairs) < 2 or b"\x00" not in pairs:
        return None
    lead, trail = pairs[0::2], pairs[1::2]
    if 0 not in lead and trail.count(0) == len(trail):
        return "utf-16-le"
    if 0 not in trail and lead.count(0) == len(lead):
        return "utf-16-be"
    return None


def read_text(path):
    """A file's text, decoding UTF-16 when that is what it holds.

    Anything else is read as UTF-8 with replacement, as before.
    """
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw.decode(utf16_encoding(raw[:SKIP_SNIFF_BYTES]) or "utf-8",
                      errors="replace")


def skip_reason(path, max_size_kb=None):
    """Why a file must not be scanned, or None when it should be.

    A file is skipped when its first 8 KB contain a NUL byte that is
    not UTF-16 text (binary) or when it is larger than max_size_kb
    kilobytes. max_size_kb of None means the default (1024 KB); 0
    disables the size cap. Binary files are always skipped. Unreadable
    files are not skipped here — scan_file() already returns no
    findings for those.
    """
    if max_size_kb is None:
        max_size_kb = DEFAULT_MAX_SIZE_KB
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if max_size_kb > 0 and size > max_size_kb * 1024:
        return "oversized"
    try:
        with open(path, "rb") as fh:
            sniff = fh.read(SKIP_SNIFF_BYTES)
    except OSError:
        return None
    if b"\x00" in sniff and not utf16_encoding(sniff):
        return "binary"
    return None


_rule_errors = []  # (rule_id, path) for every rule that raised this run


def scan_file(path, config=None, max_size_kb=None):
    """Scan one file. Returns a list of Findings.

    Binary files and files larger than max_size_kb kilobytes are
    skipped and return no findings; see skip_reason(). max_size_kb
    defaults to 1024; 0 disables the size cap.
    """
    if skip_reason(path, max_size_kb):
        return []
    lang = detect_lang(path)
    if not lang:
        return []
    try:
        lines = read_text(path).splitlines()
    except OSError:
        return []
    disabled = config.get("disable", ()) if config else ()
    overrides = config.get("severity", {}) if config else {}
    ctx = Ctx(path, lang, lines)
    findings = []
    for rule_id, langs, func in RULES:
        if lang in langs and rule_id not in disabled:
            try:
                findings.extend(func(ctx))
            except Exception as exc:
                # a broken rule must never kill a scan; the failure is
                # counted in the JSON summary and, with LOOPHALT_DEBUG
                # set, reported on stderr (issue #103)
                _rule_errors.append((rule_id, path))
                if os.environ.get("LOOPHALT_DEBUG"):
                    print(f"loophalt: rule {rule_id} raised "
                          f"{type(exc).__name__}: {exc} on {path}",
                          file=sys.stderr)
                continue
    # user-defined custom rules from .loophalt.json (issue #25):
    # one regex hit per line, exactly like a built-in regex rule, and
    # honoring `disable` plus the severity overrides below.
    for rule in (config.get("custom_rules", ()) if config else ()):
        if lang in rule["languages"] and rule["id"] not in disabled:
            findings.extend(regex_rule(
                ctx, rule["id"], rule["severity"], rule["title"],
                {lang: [rule["pattern"]]}, rule["why"], rule["fix"]))
    # config severity overrides (before sorting / suppression)
    for f in findings:
        if f.rule_id in overrides:
            f.severity = overrides[f.rule_id]
            f._threshold_severity = f.severity
    # honor inline suppressions:  # loophalt: skip  /  loophalt:ignore ID
    # on the finding's own line, or on the line immediately above it
    # (eslint disable-next-line style, issue #144). The two forms stack
    # (either one suppresses), and a comment above a non-finding line
    # only reaches the next line, so it never leaks two lines down.
    findings = [f for f in findings
                if not _suppressed(lines[f.line - 1], f.rule_id)
                and not (f.line > 1
                         and _suppressed(lines[f.line - 2], f.rule_id))]
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.path, f.line))
    return findings


def iter_source_files(root, excludes, ignore_patterns=None, stats=None):
    """Yield scannable files under root. Directory names in `excludes`
    (plus the built-ins) are pruned; file paths matching an exclude
    glob are skipped. Patterns from .loophaltignore are applied the
    same way — ignored directories are pruned and their scannable
    files counted in stats["ignored"], ignored files are skipped and
    counted too. A file passed directly on the command line follows
    the same policy (issue #155): it is skipped — and counted — when
    it matches .loophaltignore or an exclude glob, instead of
    bypassing them. An ignored directory that may contain a negated
    ('!pattern') descendant is still walked, so the negated files can
    be re-included while the rest stay ignored.
    """
    excluded = set(DEFAULT_EXCLUDES) | set(excludes or [])
    ignore_patterns = ignore_patterns or []
    if os.path.isfile(root):
        # An explicitly passed file follows the same ignore/exclude
        # policy as a directory walk (issue #155): the ignore file is
        # read from the file's own directory (see
        # load_ignore_patterns), so the pattern is matched against the
        # file's name relative to that directory.
        if detect_lang(root):
            base = os.path.dirname(os.path.abspath(root))
            rel = os.path.relpath(root, base)
            if not any(fnmatch.fnmatch(rel, pat)
                       or fnmatch.fnmatch(os.path.basename(root), pat)
                       for pat in (excludes or [])):
                if not (ignore_patterns
                        and ignore_match(rel, ignore_patterns)):
                    yield root
                elif stats is not None:
                    stats["ignored"] += 1
        return
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        keep = []
        for d in dirnames:
            rel = d if rel_dir == "." else rel_dir + "/" + d
            if d in excluded or d.startswith("."):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if _negation_may_match(rel, ignore_patterns):
                    # a negated file may live under this directory:
                    # walk it and let the per-file check decide
                    keep.append(d)
                    continue
                if stats is not None:
                    stats["ignored"] += _count_scannable(
                        os.path.join(dirpath, d))
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if not detect_lang(p):
                continue
            rel = os.path.relpath(p, root)
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fn, pat)
                   for pat in (excludes or [])):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if stats is not None:
                    stats["ignored"] += 1
                continue
            yield p


def _finding_from_dict(d):
    """Rebuild a Finding from its to_dict() form, or None if malformed."""
    if not isinstance(d, dict):
        return None
    try:
        # A stored per-finding CWE override (e.g. COOKIE001 CWE-1004)
        # is restored only if well-formed; anything else falls back
        # to the rule's CWE, so a tampered cache cannot inject a
        # bogus CWE into a finding.
        cwe = d.get("cwe")
        if not isinstance(cwe, str) or not _CWE_ID_RE.match(cwe):
            cwe = None
        # Restore the taint trace (wave 2) so parallel/cache-rebuilt
        # findings serialize byte-identically to in-process ones.
        trace = None
        raw_trace = d.get("taint_trace")
        if isinstance(raw_trace, list):
            hops = []
            for hop in raw_trace:
                if isinstance(hop, dict) and isinstance(hop.get("line"), int) \
                        and isinstance(hop.get("step"), str):
                    hops.append((hop["line"], hop["step"]))
            trace = hops or None
        return Finding(d["rule_id"], d["severity"], d["title"], d["path"],
                       d["line"], d["snippet"], d["why"], d["fix"],
                       d.get("taint_flow"), cwe=cwe, trace=trace)
    except (KeyError, TypeError):
        return None


def _file_cache_key(path):
    """Fingerprint a file for the cache: path is the dict key; the value
    is size + mtime + SHA-256 of the contents. Any content change — even
    one that keeps size and mtime — changes the hash, so a stale entry
    can never be served. Returns None when the file cannot be read."""
    try:
        st = os.stat(path)
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "sha256": digest}


def _config_fingerprint(config):
    """Hash of the scan config, so a changed config (disabled rules,
    severity overrides) invalidates the whole cache.

    The fingerprint must be deterministic across processes: load_config
    stores ``disable`` as a set, and ``str(set)`` — which json.dumps
    falls back to via ``default=str`` — orders elements by the
    per-process hash seed, so the same config hashed differently on
    every run and the cache was silently discarded. Sets are therefore
    normalised to sorted lists before serialising."""
    def _stable(value):
        if isinstance(value, (set, frozenset)):
            return sorted(_stable(v) for v in value)
        if isinstance(value, dict):
            return {k: _stable(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [_stable(v) for v in value]
        return value

    blob = json.dumps(_stable(config or {}), sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def load_cache(path, config_hash):
    """Load a cache file. Returns {file_path: entry} or {} on any doubt:
    missing/unreadable/corrupt file, a version mismatch (a Loophalt
    upgrade invalidates old entries automatically) or a config change."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if (data.get("tool") != "loophalt" or data.get("version") != VERSION
            or data.get("cache_version") != CACHE_VERSION):
        return {}
    if data.get("config") != config_hash:
        return {}
    entries = data.get("entries")
    return entries if isinstance(entries, dict) else {}


def save_cache(path, entries, config_hash):
    """Write the cache atomically (temp file + rename in the same
    directory). A cache that cannot be written is a warning, never a
    failed scan."""
    data = {"tool": "loophalt", "version": VERSION,
            "cache_version": CACHE_VERSION,
            "config": config_hash, "entries": entries}
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, path)
    except OSError as exc:
        print(f"loophalt: cannot write cache {path}: {exc}",
              file=sys.stderr)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _dedupe_findings(findings):
    """Collapse exact duplicate findings, keeping the first occurrence.

    Two rules — or a pattern check and a taint check inside one rule —
    can flag the same construct, so the same finding may be emitted
    twice. The key is (path, line, rule_id, title, snippet, taint):
    identical findings collapse to one, while two genuinely different
    messages from the same rule on the same line are kept. Baseline
    keys are (rule_id, path, snippet), so non-duplicate findings keep
    exactly the same keys as before.
    """
    seen = {}
    deduped = []
    for f in findings:
        # Compare resolved paths so "proj/x.py" and "./proj/x.py" match.
        # Compare normalised absolute paths so "proj/x.py", "./proj/x.py"
        # and the absolute path match. Symlinks are not resolved: a file
        # and a symlink to it in one root stay distinct, as before.
        key = (os.path.abspath(f.path), f.line, f.rule_id, f.title,
               f.snippet, f.taint)
        if key in seen:
            # Issue #198: keep the threshold severity in sync with the
            # displayed severity. The copy kept is the first occurrence,
            # so the exit code must agree with what the report shows
            # instead of firing on a severity hidden in a duplicate.
            continue
        seen[key] = len(deduped)
        deduped.append(f)
    return deduped


def _scan_file_job(job):
    """Scan one file in a worker process (issue #28).

    job is (path, config, max_size_kb). Returns ([finding dicts],
    [(rule_id, path), ...]): dicts, not Finding objects, so nothing
    unpicklable crosses the process boundary, and the rule errors the
    worker recorded — its own _rule_errors is invisible to the parent,
    so the delta is returned explicitly. Findings round-trip through
    to_dict()/_finding_from_dict() exactly like cache entries, so the
    parent rebuilds identical objects (including per-finding CWE
    overrides). The worker's _rule_errors is trimmed back after each
    job so a reused worker does not accumulate entries.
    """
    path, config, max_size_kb = job
    before = len(_rule_errors)
    try:
        findings = scan_file(path, config, max_size_kb)
    finally:
        errors = _rule_errors[before:]
        del _rule_errors[before:]
    return [f.to_dict() for f in findings], errors


def _scan_files_parallel(todo, jobs, max_size_kb):
    """Scan todo [(path, config, eff, key), ...] in a process pool.

    Returns [(finding dicts, rule errors), ...] in todo order, so the
    caller's findings list — and the dedupe that follows — see the
    files in exactly the order a sequential scan would. Returns None
    when no pool could be started (a platform without fork, a
    restricted sandbox), in which case the caller scans sequentially
    and the results are still identical.
    """
    workers = max(1, min(jobs, len(todo)))
    try:
        ctx = multiprocessing.get_context("fork")
        with ctx.Pool(processes=workers) as pool:
            return pool.map(
                _scan_file_job,
                [(p, c, max_size_kb) for p, c, _e, _k in todo])
    except Exception as exc:
        print(f"loophalt: --jobs {jobs} unavailable ({exc}); "
              f"scanning sequentially", file=sys.stderr)
        return None


def _scan_roots(plan, excludes, cache_path=None, stats=None,
                max_size_kb=None, jobs=1):
    """Scan several roots; returns (findings, ignored_count).

    plan is a list of (root, config, ignore_patterns) — one entry per
    scan root, so each root keeps its own .loophalt.json and
    .loophaltignore. --exclude and each config's 'exclude' combine
    with the ignore patterns, as in scan_path.

    Binary files and files larger than max_size_kb kilobytes (see
    skip_reason(); default 1024, 0 disables the cap) are skipped
    before any cache lookup and counted in stats["skipped"], under
    their own counter so the count stays distinguishable from the
    .loophaltignore tally in stats["ignored"].

    A file reachable through two roots is scanned under each root's
    own config and ignore policy, so the result is the union of the
    separate runs regardless of root order; findings are deduplicated
    afterwards, so a shared file is still reported once. The copy
    kept is the one from the first root in argument order, so its
    reported severity (after that root's .loophalt.json overrides) is
    the one shown, and --fail-on is decided from that shown severity,
    so the exit code agrees with the report (issue #198). When two
    roots share the same effective config, the file is scanned once:
    the later root reuses the earlier root's results. Within one
    root every spelling is scanned, so a file and a symlink to it are
    both reported, exactly as a single-path scan did before.

    The --cache is loaded once and saved once, so entries from every
    root survive. A single-root scan fingerprints the config object
    itself, exactly as before, so an existing warm cache stays valid.
    A multi-root scan fingerprints the ordered (root, config) pairs,
    so moving a file between roots — same config sequence, different
    owner — invalidates the cache instead of restoring findings
    produced under the old owner. Each cache entry also records the
    effective config it was produced under, and an entry is only
    reused while that config still applies to the file. stats, when
    given, gains stats["cached"] and stats["scanned"] (totals across
    roots) and stats["ignored"] sums the ignored-file tallies of all
    roots.

    With jobs > 1 (issue #28), files needing a fresh scan are handed
    to a process pool instead of being scanned in the loop; cache
    restores, skip checks and the cross-root reuse above still happen
    in the main process, and pool results are collected in file
    order, so the findings list the dedupe and final sort see is
    exactly the one a sequential scan produces. jobs of 0 means one
    worker per CPU; report/baseline/JSON assembly stays in the main
    process either way.
    """
    findings = []
    if stats is None:
        stats = {"ignored": 0}
    stats.setdefault("ignored", 0)
    stats.setdefault("skipped", 0)
    cache = {}
    config_hash = None
    cache_abs = os.path.abspath(cache_path) if cache_path else None
    if cache_path:
        if len(plan) == 1:
            # The config object itself, as before: an existing warm
            # single-path cache stays valid after the upgrade.
            config_hash = _config_fingerprint(plan[0][1])
        else:
            # Root identity rides along with each config, so a change
            # of root ownership invalidates the cache instead of
            # restoring findings produced under the old owner.
            config_hash = _config_fingerprint(
                [[os.path.abspath(root), cfg]
                 for root, cfg, _pats in plan])
        cache = load_cache(cache_path, config_hash)
    kept = {}  # entries for files seen on this run only (prunes deletions)
    # resolved path -> config fingerprints it was scanned under by
    # earlier roots; a later root with the same config reuses those
    # results, a later root with another config scans it again.
    seen_cfg = {}
    cached = 0
    scanned = 0
    todo = []  # (path, config, eff, key) needing a fresh scan, in order
    for root, config, ignore_patterns in plan:
        eff = _config_fingerprint(config)
        root_excludes = list(excludes or [])
        if config:
            root_excludes += config.get("exclude", [])
        root_seen = set()  # resolved paths scanned under this root
        for path in sorted(iter_source_files(root, root_excludes,
                                             ignore_patterns, stats)):
            if cache_abs and os.path.abspath(path) == cache_abs:
                continue  # never scan the cache file itself
            if skip_reason(path, max_size_kb):
                # Checked before the cache lookup so a skipped file is
                # never hashed, cached, or counted as scanned.
                stats["skipped"] += 1
                continue
            resolved = os.path.realpath(path)
            if eff in seen_cfg.get(resolved, ()):
                # Already scanned under an earlier root with the same
                # effective config: the findings would be identical.
                continue
            root_seen.add(resolved)
            scanned += 1
            key = _file_cache_key(path) if cache_path else None
            entry = cache.get(path) if key is not None else None
            if (isinstance(entry, dict) and entry.get("key") == key
                    and entry.get("cfg", eff) == eff
                    and isinstance(entry.get("findings"), list)):
                restored = [_finding_from_dict(d)
                            for d in entry["findings"]]
                if all(f is not None for f in restored):
                    findings.extend(restored)
                    kept[path] = entry
                    cached += 1
                    continue
            todo.append((path, config, eff, key))
        for resolved in root_seen:
            seen_cfg.setdefault(resolved, set()).add(eff)
    if jobs is None:
        jobs = 1
    if jobs == 0:
        jobs = os.cpu_count() or 1
    parallel = None
    if jobs > 1 and len(todo) > 1:
        parallel = _scan_files_parallel(todo, jobs, max_size_kb)
    if parallel is None:
        for path, config, eff, key in todo:
            fresh = scan_file(path, config, max_size_kb)
            findings.extend(fresh)
            if cache_path and key is not None:
                kept[path] = {"key": key, "cfg": eff,
                              "findings": [f.to_dict() for f in fresh]}
    else:
        # Results arrive in todo order, so findings, _rule_errors and
        # cache entries are assembled exactly as the sequential loop
        # above would have done.
        for (path, _config, eff, key), (dicts, errors) in zip(
                todo, parallel):
            _rule_errors.extend(errors)
            fresh = [f for f in (_finding_from_dict(d) for d in dicts)
                     if f is not None]
            findings.extend(fresh)
            if cache_path and key is not None:
                kept[path] = {"key": key, "cfg": eff, "findings": dicts}
    if cache_path:
        save_cache(cache_path, kept, config_hash)
    stats["cached"] = cached
    stats["scanned"] = scanned
    findings = _dedupe_findings(findings)
    findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.path, f.line))
    return findings, stats["ignored"]


def scan_path(root, excludes, config=None, ignore_patterns=None,
              cache_path=None, stats=None, max_size_kb=None, jobs=1):
    """Scan root; returns (findings, ignored_count). --exclude and
    config 'exclude' combine with .loophaltignore patterns.

    Binary files and files larger than max_size_kb kilobytes (see
    skip_reason(); default 1024, 0 disables the cap) are skipped
    before any cache lookup and counted in stats["skipped"], under
    their own counter so the count stays distinguishable from the
    .loophaltignore tally in stats["ignored"].

    With cache_path, repeat scans reuse stored findings for files whose
    fingerprint (size + mtime + content hash) is unchanged; anything
    else is rescanned. Cached findings are the raw per-file results,
    so baseline and severity filtering — applied by the caller, after
    this returns — behave exactly as for fresh findings. stats, when
    given, gains stats["cached"], the number of files served from the
    cache. Without --cache, behaviour is unchanged.

    jobs > 1 scans files with a process pool (issue #28); 0 means one
    worker per CPU. Results are identical at any job count.
    """
    return _scan_roots([(root, config, ignore_patterns)], excludes,
                       cache_path, stats, max_size_kb=max_size_kb,
                       jobs=jobs)


# ---------------------------------------------------------------------------
# Output: terminal
# ---------------------------------------------------------------------------

def print_report(findings, color, min_sev="medium"):
    sev_ok = lambda s: SEV_ORDER[s] <= SEV_ORDER[min_sev]
    shown = [f for f in findings if sev_ok(f.severity)]
    if not shown:
        print(color.green("✓ No loophalts found."))
        return
    counts = {}
    for f in shown:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(
        f"{sev_color(color, s)(str(counts.get(s, 0)) + ' ' + s)}"
        for s in SEVERITIES if counts.get(s))
    print(color.bold(f"Loophalt found {len(shown)} issue(s): {summary}\n"))
    for sev in SEVERITIES:
        group = sorted((f for f in shown if f.severity == sev),
                       key=lambda f: (-f.priority_score(), f.path, f.line))
        if not group:
            continue
        print(sev_color(color, sev)(f"── {sev.upper()} ({len(group)}) " +
                                   "─" * 50))
        for f in group:
            print(f"  {color.bold(f.rule_id)} {f.title} "
                  f"{color.dim('[' + f.priority_band() + ']')}")
            print(f"  {color.dim(f.path)}:{color.bold(str(f.line))}")
            print(f"  {color.dim('›')} {f.snippet}")
            if f.taint:
                print(f"  {color.red('taint:')} {f.taint}")
            if f.trace:
                hops = " → ".join("line %d (%s)" % (ln, label)
                                   for ln, label in f.trace)
                print(f"  {color.red('trace:')} {hops}")
            print(f"  {color.dim('why:')} {f.why}")
            print(f"  {color.green('fix:')} {f.fix}\n")


# ---------------------------------------------------------------------------
# Output: GitHub workflow-command annotations (issue #27)
# ---------------------------------------------------------------------------

def _escape_workflow_data(text):
    """Escape message data for a GitHub workflow command.

    The workflow-command spec escapes ``%`` first, then carriage
    return and line feed.
    """
    return (text.replace("%", "%25")
                .replace("\r", "%0D")
                .replace("\n", "%0A"))


def _escape_workflow_property(text):
    """Escape a workflow-command property value.

    Properties escape ``%``, ``\r`` and ``\n`` like message data, plus
    ``:`` and ``,`` — which would otherwise end the property list.
    The ``%`` step runs first (via _escape_workflow_data) so the
    ``%`` introduced by e.g. ``%3A`` is not escaped a second time.
    """
    return (_escape_workflow_data(text)
            .replace(":", "%3A")
            .replace(",", "%2C"))


_ANNOTATION_COMMAND = {"critical": "error", "high": "error",
                       "medium": "warning"}


def annotation_line(finding):
    """One workflow command for a finding, e.g.::

        ::error file=app.py,line=3,title=SEC002::Hardcoded password — ...

    Critical/high findings become ``::error``, medium ones
    ``::warning`` — the same mapping write_sarif uses for SARIF
    levels. The message is the rule title plus the offending source
    line, with workflow-command escaping applied.
    """
    command = _ANNOTATION_COMMAND[finding.severity]
    props = ("file=" + _escape_workflow_property(finding.path) +
             ",line=" + str(finding.line) +
             ",title=" + _escape_workflow_property(finding.rule_id))
    message = _escape_workflow_data(
        f"{finding.title} — {finding.snippet}")
    return f"::{command} {props}::{message}"


def print_annotations(findings, min_sev="medium"):
    """Print one workflow command per finding (issue #27).

    Replaces the human report when ``--format annotations`` is used,
    so a GitHub Actions step annotates the PR diff with no SARIF
    upload step. The ``--severity`` filter applies exactly as it
    does to the human report, and the exit code is unchanged.
    """
    sev_ok = lambda s: SEV_ORDER[s] <= SEV_ORDER[min_sev]
    for f in findings:
        if sev_ok(f.severity):
            print(annotation_line(f))


# ---------------------------------------------------------------------------
# Output: JSON / SARIF
# ---------------------------------------------------------------------------

def write_json(findings, out_path, ignored=0, cached=0, skipped=0,
               rule_errors=0):
    data = {
        "tool": "loophalt",
        "version": VERSION,
        "findings": [f.to_dict() for f in findings],
        "summary": {
            s: sum(1 for f in findings if f.severity == s)
            for s in SEVERITIES
        },
    }
    data["summary"]["ignored"] = ignored
    data["summary"]["cached"] = cached
    data["summary"]["skipped"] = skipped
    data["summary"]["rule_errors"] = rule_errors
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return out_path


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning"}


def write_sarif(findings, out_path, custom_rules=None):
    """SARIF 2.1.0 report.

    The `rules` array carries full metadata for EVERY rule in RULES —
    shortDescription, fullDescription (why), help (fix), helpUri and
    defaultConfiguration — even when a scan finds nothing, so code
    scanning always shows a complete rule card. The rule functions
    stay the single source of truth: metadata is re-read from their
    own literals via _load_all_rule_meta(). Multi-variant rules (e.g.
    DESER001, XSS005) use their first variant for the rule card; each
    individual result still carries its own variant's title and fix
    in its message text. Custom rules from .loophalt.json (issue #25)
    get a rule card too, marked with "custom": true.

    CWE (Issue #31): the run also carries a `taxonomies` component
    named "CWE" with one taxa entry per distinct CWE used by the
    rules (SARIF 2.1.0 reserves `run.taxonomies` for standard
    taxonomies; `tool.driver.taxa` is for tool-defined ones). Every
    rule entry links to its CWE via `properties.cwe` and a
    `relationships` target (guid + index into the taxonomy's taxa),
    and each result carries the same reference in its own `taxa`, so
    a CWE is visible per finding as well as per rule.
    """
    meta = _load_all_rule_meta()
    taxa_pairs = cwe_taxa(findings)
    taxa_index = {cwe: i for i, (cwe, _entry) in enumerate(taxa_pairs)}
    cwe_taxonomy = {"name": "CWE", "guid": _CWE_TAXONOMY_GUID,
                    "taxa": [entry for _cwe, entry in taxa_pairs]}
    rules = []
    for rid, _langs, _fn in RULES:
        variants = meta.get(rid, [])
        cwe = rule_cwe(rid)
        entry = {"id": rid, "helpUri": rule_help_uri(rid)}
        if variants:
            first = variants[0]
            entry["name"] = first["title"]
            entry["shortDescription"] = {"text": first["title"]}
            entry["fullDescription"] = {"text": first["why"]}
            entry["help"] = {"text": first["fix"]}
            entry["defaultConfiguration"] = {
                "level": _SARIF_LEVEL[first["severity"]]}
            entry["properties"] = {"severity": first["severity"]}
        else:
            # No metadata could be extracted for this rule; keep the
            # bare stub (with its doc link) rather than dropping it.
            entry["name"] = rid
            entry["shortDescription"] = {"text": rid}
            entry["properties"] = {}
        if cwe:
            entry["properties"]["cwe"] = cwe
            entry["relationships"] = [{
                "target": {"id": cwe, "index": taxa_index[cwe],
                           "toolComponent": {"guid": _CWE_TAXONOMY_GUID}},
                "kinds": ["relevant"],
            }]
        rules.append(entry)
    for rule in custom_rules or []:
        entry = {"id": rule["id"], "helpUri": rule_help_uri(rule["id"]),
                 "name": rule["title"],
                 "shortDescription": {"text": rule["title"]},
                 "defaultConfiguration": {
                     "level": _SARIF_LEVEL[rule["severity"]]},
                 "properties": {"severity": rule["severity"],
                                "custom": True}}
        if rule["why"]:
            entry["fullDescription"] = {"text": rule["why"]}
        if rule["fix"]:
            entry["help"] = {"text": rule["fix"]}
        rules.append(entry)
    level = _SARIF_LEVEL

    def _result(f):
        loc = {"physicalLocation": {
            "artifactLocation": {"uri": f.path},
            "region": {"startLine": f.line,
                       "snippet": {"text": f.snippet}},
        }}
        # partialFingerprints let GitHub code scanning track a finding
        # across runs and line moves (Semgrep/CodeQL both emit them).
        # Keyed on rule + file + the line's own text, not its number,
        # so unrelated edits above the finding do not churn it.
        fp = hashlib.sha1(
            ("%s|%s|%s" % (f.rule_id, f.path, f.snippet.strip()))
            .encode("utf-8", "replace")).hexdigest()
        r = {
            "ruleId": f.rule_id,
            "level": level[f.severity],
            "message": {"text": f"{f.title} — {f.fix}"},
            "taxa": [{"id": f.cwe, "index": taxa_index[f.cwe],
                      "toolComponent": {"guid": _CWE_TAXONOMY_GUID}}]
            if f.cwe else [],
            "locations": [loc],
            "partialFingerprints": {"loophalt/v1": fp},
            "properties": {"priority": f.priority_score(),
                           "priorityBand": f.priority_band()},
        }
        if f.taint:
            # The engine already walks the taint path; surface it as a
            # SARIF codeFlow so code scanning can render the flow. With
            # a line-numbered trace, each hop becomes a threadFlow
            # location; without one, the sink location alone is used.
            if f.trace:
                flow_locs = [{
                    "location": {"physicalLocation": {
                        "artifactLocation": {"uri": f.path},
                        "region": {"startLine": ln},
                    }},
                    "kinds": ["taint"],
                    "importance": "essential" if k == len(f.trace) - 1
                    else "important",
                    "state": {"step": {"text": label}},
                } for k, (ln, label) in enumerate(f.trace)]
            else:
                flow_locs = [{
                    "location": loc,
                    "kinds": ["sink"],
                    "importance": "essential",
                }]
            r["codeFlows"] = [{
                "message": {"text": "Taint flow: %s" % f.taint},
                "threadFlows": [{
                    "id": "taint",
                    "message": {"text": f.taint},
                    "locations": flow_locs,
                }],
            }]
        return r

    results = [_result(f) for f in findings]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Loophalt",
                "version": VERSION,
                "informationUri": RULE_DOC_URL,
                "rules": rules,
            }},
            "taxonomies": [cwe_taxonomy],
            "results": results,
        }],
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, indent=2)
    return out_path


# ---------------------------------------------------------------------------
# Output: HTML report (single file, inline CSS, no external assets)
# ---------------------------------------------------------------------------

_HTML_CSS = (
    "body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:"
    "60rem;padding:0 1rem;color:#1a1a1a}h1{font-size:1.5rem}"
    ".summary{color:#555}.finding{border:1px solid #ddd;border-left:"
    "6px solid #999;border-radius:4px;padding:.6rem 1rem;margin:.8rem 0}"
    ".finding.critical{border-left-color:#c0392b}.finding.high{"
    "border-left-color:#e67e22}.finding.medium{border-left-color:#2980b9}"
    ".loc{color:#555;font-family:ui-monospace,monospace}"
    ".cwe{color:#555;font-family:ui-monospace,monospace}"
    "pre{background:"
    "#f6f6f6;padding:.5rem;overflow-x:auto}.taint{color:#c0392b}"
    "h2.critical{color:#c0392b}h2.high{color:#e67e22}h2.medium{"
    "color:#2980b9}")


def write_html(findings, out_path):
    """Self-contained HTML report: findings grouped by severity."""
    esc = html.escape
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in SEVERITIES}
    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES
                        if counts[s]) or "no findings"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        "<title>Loophalt scan report</title>",
        f"<style>{_HTML_CSS}</style></head><body>",
        f"<h1>Loophalt v{esc(VERSION)} — scan report</h1>",
        f'<p class="summary">{len(findings)} finding(s): '
        f"{esc(summary)}</p>",
    ]
    for sev in SEVERITIES:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        parts.append(f'<h2 class="{sev}">{sev.upper()} '
                     f"({len(group)})</h2>")
        for f in group:
            parts.append(f'<div class="finding {sev}">')
            parts.append(f"<h3>{esc(f.rule_id)} — {esc(f.title)}</h3>")
            parts.append(f'<p class="loc">{esc(f.path)}:{f.line}</p>')
            if f.cwe:
                parts.append(f'<p class="cwe">CWE: {esc(f.cwe)}</p>')
            parts.append(f"<pre>{esc(f.snippet)}</pre>")
            if f.taint:
                parts.append(f'<p class="taint">taint: '
                             f"{esc(f.taint)}</p>")
            parts.append(f"<p><strong>Why:</strong> {esc(f.why)}</p>")
            parts.append(f"<p><strong>Fix:</strong> {esc(f.fix)}</p>")
            parts.append("</div>")
    parts.append("</body></html>")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts))
    return out_path


# ---------------------------------------------------------------------------
# Output: JUnit XML report (test-style results for CI dashboards)
# ---------------------------------------------------------------------------

def _junit_text(text):
    """Render XML 1.0-invalid characters as visible backslash escapes."""
    # XML 1.0 Char: https://www.w3.org/TR/xml/#charsets
    return re.sub(
        r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]",
        lambda match: match.group().encode("unicode_escape").decode("ascii"),
        text)


def write_junit(findings, out_path):
    """JUnit XML report: one testsuite, one testcase per finding.

    XML-invalid characters become visible backslash escapes before
    ElementTree escapes markup in text and attributes, keeping the
    output well-formed. A clean scan emits an empty suite with
    tests="0" failures="0".
    """
    suite = ET.Element("testsuite", {
        "name": "loophalt",
        "tests": str(len(findings)),
        "failures": str(len(findings)),
        "errors": "0",
        "skipped": "0",
    })
    for f in findings:
        case = ET.SubElement(suite, "testcase", {
            "classname": _junit_text(f.rule_id),
            "name": _junit_text(f"{f.path}:{f.line}"),
        })
        failure = ET.SubElement(case, "failure", {
            "message": _junit_text(f"[{f.severity}] {f.rule_id}: {f.title}"),
            "type": _junit_text(f.rule_id),
        })
        failure.text = _junit_text(f"{f.path}:{f.line}: {f.title}\n"
                                   f"{f.why}\nFix: {f.fix}\n{f.snippet}")
    ET.ElementTree(suite).write(out_path, encoding="utf-8",
                                xml_declaration=True)
    return out_path


# ---------------------------------------------------------------------------
# Output: GitLab SAST report (schema 15.x, for the GitLab Security
# Dashboard / merge request widget)
# ---------------------------------------------------------------------------

_GITLAB_SEVERITY = {"critical": "Critical", "high": "High",
                    "medium": "Medium"}
_GITLAB_SCHEMA_VERSION = "15.0.0"
_GITLAB_SCHEMA_URL = (
    "https://gitlab.com/gitlab-org/security-products/"
    "security-report-schemas/-/raw/v15.0.0/dist/sast-report-format.json")


def _gitlab_vuln_id(f):
    """Stable vulnerability id: sha256 of the baseline key
    (rule id, path, snippet) — so the same finding keeps the same id
    across scans, and a finding survives small line shifts."""
    key = "|".join((f.rule_id, f.path, f.snippet))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def write_gitlab(findings, out_path):
    """GitLab SAST report (schema 15.x).

    One vulnerability entry per finding: `id` is the stable hash of
    the baseline key, `category` is always "sast", `severity` maps
    Loophalt's critical/high/medium onto GitLab's Critical/High/
    Medium, and `identifiers` carries the Loophalt rule id (with a
    link to the rule docs) plus the rule's CWE identifier (with a
    link to the MITRE CWE page). `confidence` is High for
    taint-tracked findings and Medium otherwise. A clean scan emits
    an empty `vulnerabilities` list with the same `scan` block.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vulns = [{
        "id": _gitlab_vuln_id(f),
        "category": "sast",
        "name": f.title,
        "message": f.why,
        "description": f.why,
        "severity": _GITLAB_SEVERITY[f.severity],
        "confidence": "High" if f.taint else "Medium",
        "solution": f.fix,
        "scanner": {"id": "loophalt", "name": "Loophalt"},
        "identifiers": [{
            "type": "loophalt_rule",
            "name": f"Loophalt {f.rule_id}",
            "value": f.rule_id,
            "url": rule_help_uri(f.rule_id),
        }] + ([{
            "type": "cwe",
            "name": f.cwe,
            "value": f.cwe[4:],
            "url": cwe_help_uri(f.cwe),
        }] if f.cwe else []),
        "location": {"file": f.path, "start_line": f.line,
                     "end_line": f.line},
    } for f in findings]
    report = {
        "version": _GITLAB_SCHEMA_VERSION,
        "schema": _GITLAB_SCHEMA_URL,
        "scan": {
            "type": "sast",
            "status": "success",
            "start_time": now,
            "end_time": now,
            "scanner": {
                "id": "loophalt",
                "name": "Loophalt",
                "version": VERSION,
                "vendor": {"name": "Loophalt"},
            },
        },
        "vulnerabilities": vulns,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return out_path


# ---------------------------------------------------------------------------
# Baseline: known findings you accept today, so CI only fails on NEW ones
# ---------------------------------------------------------------------------

_BASELINE_FORMAT = 2


def _baseline_path(path, root=None):
    """Normalize a finding path for baseline storage and comparison.

    With a scan root, return a root-relative path. A single-file root is
    normalized against its containing directory so its filename is kept.
    Without a root, normalize the supplied spelling; callers can still use
    that baseline with the same path spelling, while passing root enables
    portable root-relative matching.
    """
    if root is None:
        rel = os.path.normpath(path)
    else:
        abs_path = os.path.abspath(path)
        abs_root = os.path.abspath(root)
        if os.path.isfile(abs_root):
            abs_root = os.path.dirname(abs_root)
        try:
            rel = os.path.relpath(abs_path, abs_root)
        except ValueError:  # paths on different drives (Windows)
            rel = path
    return rel.replace(os.sep, "/")

def _baseline_root(roots):
    """Return a stable common root for a one- or multi-path scan."""
    roots = [os.path.abspath(root) for root in roots]
    try:
        return os.path.commonpath(roots)
    except ValueError:  # roots on different drives (Windows)
        raise ValueError("a baseline cannot span scan roots on different "
                         "drives")


def _baseline_key(f, root=None):
    # snippet (not just line) so a finding survives small line shifts
    path = _baseline_path(f.path, root)
    return (f.rule_id, path, f.snippet)


def write_baseline(findings, out_path, root=None):
    """Write a baseline, using root-relative keys when root is provided.

    A rootless call normalizes each finding's existing path spelling; the
    scanner also checks that normalized path for compatibility.
    """
    data = {
        "tool": "loophalt",
        "version": VERSION,
        "format": _BASELINE_FORMAT,
        "entries": [
            {"rule_id": f.rule_id, "path": f.path,
             "normalized_path": _baseline_path(f.path, root),
             "line": f.line, "snippet": f.snippet}
            for f in findings
        ],
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return out_path


def load_baseline(path):
    """Return the set of (rule_id, path, snippet) keys in a baseline.

    Format 2 entries prefer normalized_path. Root-aware entries are
    relative to the scan root; rootless entries retain a normalized form of
    the original finding path. Older baselines lack the format marker and
    are rejected because their paths are not comparable safely."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    baseline_format = data.get("format", 1)
    if baseline_format == 1:
        raise ValueError("baseline format 1 uses legacy paths; regenerate "
                         "it with --write-baseline")
    if baseline_format != _BASELINE_FORMAT:
        raise ValueError("unsupported baseline format %r (this version "
                         "supports format %d)" %
                         (baseline_format, _BASELINE_FORMAT))
    return {(e["rule_id"], e.get("normalized_path", e["path"]),
             e["snippet"])
            for e in data.get("entries", [])}


# ---------------------------------------------------------------------------
# --fix-dry: suggested patches as unified diffs (never modifies files)
# ---------------------------------------------------------------------------

def _one_line_diff(path, lineno, old_line, new_line):
    return "".join(difflib.unified_diff(
        [old_line + "\n"], [new_line + "\n"],
        fromfile=f"{path}:{lineno} (current)",
        tofile=f"{path}:{lineno} (suggested)"))


def suggest_fix(finding, lines):
    """Return (old_line, new_line, note) or None if no safe suggestion."""
    raw = lines[finding.line - 1]
    rid = finding.rule_id
    if rid == "RAND001" and "Math.random()" in raw:
        new = raw.replace("Math.random()",
                          "crypto.randomInt(0, Number.MAX_SAFE_INTEGER)")
        return raw, new, "needs: import crypto from 'node:crypto'"
    if rid == "RAND002" and "random.random()" in raw:
        new = raw.replace("random.random()", "secrets.SystemRandom().random()")
        return raw, new, "needs: import secrets"
    if rid == "RAND005" and re.search(r"\brand\s*\(", raw):
        # Replace the whole receiver-and-method prefix: a bare rand()
        # becomes SecureRandom.random_number(), and Kernel.rand() /
        # Random.rand() do too — keeping the receiver would emit the
        # broken Kernel.SecureRandom.random_number().
        new = re.sub(r"(?<![\w.])(?:Kernel\.|Random\.)?rand\s*\(",
                     "SecureRandom.random_number(", raw)
        return raw, new, "needs: require 'securerandom'"
    if rid == "CRY001" and "md5" in raw:
        # Only the function reference: hashlib.md5, a package call such as
        # md5.New(), md5(...), or a 'md5' literal. Never identifiers that
        # merely contain md5 (md5_hash) or attribute names (self.md5).
        new = re.sub(r"(?<=hashlib\.)md5\b"
                     r"|(?<![\w.])md5(?=\s*[.(])"
                     r"|(?<=['\"])md5(?=['\"])", "sha256", raw)
        return raw, new, ("mechanical rename only — for passwords use "
                         "bcrypt/argon2, not SHA-256")
    if rid == "CRY002" and "sha1" in raw:
        new = re.sub(r"(?<=hashlib\.)sha1\b"
                     r"|(?<![\w.])sha1(?=\s*[.(])"
                     r"|(?<=['\"])sha1(?=['\"])", "sha256", raw,
                     flags=re.IGNORECASE)
        return raw, new, ("mechanical rename only — for passwords use "
                         "bcrypt/argon2, not SHA-256")
    if rid == "DBG001" and "debug=True" in raw:
        return raw, raw.replace("debug=True", "debug=False"), None
    if rid == "DBG001" and "DEBUG = True" in raw:
        return raw, raw.replace("DEBUG = True", "DEBUG = False"), None
    if rid == "TLS001":
        for a, b in (("verify=False", "verify=True"),  # loophalt: skip=TLS001
                     ("rejectUnauthorized: false",
                      "rejectUnauthorized: true"),
                     ("InsecureSkipVerify: true",
                      "InsecureSkipVerify: false")):
            if a in raw:
                return raw, raw.replace(a, b), None
    if rid == "TLS004" and "InsecureSkipVerify: true" in raw:
        return raw, raw.replace("InsecureSkipVerify: true",
                                "InsecureSkipVerify: false"), None
    if rid == "XSS001" and ".innerHTML =" in raw:
        return raw, raw.replace(".innerHTML =", ".textContent ="), \
            "only safe when you meant to insert text, not HTML"
    if rid == "TLS002":
        for a, b in (("tls.VersionTLS10", "tls.VersionTLS12"),
                     ("tls.VersionTLS11", "tls.VersionTLS12"),
                     ("'TLSv1.1'", "'TLSv1.2'"), ('"TLSv1.1"', '"TLSv1.2"'),
                     ("'TLSv1'", "'TLSv1.2'"), ('"TLSv1"', '"TLSv1.2"')):
            if a in raw:
                return raw, raw.replace(a, b), None
    if rid == "PERM001":
        new = re.sub(r"0o777\b", "0o755", raw)
        new = re.sub(r"0o666\b", "0o644", new)
        new = re.sub(r"(?<![\d])0777\b", "0755", new)
        new = re.sub(r"(?<![\d])0666\b", "0644", new)
        if new != raw:
            return raw, new, ("tightened to owner-writable — verify "
                              "the app does not rely on group/world "
                              "access")
    if rid == "TF001":
        for a in ('"public-read-write"', '"public-read"'):
            if a in raw:
                return raw, raw.replace(a, '"private"'), \
                    "existing objects keep their ACLs — audit the " \
                    "bucket after applying"
    if rid == "TF003" and "storage_encrypted" in raw:
        new = re.sub(r"(storage_encrypted\s*=\s*)false\b", r"\1true", raw)
        if new != raw:
            return raw, new, ("Terraform will recreate the instance "
                              "from an encrypted snapshot")
    if rid == "KUB001" and "privileged:" in raw:
        return raw, raw.replace("privileged: true", "privileged: false"), \
            "the workload must not need host devices or extra capabilities"
    if rid == "KUB002" and "allowPrivilegeEscalation:" in raw:
        return raw, raw.replace("allowPrivilegeEscalation: true",
                                "allowPrivilegeEscalation: false"), None
    if rid == "KUB003":
        for a in ("hostNetwork: true", "hostPID: true", "hostIPC: true"):
            if a in raw:
                return raw, raw.replace(a, a.replace("true", "false")), \
                    "expose the workload through a Service instead"
    return None


def print_fix_dry(findings, files_lines):
    any_fix = False
    for f in findings:
        lines = files_lines.get(f.path)
        if not lines:
            continue
        sug = suggest_fix(f, lines)
        if not sug:
            continue
        any_fix = True
        old, new, note = sug
        print(f"### {f.rule_id} {f.title} — {f.path}:{f.line}")
        print(_one_line_diff(f.path, f.line, old.rstrip("\n"), new.rstrip("\n")),
              end="")
        if note:
            print(f"# note: {note}")
        print()
    if not any_fix:
        print("No safe mechanical fixes suggested for these findings "
              "(they need human judgment).")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="loophalt",
        description="Loophalt v%s — static security scanner for "
                    "JS/TS, Python, Go and PHP." % VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="*", metavar="path",
                   help="one or more files or directories to scan "
                        "(not needed with --rules or --explain)")
    s.add_argument("--json", dest="json_out", metavar="FILE",
                   help="write findings as JSON (with --rules: the "
                        "rule catalogue as JSON)")
    s.add_argument("--sarif", dest="sarif_out", metavar="FILE",
                   help="write findings as SARIF 2.1.0")
    s.add_argument("--format", default="text",
                   choices=["text", "annotations"],
                   help="output format: text (default) or annotations "
                        "(GitHub workflow commands, one ::error/::warning "
                        "per finding — no SARIF upload needed)")
    s.add_argument("--annotations", action="store_true",
                   help="shorthand for --format annotations")
    s.add_argument("--fix-dry", action="store_true",
                   help="print suggested patches as diffs (never modifies)")
    s.add_argument("--severity", default="medium",
                   choices=["critical", "high", "medium"],
                   help="minimum severity for the whole run: findings "
                        "below it appear in no output (console, JSON, "
                        "SARIF, HTML, JUnit, GitLab, baseline) and never "
                        "affect the exit code (default: medium)")
    s.add_argument("--fail-on", default=None, dest="fail_on",
                   choices=["critical", "high", "medium", "never"],
                   help="exit 1 when a finding at or above this severity "
                        "survives filtering (default: high); 'never' "
                        "always exits 0. Affects the exit code only, not "
                        "what --severity reports")
    s.add_argument("--exclude", default="",
                   help="comma-separated dir names to skip")
    s.add_argument("--max-size", type=int, default=1024, metavar="KB",
                   help="skip files larger than KB kilobytes (default: "
                        "1024); 0 disables the size cap. Files with a "
                        "NUL byte in the first 8 KB are always skipped "
                        "as binary, unless they are UTF-16 text.")
    s.add_argument("--no-color", action="store_true",
                   help="disable colored output")
    s.add_argument("--config", metavar="FILE",
                   help="config file (default: .loophalt.json in the "
                        "scanned root, if present)")
    s.add_argument("--baseline", metavar="FILE",
                   help="baseline file: findings recorded in it are "
                        "hidden (see --write-baseline)")
    s.add_argument("--write-baseline", metavar="FILE",
                   dest="write_baseline",
                   help="scan, write all findings to this baseline "
                        "file, exit 0")
    s.add_argument("--html", metavar="FILE", dest="html_out",
                   help="also write a self-contained HTML report")
    s.add_argument("--junit", metavar="FILE", dest="junit_out",
                   help="also write a JUnit XML report (for CI dashboards)")
    s.add_argument("--gitlab", metavar="FILE", dest="gitlab_out",
                   help="also write a GitLab SAST report (schema 15.x)")
    s.add_argument("--cache", metavar="FILE",
                   help="opt-in incremental cache file: repeat scans "
                        "reuse findings for unchanged files (see README)")
    s.add_argument("--jobs", type=int, default=1, metavar="N",
                   help="scan files with N parallel workers (default: "
                        "1, sequential); 0 means one worker per CPU. "
                        "Findings, order, summary counts and exit code "
                        "are identical at any job count (see README)")
    s.add_argument("--rules", action="store_true",
                   help="list all rule IDs and exit")
    s.add_argument("--diff", metavar="REF", default=None,
                   help="only report findings on lines changed vs the "
                        "given git ref (e.g. --diff HEAD, --diff "
                        "origin/main) — for PR-scoped CI scans")
    s.add_argument("--history", action="store_true",
                   help="scan the git HISTORY (all refs) of the target "
                        "repo instead of its working tree — catches "
                        "secrets that were committed and later removed")
    s.add_argument("--explain", metavar="RULEID",
                   help="show detail for one rule ID and exit")
    return p


def _changed_lines(root, ref):
    """{abspath: set(line numbers)} added/modified under `root` vs the
    git ref, from `git diff --unified=0 --relative`. Raises ValueError
    with git's own message when the ref or repo cannot be read."""
    proc = subprocess.run(
        ["git", "-C", root, "diff", "--unified=0", "--no-color",
         "--relative", ref, "--", "."],
        capture_output=True, text=True)
    if proc.returncode != 0:
        raise ValueError((proc.stderr or "git diff failed").strip())
    changed = {}
    cur = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null" or not target.startswith("b/"):
                cur = None
                continue
            cur = os.path.abspath(os.path.join(root, target[2:]))
            changed.setdefault(cur, set())
        elif line.startswith("@@") and cur is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                for ln in range(start, start + count):
                    changed[cur].add(ln)
    return changed


def _materialize_history(root, cap=2000):
    """Write every unique blob from the repo's history (all refs)
    into a temp tree as <sha12>/<path>, so the normal scanner can run
    over history unchanged. Returns (tmpdir, {tmpfile: (path, sha)},
    total_blobs). Raises ValueError when root is not a git repo."""
    def git(*a):
        proc = subprocess.run(["git", "-C", root] + list(a),
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or "git failed").strip())
        return proc.stdout
    git("rev-parse", "--git-dir")
    paths = {}
    for line in git("rev-list", "--all", "--objects").splitlines():
        sha, _, path = line.partition(" ")
        if path and sha not in paths:
            paths[sha] = path
    types = {}
    for line in git("cat-file", "--batch-all-objects",
                    "--batch-check=%(objectname) %(objecttype)"
                    ).splitlines():
        sha, _, t = line.partition(" ")
        types[sha] = t
    blobs = sorted(s for s, t in types.items()
                   if t == "blob" and s in paths)
    total = len(blobs)
    tmpdir = tempfile.mkdtemp(prefix="loophalt-history-")
    mapping = {}
    for sha in blobs[:cap]:
        rel = paths[sha]
        dest = os.path.join(tmpdir, sha[:12], rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        proc = subprocess.run(["git", "-C", root, "cat-file", "blob", sha],
                              capture_output=True)
        if proc.returncode != 0 or len(proc.stdout) > 1024 * 1024:
            continue
        with open(dest, "wb") as fh:
            fh.write(proc.stdout)
        mapping[os.path.abspath(dest)] = (rel, sha)
    return tmpdir, mapping, total


def _write_report(write, out_path, label):
    """Run a report writer, reporting an unwritable path cleanly.

    Returns True when the report was written. A failed write used to
    escape as a raw traceback with exit code 1 — indistinguishable
    from "findings found" — so CI could not tell a broken report path
    from a dirty scan (issue #203). Only OSError is caught: anything
    else is a bug in the writer and should still surface.
    """
    try:
        write()
    except OSError as exc:
        print(f"loophalt: cannot write {out_path}: "
              f"{exc.strerror or exc}", file=sys.stderr)
        return False
    print(f"{label}: {out_path}")
    return True


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    args.fail_on_explicit = args.fail_on is not None
    args.fail_on = args.fail_on or "high"
    # each CLI run counts its own rule exceptions (issue #103)
    _rule_errors.clear()

    if args.command == "scan" and args.explain:
        # --rules already loads the config to list custom rules; do the
        # same here so both commands know the same ids (issue #200).
        explain_config = load_config(
            args.config, args.paths[0] if args.paths else ".")
        return explain_rule(args.explain,
                            explain_config.get("custom_rules", []))

    if args.command == "scan" and args.rules:
        rules_config = load_config(args.config,
                                   args.paths[0] if args.paths else ".")
        if args.json_out:
            # Machine-readable catalogue (issue #149); the plain
            # --rules table below stays byte-identical.
            if not _write_report(
                    lambda: write_rules_json(args.json_out),
                    args.json_out, "JSON report"):
                return 2
            return 0
        for rid, langs, _fn in RULES:
            print(f"{rid:10} {rule_cwe(rid):10} {','.join(langs)}")
        for rule in rules_config.get("custom_rules", []):
            print(f"{rule['id']:10} {'':10} "
                  f"{','.join(rule['languages'])} (custom)")
        print(f"\n{len(RULES)} rules total.")
        return 0

    if not args.paths:
        parser.error("the following arguments are required: path")

    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        for p in missing:
            print(f"loophalt: no such file or directory: {p}",
                  file=sys.stderr)
        return 2

    if args.max_size < 0:
        # A negative cap would silently behave like 0 (no cap);
        # reject it loudly instead (issue #229).
        print("loophalt: --max-size must be >= 0", file=sys.stderr)
        return 2

    if args.jobs < 0:
        # A negative worker count has no meaning; 0 already means
        # "one worker per CPU" (issue #28).
        print("loophalt: --jobs must be >= 0", file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty()
    color = Color(use_color)

    excludes = [e.strip() for e in args.exclude.split(",") if e.strip()]
    # --history: materialize every unique blob version from the repo's
    # git history into a temp tree and scan THAT; config/ignore still
    # come from the real root. Findings are re-labelled path@sha after
    # the scan (below).
    history_map = None
    scan_paths = args.paths
    if getattr(args, "history", False):
        if len(args.paths) != 1:
            print("loophalt: --history takes exactly one repo path",
                  file=sys.stderr)
            return 2
        try:
            tmpdir, history_map, total_blobs = _materialize_history(
                args.paths[0])
        except ValueError as exc:
            print(f"loophalt: --history: {exc}", file=sys.stderr)
            return 2
        import atexit
        atexit.register(shutil.rmtree, tmpdir, ignore_errors=True)
        print(f"loophalt: scanning {len(history_map)} unique file "
              f"version(s) from git history ({total_blobs} blobs)",
              file=sys.stderr)
        scan_paths = [tmpdir]
    # Each root keeps its own .loophalt.json / .loophaltignore; an
    # explicit --config wins for every root.
    plan = [(root, load_config(args.config, orig),
             load_ignore_patterns(orig))
            for root, orig in zip(scan_paths, args.paths)]
    stats = {}
    findings, ignored = _scan_roots(plan, excludes,
                                    cache_path=args.cache, stats=stats,
                                    max_size_kb=args.max_size,
                                    jobs=args.jobs)
    cached = stats.get("cached", 0)
    skipped = stats.get("skipped", 0)

    # --severity is the minimum severity for the whole run (issue #71):
    # filter once, here, so the console report, every report writer
    # (JSON/SARIF/HTML/JUnit/GitLab), the summary counts, baseline
    # records and the exit-code decision all see the same findings and
    # can never contradict each other. Filtering after cache retrieval
    # keeps the cache severity-agnostic.
    findings = [f for f in findings
                if SEV_ORDER[f.severity] <= SEV_ORDER[args.severity]]

    if getattr(args, "diff", None):
        # Diff-aware scan (competitor study): keep only findings on
        # lines the change actually touched, so a PR scan is not
        # drowned in pre-existing findings on legacy lines.
        changed = {}
        for root in args.paths:
            base = root if os.path.isdir(root) else os.path.dirname(root)
            try:
                changed.update(_changed_lines(base, args.diff))
            except ValueError as exc:
                print(f"loophalt: --diff {args.diff}: {exc}",
                      file=sys.stderr)
                return 2
        findings = [f for f in findings
                    if f.line in changed.get(os.path.abspath(f.path),
                                             set())]

    if history_map:
        for f in findings:
            orig = history_map.get(os.path.abspath(f.path))
            if orig:
                f.path = f"{orig[0]}@{orig[1][:8]}"

    if stats.get("scanned", 0) == 0:
        # A scan whose only scannable files were ignored or excluded
        # is not "nothing scannable found" (issue #155): say so, so
        # the warning does not contradict the skipped-file count.
        if ignored or skipped:
            print(f"loophalt: warning: scanned 0 files under "
                  f"{', '.join(args.paths)} "
                  f"(all scannable files were ignored/excluded)",
                  file=sys.stderr)
        else:
            print(f"loophalt: warning: scanned 0 files under "
                  f"{', '.join(args.paths)} "
                  f"(nothing scannable found)", file=sys.stderr)

    if args.write_baseline:
        try:
            scan_roots = getattr(args, "paths", None) or [args.path]
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophalt: cannot write baseline: {exc}",
                  file=sys.stderr)
            return 2
        try:
            write_baseline(findings, args.write_baseline, baseline_root)
        except OSError as exc:
            print(f"loophalt: cannot write {args.write_baseline}: "
                  f"{exc.strerror or exc}", file=sys.stderr)
            return 2
        print(f"Baseline written: {args.write_baseline} "
              f"({len(findings)} findings recorded)")
        return 0
    if args.baseline:
        try:
            known = load_baseline(args.baseline)
        except (OSError, ValueError, KeyError) as exc:
            print(f"loophalt: cannot read baseline {args.baseline}: "
                  f"{exc}", file=sys.stderr)
            return 2
        try:
            scan_roots = getattr(args, "paths", None) or [args.path]
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophalt: cannot read baseline: {exc}",
                  file=sys.stderr)
            return 2
        findings = [f for f in findings
                    if (_baseline_key(f, baseline_root) not in known and
                        _baseline_key(f) not in known)]

    if args.format == "annotations" or args.annotations:
        print_annotations(findings, args.severity)
    else:
        print_report(findings, color, args.severity)
    if ignored:
        print(color.dim(f"{ignored} file(s) skipped by .loophaltignore"))
    if skipped:
        print(color.dim(f"{skipped} file(s) skipped (binary or oversized)"))
    if args.cache:
        print(color.dim(f"{cached} file(s) served from cache "
                        f"({args.cache})"))

    if args.json_out:
        if not _write_report(
                lambda: write_json(findings, args.json_out, ignored,
                                   cached=cached, skipped=skipped,
                                   rule_errors=len(_rule_errors)),
                args.json_out, "JSON report"):
            return 2
    if args.sarif_out:
        # Custom rules come from every root's config; dedupe by id so
        # a rule defined under two roots gets one SARIF card.
        custom_rules = []
        seen_custom = set()
        for _root, _cfg, _ign in plan:
            for rule in _cfg.get("custom_rules", []):
                if rule.get("id") not in seen_custom:
                    seen_custom.add(rule.get("id"))
                    custom_rules.append(rule)
        if not _write_report(
                lambda: write_sarif(findings, args.sarif_out,
                                    custom_rules),
                args.sarif_out, "SARIF report"):
            return 2
    if args.html_out:
        if not _write_report(
                lambda: write_html(findings, args.html_out),
                args.html_out, "HTML report"):
            return 2
    if args.junit_out:
        if not _write_report(
                lambda: write_junit(findings, args.junit_out),
                args.junit_out, "JUnit report"):
            return 2
    if args.gitlab_out:
        if not _write_report(
                lambda: write_gitlab(findings, args.gitlab_out),
                args.gitlab_out, "GitLab SAST report"):
            return 2
    if args.fix_dry:
        print(color.bold("\n── Suggested fixes (dry run — nothing modified) ──\n"))
        files_lines = {}
        for path in {f.path for f in findings}:
            try:
                files_lines[path] = read_text(path).splitlines()
            except OSError:
                continue
        print_fix_dry(findings, files_lines)

    if args.fail_on == "never":
        return 0
    bad = any(SEV_ORDER[f._threshold_severity if args.fail_on_explicit
                         else f.severity] <= SEV_ORDER[args.fail_on]
              for f in findings)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

