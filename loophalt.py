#!/usr/bin/env python3
"""
Loophalt — a lightweight static security scanner for catching loophalts in code.

Scans JavaScript/TypeScript, Python, Go, PHP, Ruby, Rust, C# and Dockerfiles,
plus Terraform and Kubernetes manifests, for common security flaws:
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

    Standard input (issue #143) — scan piped code instead of a file:

    echo 'eval(x)' | python3 loophalt.py scan - --stdin-lang py
    git show HEAD:file.py | python3 loophalt.py scan - --stdin-filename file.py

    `-` is the only path in a stdin scan. `--stdin-lang` states the
    language (cs, js, py, go, php, rb, tf, yaml, docker); `--stdin-filename`
    guesses it from the extension instead and is also the path shown in
    reports. The full rule set, inline suppressions, config and exit-code
    contract behave exactly as for a file scan; the report path is
    `<stdin>` when no --stdin-filename is given. `--stdin-filename`
    also drives the baseline key, the --exclude / .loophaltignore match
    and the app-entrypoint filename heuristic, so pass the real filename
    when those matter. --diff and --history cannot scan stdin. The piped
    bytes are read bounded by --max-size, and SARIF reports stdin
    findings under the URI `stdin`.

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
from functools import lru_cache
import hashlib
import hmac
import html
import json
import math
import multiprocessing
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.parse import quote
import xml.etree.ElementTree as ET

VERSION = "1.4.0"
# v5: findings gained taint_trace (wave 2) — older caches lack it and
# would serialize differently from a fresh scan, so they are rescanned.
# v6: Ruby TLS checks require rescanning previously clean Ruby files.
# v6: JWT002 now checks Ruby files, so previous caches need rescanning.
# v7: EXC001 now checks PHP files, so previous caches need rescanning.
# v9: ERR001 now checks Ruby files, so previous caches need rescanning.
# v10: C# support added five new rules, so previous caches need rescanning.
# v11: DOS001 is a new rule, so previous caches need rescanning.
# v13: CMD002 learned shlex.quote() (issue #385), so previously
# flagged sanitised commands are now silent and caches need rescanning.
# v14: ZIP001 was ported to Go (issue #158), and CMD002 now reports
# every sink call on a line (issue #386), so previously missed second
# sinks are now reported and caches need rescanning.
# v15: review fixes for #386 — CMD001 reports every JS sink on a line
# too, nested sinks are reported, sink-shaped text in strings/comments
# stays silent, and distinct same-line sinks keep separate findings —
# so caches written before these changes are rescanned.
# v16: %Q interpolated strings count as formatted strings (issue #202).
# v17: DISP001 now checks PHP files, so previous caches need rescanning.
# v22: PATH001/PATH002 now check Flask send_file / send_from_directory
# (issue #487), so previously silent Flask file-serving sinks are now
# reported and caches need rescanning.
# v25: EXC001 now checks Go files, so previous caches need rescanning.
# v26: HDR001 now checks C# files on top of the EXC001 Go port
# (issues #467 and #361), so caches written by either side
# need rescanning.
# v27: CRLF002 is a new rule for PHP mail() header injection (issue
# #486), so previously silent mail() sinks are now reported and caches
# need rescanning.
# v28: EXC001 now checks C# files (issue #592), so previously silent empty
# catch blocks are now reported and caches need rescanning.
# v29: CRY007 now checks PHP files (issue #589), so previously silent
# password_hash() calls with a low cost are now reported.
# v30: CSRF001 now checks PHP files (issue #165), so POST handlers with
# no CSRF token check are now reported.
# v31: CRY007 now checks Go files (issue #567), so previously silent
# bcrypt.GenerateFromPassword() calls with a low cost are now reported.
# v32: CRY005 now checks C# files (issue #566), so previously silent ECB-mode
# and all-zero-IV uses are now reported.
# v33: LDAP001 now checks C# files (issue #569), so previously silent
# DirectorySearcher.Filter assignments are now reported and caches
# need rescanning.
# v34: CORS002 now checks Ruby files, so previous caches need rescanning.
# v35: HDR001 now checks Rust files (issue #598), so previously silent
# axum/actix servers are now reported and caches need rescanning.
# v36: SEC001-SEC006 now check .tf, YAML and Dockerfile files (issue #485), so
# credentials previously invisible in infrastructure-as-code are reported.
# v37: MASS001 now checks Python files (issue #364), so previously
# silent model construction/update from raw request data is now
# reported and caches need rescanning.
# v38: SQLI006 now treats EF Core's FromSqlRaw/ExecuteSqlRaw as sinks
# (issue #481), so previously silent interpolated raw SQL is reported.
# v39: CORS001 now checks Rust files (issue #570), so Cors::permissive()
# and allow_origin(Any) are now reported.
# v40: CSRF002 is a new rule for Rails controllers that disable CSRF
# protection (issue #309), so previously silent opt-outs are now
# reported and caches need rescanning.
# v41: CRY004 now checks Ruby files (issue #289), so previously silent
# hardcoded cipher IVs are now reported and caches need rescanning.
# v42: taint now flows through derived expressions (issue #222), so
# previously silent sinks on values derived from tainted input are now
# reported and caches need rescanning.
# v43: DBG001 now checks Ruby files (issue #295), so previously silent
# consider_all_requests_local / debugger calls are now reported and
# caches need rescanning.
# v44: AUTH001 now checks Ruby files (issue #355), so previously silent
# Rails admin controllers without authentication are now reported and
# caches need rescanning.
# v46: HDR002 is a new rule for security headers set with weak values
# (issue #478), so previously silent weak HSTS/CSP/X-Frame-Options
# values are now reported and caches need rescanning.
# v47: JWT001 now checks C# files (issue #470), so previously silent
# JwtSecurityToken / ReadJwtToken / ReadToken uses are now reported and
# caches need rescanning.
# v48: SSRF001 now checks C# HttpClient calls and Rust reqwest calls
# (issue #476), so previously silent user-controlled URLs in
# GetAsync / reqwest::get and friends are now reported and caches need
# rescanning.
# v49: TIMEOUT001 now checks Rust reqwest calls (issue #692), so
# previously silent reqwest calls with no timeout are now reported and
# caches need rescanning.
# v50: BIND001 now checks C# files (issue #695), so previously silent
# Kestrel / TcpListener binds to 0.0.0.0 are now reported.
# v51: CRY007 now checks Rust files (issue #699), so previously silent
# bcrypt::hash() calls with a low cost are now reported.
# v52: LOG001 now checks C# files (issue #590), so ILogger / Serilog
# calls writing a password/token/secret to the log are now reported.
# v53: TLS002 now checks C# files (issue #701), so previously silent
# SslProtocols / SecurityProtocolType pins of TLS 1.0/1.1 are now reported.
# v54: CRY004 now checks C# files (issue #697), so previously silent
# hardcoded SymmetricAlgorithm.IV assignments are now reported.
# v55: SSTI001 now checks Rust files (issue #706), so previously silent
# Tera / Handlebars template renders with user-controlled input are now
# reported.
# v56: MASS001 now checks Go files (issue #714), so previously silent
# gin ShouldBindJSON / json.Decode / json.Unmarshal binds of the request
# body straight into a DB model are now reported and caches need
# rescanning.
# v57: CRY004 now checks Rust files (issue #698), so previously silent
# hardcoded IVs in cbc::Encryptor / Decryptor construction are now reported.
# v58: cache entries carry a digest over their findings payload and are
# validated on replay (issue #727), so an entry written before this
# version has no digest and is a cache miss anyway.
# v59: CLEAR001 now checks C# files (issue #785), so previously silent
# FtpWebRequest / WebRequest.Create("ftp://...") uses are now reported.
# v60: SSH001 now checks Rust files (issue #784), so previously silent
# ssh2 Session::handshake calls with no host-key verification are now
# reported.
# v61: LOG002 now checks C# files (issue #703), so previously silent
# ILogger / Serilog calls with user input interpolated or concatenated
# into the message are now reported.
# v63: DBG001 now checks C# files (issue #783), so a previously silent
# unconditional UseDeveloperExceptionPage() call is now reported and
# caches need rescanning.
# v64: DISP001 now checks Python files (issue #359), so previously silent
# getattr / setattr calls with a user-controlled attribute name are now
# reported and caches need rescanning.
CACHE_VERSION = 64

# Home of the rule docs: the README rules table carries one named anchor
# per rule (<a name="rule-sec001">), so every rule links to its own row.
RULE_DOC_URL = "https://github.com/loophalt/loophalt"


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
                 "why", "fix", "taint", "trace", "cwe", "_threshold_severity",
                 "call")

    def __init__(self, rule_id, severity, title, path, line, snippet,
                 why, fix, taint=None, cwe=None, trace=None, call=None):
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
        # Argument text of the sink call that produced this finding
        # (issue #386): two findings from one rule on one line share
        # the snippet, so without it _dedupe_findings collapses
        # distinct same-line sinks with the same taint note into one.
        # Only the CMD rules set it; None keeps every other rule's
        # dedupe behaviour exactly as before.
        self.call = call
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
        # Findings with no CWE (e.g. custom rules, which config
        # files cannot map — issue #379) omit the key instead of
        # emitting an empty string, so consumers never see "cwe": "".
        d = {
            "rule_id": self.rule_id,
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
        if self.cwe:
            d["cwe"] = self.cwe
        if self.taint:
            d["taint_flow"] = self.taint
        if self.trace:
            d["taint_trace"] = [{"line": ln, "step": label}
                                for ln, label in self.trace]
        if self.call is not None:
            d["call"] = self.call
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
    ".pyi": "py",                       # typed stubs can hold hardcoded secrets
    ".go": "go",
    ".php": "php", ".phtml": "php",
    ".rb": "rb", ".erb": "rb",  # ERB templates scanned as plain Ruby text
    ".rake": "rb", ".gemspec": "rb",    # plain Ruby under another name
    ".vue": "js", ".svelte": "js",      # single-file components: only
    # their <script> blocks are scanned (issue #146)
    ".cs": "cs",                          # C# (issue #42)
    ".rs": "rs",                        # Rust (issue #43)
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


def detect_lang(path, allow_shebang=True):
    """The language to scan a file as, or None to leave it alone.

    The extension decides when there is one. A file without one is
    matched by name (Rakefile, Gemfile, …) and then by its shebang, so
    extensionless scripts are no longer invisible (issue #226).
    With allow_shebang False the shebang is not consulted: a stdin
    scan must not infer the piped language from whatever file happens
    to sit at --stdin-filename on disk (PR #417 review fix).
    """
    base = os.path.basename(path)
    if base.lower().startswith("dockerfile"):
        return "docker"  # Dockerfile, Dockerfile.prod, Dockerfile.dev…
    _, ext = os.path.splitext(base)
    if ext:
        return (LANG_BY_EXT.get(ext.lower()) or
                LANG_BY_NAME.get(base.lower()))
    return LANG_BY_NAME.get(base.lower()) or (
        shebang_lang(path) if allow_shebang else None)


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
        # The *http.Request receiver is usually `r`, but handlers also
        # name it `req` or `request` — the same reads from those
        # receivers are tainted too (issue #157 review). The lookbehind
        # keeps myrequest.URL.Query() out.
        r"(?<![A-Za-z0-9_])(?:r|req|request)\.URL\.Query\(\)",
        r"(?<![A-Za-z0-9_])(?:r|req|request)\.FormValue\s*\(",
        r"(?<![A-Za-z0-9_])(?:r|req|request)\.PostFormValue\s*\(",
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
    # Ruby (Rails / Sinatra): request params, cookies, body, headers, stdin.
    # request.headers is attacker-controlled input too: copying one
    # into a response header is CRLF001 (issue #298 follow-up).
    "rb": [
        r"\bparams\b",
        r"\bcookies\b",
        r"request\.(body|params|headers)\b",
        r"\bSTDIN\b",
        r"\$stdin\.gets\b",
        r"(?<![\w.])gets\b",
    ],
    # C# (ASP.NET / .NET): request query/form/headers, the HttpContext
    # request, console input and Main's args. The receiver is usually
    # `Request`, sometimes `HttpContext.Request`; `Request.QueryString`
    # is the raw query string. `args` only counts when indexed
    # (`args[0]`): a bare parameter named args is not user input.
    "cs": [
        r"(?<![\w.])Request\.(Query|Form|Headers|Params|Cookies|QueryString|Body)\b",
        r"HttpContext\.Request\b",
        r"Console\.ReadLine\s*\(",
        r"Environment\.GetCommandLineArgs\s*\(",
        r"(?<![\w.])args\s*\[",
    ],
    # Rust (issue #43): CLI args and stdin reads, plus web-framework
    # extractors (axum Query/Json/Form/Path, actix-web web::Query/...).
    # Extractors usually arrive as handler parameters, which the
    # assignment-based taint model cannot seed without call sites —
    # the patterns below still catch `let q = Query(...)` bindings and
    # direct use in a sink call via ctx.flow()'s direct-source check.
    "rs": [
        r"(?<![A-Za-z0-9_:])(?:std::)?env::args\s*\(",
        r"(?<![A-Za-z0-9_:])(?:std::)?io::stdin\s*\(",
        r"(?<![A-Za-z0-9_:])(Query|Json|Form|Path)\s*\(",
        r"(?<![A-Za-z0-9_:])web::(?:Query|Json|Form|Path)\b",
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
        r"(?<!\w)([A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "go": [
        r"(?<!\w)([A-Za-z_]\w*)\s*:?=\s*(.+)",
    ],
    "php": [
        r"(?<!\w)(\$[A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "rb": [
        # sigiled (@ivar, @@cvar, $gvar) and bare locals; `||=`/`&&=`
        # conditional assignment counts as a source assignment too.
        r"(?<!\w)([@$]{1,2}[A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)",
        r"(?<!\w)([A-Za-z_]\w*)\s*(?:\|\|=|&&=|=)\s*(.+)",
    ],
    # C#: `string id = Request.Query["id"];` / `var x = ...` — the type
    # prefix is skipped by the search, which lands on `id = ...`.
    # Same shape as Java (issue #22) and Python.
    "cs": [
        r"(?<!\w)([A-Za-z_]\w*)\s*=\s*(.+)",
    ],
    "rs": [
        # let x = ... / let mut x: Type = ... (type annotation optional)
        r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(.+)",
        # plain re-assign: x = ...
        r"(?<!\w)([A-Za-z_]\w*)\s*=\s*(?![=>])(.+)",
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
    """True if an interpolating string span holds an unescaped #{...}.

    A `#{` is escaped only by an ODD run of immediately preceding
    backslashes: `\\#{...}` is an escaped backslash followed by live
    interpolation, so it still counts.
    """
    for m in re.finditer(r"#\{", span_text):
        backslashes = 0
        j = m.start() - 1
        while j >= 0 and span_text[j] == "\\":
            backslashes += 1
            j -= 1
        if backslashes % 2 == 0:
            return True
    return False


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
    elif lang == "rs":
        # a source pattern named inside a string literal is inert text
        rhs = _rs_strip_strings(rhs)
    return any(re.search(p, rhs) for p in TAINT_SOURCES[lang])


def _rs_char_literal(line, i):
    """True if the `'` at line[i] opens a Rust char literal, not a lifetime.

    A lifetime is `'` + identifier with no closing quote (e.g. `&'static`,
    `&'a`); a char literal is `'x'`, an escape (`'\\n'`, `'\\u{...}'`), or
    `'` + identifier + `'`.
    """
    if i + 1 >= len(line):
        return False
    if line[i + 1] == "\\":
        return True
    j = i + 1
    while j < len(line) and (line[j].isalnum() or line[j] == "_"):
        j += 1
    return j > i + 1 and j < len(line) and line[j] == "'"


def _rs_strip_strings(text):
    """Rust text with string-literal contents blanked.

    A tainted name that merely appears inside a literal ("echo cmd") is
    inert text, not a variable reference — blanking it keeps flow checks
    from matching it. `{...}` interpolations of a `format!` string are
    live code and are kept; other literal contents (including char
    literals) are dropped. Lifetimes (`&'static`) are not strings.
    Raw strings (`r"..."`, `r#"..."#`) and byte strings (`b"..."`) are
    blanked the same way.
    """
    out = []
    i, n = 0, len(text)

    def _blank_dq(start, is_format):
        """(end, blanked) for a "..." string starting at start."""
        j = start + 1
        parts = ['"']
        while j < n:
            c = text[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                return j + 1, "".join(parts) + '"'
            if is_format and c == "{":
                if j + 1 < n and text[j + 1] == "{":
                    j += 2  # escaped literal brace
                    continue
                k = text.find("}", j + 1)
                if k == -1:
                    return n, "".join(parts) + '"'
                parts.append(text[j:k + 1])
                j = k + 1
                continue
            if is_format and c == "}" and j + 1 < n and text[j + 1] == "}":
                j += 2  # escaped literal brace
                continue
            j += 1
        return n, "".join(parts) + '"'

    def _blank_raw(start, hashes, is_format):
        """(end, blanked) for a raw string starting at start."""
        closer = '"' + '#' * hashes
        j = start + 1
        parts = ['"']
        while j < n:
            if text.startswith(closer, j):
                return j + len(closer), "".join(parts) + closer
            c = text[j]
            if is_format and c == "{":
                if j + 1 < n and text[j + 1] == "{":
                    j += 2
                    continue
                k = text.find("}", j + 1)
                if k == -1:
                    return n, "".join(parts) + closer
                parts.append(text[j:k + 1])
                j = k + 1
                continue
            if is_format and c == "}" and j + 1 < n and text[j + 1] == "}":
                j += 2
                continue
            j += 1
        return n, "".join(parts) + closer

    while i < n:
        ch = text[i]
        start = None
        hashes = 0
        raw = False
        if ch == "r" and i + 1 < n and text[i + 1] == '"':
            start, raw = i + 1, True
        elif ch == "r" and i + 1 < n and text[i + 1] == "#":
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                start, hashes, raw = j, j - (i + 1), True
        elif ch == "b" and i + 2 < n and text[i + 1] == "r" \
                and text[i + 2] == '"':
            start, raw = i + 2, True
        elif ch == "b" and i + 2 < n and text[i + 1] == "r" \
                and text[i + 2] == "#":
            j = i + 2
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                start, hashes, raw = j, j - (i + 2), True
        elif ch == "b" and i + 1 < n and text[i + 1] == '"':
            start = i + 1
        if start is not None:
            is_format = bool(re.search(r"format!\s*\($", text[:start]))
            out.append(text[i:start])
            if raw:
                end, blanked = _blank_raw(start, hashes, is_format)
            else:
                end, blanked = _blank_dq(start, is_format)
            out.append(blanked)
            i = end
            continue
        if ch == '"':
            is_format = bool(re.search(r"format!\s*\($", text[:i]))
            end, blanked = _blank_dq(i, is_format)
            out.append(blanked)
            i = end
            continue
        if ch == "'":
            if _rs_char_literal(text, i):
                j = i + 1
                while j < n:
                    if text[j] == "\\":
                        j += 2
                        continue
                    if text[j] == "'":
                        break
                    j += 1
                out.append("''")
                i = j + 1 if j < n else n
                continue
            out.append(ch)  # lifetime: not a string
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _rs_format_taint(rhs, tainted):
    """Tainted var flowing through a Rust format!/concat build, or None.

    `format!("...{}", x)` and `"a" + &x` build a new string from x, so
    the result carries x's taint; other calls may sanitize, so only
    these string-building shapes propagate. String contents are blanked
    first: a tainted name that merely appears inside a literal is inert.
    """
    blank = _rs_strip_strings(rhs)
    if "format!" not in blank and not (
            "+" in blank and ('""' in blank or "+ &" in blank
                              or "+&" in blank)):
        return None
    return tainted_in_call(blank, tainted)


# RHS shapes of a dynamically-built Rust string (without the `lhs =`).
_RS_CONCAT_RES = [
    # "<lit>" [+ .to_string()/.to_owned()] + non-literal
    r'"(?:[^"\\]|\\.)*"\s*(?:\.\s*(?:to_string|to_owned)\s*\(\s*\))?'
    r'\s*\+\s*(?![\s"])',
    # String::from("<lit>") + non-literal
    r'String::from\s*\(\s*"(?:[^"\\]|\\.)*"\s*\)\s*\+\s*(?![\s"])',
    # <expr> + "<lit>"
    r"[A-Za-z_][\w.\[\]()]*\s*\+\s*\"",
]


def _rs_rhs_built(rhs):
    """True if a Rust assignment RHS builds a string dynamically.

    A `format!` with a literal format string and no `{}` placeholder is
    a constant, not a build; a `format!` over a variable template stays
    a build (its contents are unknown).
    """
    if "format!" in rhs:
        m = re.search(r'format!\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"', rhs)
        if m is not None and "{" not in m.group(1):
            return False
        return True
    return any(re.search(p, rhs) for p in _RS_CONCAT_RES)


def _rs_extractor_param(part):
    """(extractor, param) if a Rust handler parameter carries web input.

    Axum destructured `Query(params): Query<Params>` and actix/plain
    `path: web::Path<String>` — the parameter itself is the request
    input, with no call site to seed it from. Anything else is None.
    """
    m = re.match(
        r"\s*(?:web::)?(Query|Json|Form|Path)\s*\(\s*(?:mut\s+)?"
        r"([A-Za-z_]\w*)\s*\)", part)
    if m:
        return m.group(1), m.group(2)
    m = re.match(
        r"\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*&?\s*(?:web::)?"
        r"(Query|Json|Form|Path)\b", part)
    if m:
        return m.group(2), m.group(1)
    return None


def _rb_code_text(text):
    """Ruby text with comments stripped, string-aware across lines.

    `#` starts a comment only outside a string: a `#` inside
    `"..."`, `'...'` or backticks is literal text (e.g. `"user #1"`),
    and `#{...}` inside `"..."/backticks is live interpolation that
    must survive. `%x`/`%q`/`%Q`/`%w`/`%i`/`%r`/`%s` literals are
    consumed as strings too, so a `#` inside `%x[echo #tag]` does not
    truncate the command. Unlike the old per-line stripper, a string
    opened on one line keeps consuming later lines until it closes,
    so a `#` (or `#{...}`) on a continuation line of a multi-line
    `%Q{...}` is string content, not a comment.
    """
    out = []
    i, n = 0, len(text)
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}

    def _consume_string(j, quote):
        """Copy a quoted string starting at j; return the end index."""
        out.append(text[j])
        j += 1
        while j < n:
            c = text[j]
            if c == "\\":
                out.append(text[j:j + 2])
                j += 2
                continue
            if quote in "\"`" and c == "#" and j + 1 < n \
                    and text[j + 1] == "{":
                out.append("#{")
                j += 2
                depth = 1
                while j < n and depth:
                    c2 = text[j]
                    if c2 == "\\":
                        out.append(text[j:j + 2])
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

        Returns the end index. The delimiter is text[j+2] after a kind
        letter (%x, %q, ...), or text[j+1] for a bare %() literal.
        """
        if text[j + 1] in "xqQwirs":
            d = text[j + 2]
            out.append(text[j:j + 3])
            j += 3
        else:
            d = text[j + 1]
            out.append(text[j:j + 2])
            j += 2
        if d in pairs:
            depth = 1
            while j < n:
                c = text[j]
                if c == "\\":
                    out.append(text[j:j + 2])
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
            c = text[j]
            if c == "\\":
                out.append(text[j:j + 2])
                j += 2
                continue
            out.append(c)
            j += 1
            if c == d:
                break
        return j

    while i < n:
        ch = text[i]
        if ch in "\"'`":
            i = _consume_string(i, ch)
            continue
        if ch == "%" and i + 1 < n:
            # %x/%q/%w/... or bare %(...) string literal — but only in
            # value position, not `a % b` (modulo): the previous
            # non-space char must not end an expression.
            nxt = text[i + 1]
            if (nxt in "xqQwirs" and i + 2 < n
                    and not text[i + 2].isalnum()
                    and text[i + 2] not in " \t\r\n") \
                    or (nxt not in " \t\r\n" and not nxt.isalnum()
                        and nxt not in "\"'`"):
                k = i - 1
                while k >= 0 and text[k] in " \t\r\n":
                    k -= 1
                if k < 0 or text[k] in "=([,{;!&|<>+-*/%?:~^":
                    i = _consume_percent(i)
                    continue
        if ch == "#":
            # Comment runs to the end of this line only; the newline
            # itself is kept so later lines keep their positions.
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_line_comment(line, markers, lang=None):
    """Line up to its first comment marker that lies outside a string.

    Splitting on the marker alone also cuts one inside a literal, which
    threw away the rest of
    ``u := "http://" + r.URL.Query().Get("host")`` — the taint source
    included — so the flow was invisible (issue #151).

    A ``/* */`` block comment is skipped rather than scanned, so a
    quote inside one (``/* don't */``) cannot flip the state and keep a
    real trailing comment alive, which would taint an assignment from
    the comment's own text.

    For Rust, a lifetime apostrophe (`&'static`) is not a string
    delimiter: it must not open quote state and swallow the rest of
    the line.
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
            if ch == "'" and lang == "rs" \
                    and not _rs_char_literal(line, i):
                i += 1  # Rust lifetime: not a string
                continue
            in_str = ch
            i += 1
            continue
        if any(line.startswith(mark, i) for mark in markers):
            return line[:i]
        i += 1
    return line


def _rb_code_line(line):
    """Ruby line with comments stripped, string-aware."""
    return _rb_code_text(line)


def _code_line(line, lang):
    """Line with comments stripped (Go/C# //, Ruby # outside strings).

    A comment naming a source (e.g. `# params are validated`) must not
    taint an assignment, and a sink named only in a comment must not
    flag. Ruby `#{...}` interpolation is kept: `#` followed by `{`
    inside a string is code, not a comment.
    """
    if lang in ("go", "rs"):
        return _strip_line_comment(line, ("//",), lang)
    if lang == "cs":
        # C# uses // line comments like Go; a sink or source named only
        # in a comment must stay silent (issue #42).
        return _strip_line_comment(line, ("//",), lang)
    if lang == "rb":
        return _rb_code_line(line)
    return line


# Tokens that can change quote/comment state while scanning a line.
# Used by _in_string to jump between interesting positions instead of
# walking every character (issue #141: a 1 MB minified line makes the
# per-character walk quadratic when called for each match on the line).
_IN_STR_RE = re.compile(r"""//|/\*|\*/|["'`\\]""")


# Cache of computed string/comment spans per line (issue #691).
# _in_string is asked once per regex match and once per call site, so
# a one-line minified file asks the same question thousands of times;
# rescanning the line from position 0 for each one is quadratic in
# line length. Spans are computed once per distinct line and reused;
# the cache is bounded by total retained line text (files are capped
# at 1 MB, so one file's lines always fit) and evicts oldest first.
_STRING_SPANS_CACHE = {}
_STRING_SPANS_BYTES = 0
_STRING_SPANS_BUDGET = 8 * 1024 * 1024


def _compute_string_spans(line, lang):
    """[(start, end)] spans of string literals and comments on a line.

    One linear pass with the same token state machine as _in_string,
    so the spans answer exactly the questions _in_string answers.
    A span (s, e) covers positions s < pos <= e: the opening quote
    itself is code, the closing quote is still string, and a comment
    runs to end of line. Unterminated strings and block comments run
    to end of line.
    """
    spans = []
    in_str = None
    in_block_comment = False
    str_start = None
    comment_start = None
    i = 0
    n = len(line)
    c_like = lang in ("js", "go", "php", "cs", "rs")
    while i < n:
        m = _IN_STR_RE.search(line, i)
        if m is None:
            break
        j = m.start()
        tok = m.group(0)
        if in_block_comment:
            if tok == "*/":
                spans.append((comment_start, j))
                in_block_comment = False
            i = m.end()
            continue
        if in_str:
            if tok == "\\":
                i = j + 2
                continue
            if tok == in_str:
                spans.append((str_start, j))
                in_str = None
            i = m.end()
            continue
        if c_like and tok == "//":
            spans.append((j, n))
            break  # rest of the line is a comment
        if c_like and tok == "/*":
            in_block_comment = True
            comment_start = j
            i = m.end()
            continue
        if tok in "\"'`":
            if tok == "'" and lang == "rs" \
                    and not _rs_char_literal(line, j):
                pass  # Rust lifetime (e.g. &'static): not a string
            else:
                in_str = tok
                str_start = j
        i = m.end()
    if in_str is not None:
        spans.append((str_start, n))
    if in_block_comment:
        spans.append((comment_start, n))
    return spans


def _string_spans(line, lang):
    """(starts, ends) of the string/comment spans on a line, cached.

    The cached value is a pair of tuples so _in_string can binary
    search it without rebuilding a list per query.
    """
    global _STRING_SPANS_BYTES
    key = (line, lang)
    hit = _STRING_SPANS_CACHE.get(key)
    if hit is not None:
        return hit
    spans = _compute_string_spans(line, lang)
    value = (tuple(s for s, _e in spans), tuple(e for _s, e in spans))
    _STRING_SPANS_CACHE[key] = value
    _STRING_SPANS_BYTES += len(line)
    while (_STRING_SPANS_BYTES > _STRING_SPANS_BUDGET
           and _STRING_SPANS_CACHE):
        old_key, _old = _STRING_SPANS_CACHE.popitem(last=False)
        _STRING_SPANS_BYTES -= len(old_key[0])
    return value


def _in_string(line, pos, lang=None):
    """True if pos lies inside a quoted string on this line.

    Tracks quote state with backslash escapes, like call_args does.
    An assignment written inside a string (e.g. SQL text
    "… WHERE id = #{params[:id]}") is not an assignment at all, so
    it must not taint a variable. For js/go/php, a `//` or `/* */`
    comment before pos also counts: an apostrophe inside a comment
    must not flip the quote state and hide a later assignment.

    The quote state is answered from the line's string/comment spans
    (computed once per line, issue #691) instead of rescanning the
    line from position 0 on every call.
    """
    starts, ends = _string_spans(line, lang)
    idx = bisect.bisect_left(starts, pos) - 1
    return idx >= 0 and pos <= ends[idx]


def _assign_match(code, pat, lang=None):
    """First `pat` match not starting inside a string literal, else None."""
    for m in re.finditer(pat, code):
        if not _in_string(code, m.start(), lang):
            return m
    return None


def _rb_statement_spans(code):
    """[(start_offset, statement)] for each `;`/newline-separated part.

    Splitting is string-aware via `_rb_string_spans`, so a `;` or
    newline inside a `%Q{...; ...}` literal (any delimiter) never
    splits it, while a multi-line `%Q` assignment stays one statement
    and a newline between two real statements still separates them.
    """
    spans = _rb_string_spans(code)
    parts, start, i, s = [], 0, 0, 0
    while i < len(code):
        while s < len(spans) and spans[s][1] <= i:
            s += 1
        if s < len(spans) and spans[s][0] <= i < spans[s][1]:
            i = spans[s][1]
            continue
        if code[i] in ";\n":
            parts.append((start, code[start:i]))
            start = i + 1
        i += 1
    parts.append((start, code[start:]))
    return [(o, p) for o, p in parts if p.strip()]


def _rb_statements(code):
    """Split Ruby code on `;` and newlines outside string literals.

    One physical line can hold several statements (`a = 1; b =
    params[:x]`); taint must be tracked per statement, in order, or a
    later statement's source taints the wrong variable and the earlier
    statement's clean reassignment is never seen.
    """
    return [stmt for _, stmt in _rb_statement_spans(code)]


_RB_ASSIGN_PAT = (r"([@$]{0,2}[A-Za-z_]\w*)\s*"
                  r"(\|\|=|&&=|=(?![=>]))\s*(.+)")


def _rb_assign_match(stmt, spans=None, base=0):
    """(var, op, rhs) for the first assignment in a Ruby statement.

    The variable token keeps its sigil — `@q`, `@@q` and `$q` are
    distinct from the bare local `q` — and a match whose variable
    starts inside a string span is skipped in favour of a later real
    assignment in the same statement, so printed text such as
    `puts 'q = "safe"'` never clears formatted state. `spans` (from
    `_rb_string_spans` on the whole text, with `base` the statement's
    offset) avoids recomputing spans per statement.
    """
    if spans is None:
        spans = _rb_string_spans(stmt)
    for m in re.finditer(_RB_ASSIGN_PAT, stmt, re.DOTALL):
        pos = base + m.start()
        if any(a <= pos < b for a, b, _ in spans):
            continue
        return m.group(1), m.group(2), m.group(3)
    return None


def _rb_hash_literal(rhs):
    """True if rhs is (only) a hash literal, possibly unterminated.

    `{name: x}` is a hash; `{sql: x}[:sql]` hands back the stored
    value, not the hash, so it must not earn the hash exemption. An
    unterminated `{` counts as a hash: the literal was cut by
    statement splitting and continues in a later statement.
    """
    s = rhs.strip()
    if not s.startswith("{"):
        return False
    spans = _rb_string_spans(s)
    depth, i, p = 0, 0, 0
    while i < len(s):
        while p < len(spans) and spans[p][1] <= i:
            p += 1
        if p < len(spans) and spans[p][0] <= i < spans[p][1]:
            i = spans[p][1]
            continue
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return not s[i + 1:].strip()
        i += 1
    return True


def _rb_truthiness(rhs, truthy):
    """True/False if rhs is known truthy / nil-or-false, else None.

    Only nil and false are falsy in Ruby. A string, number, symbol,
    regex, hash or array literal is truthy; a bare variable copies
    its known truthiness. Anything else (a call, an expression) is
    unknown.
    """
    s = rhs.strip()
    while s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    if s in ("nil", "false"):
        return False
    if s == "true":
        return True
    if s and (s[0] in "\"'`%[{/" or s[0] == ":"
            or s[0].isdigit()
            or (s[0] in "+-" and len(s) > 1 and s[1].isdigit())):
        return True
    if re.fullmatch(r"[@$]{0,2}[A-Za-z_]\w*", s):
        return truthy.get(s)
    return None


_PY_PREFIX_RE = re.compile(r"[rRbBuUfF]*")
_PHP_VAR_RE = re.compile(r"\$[A-Za-z_]\w*")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


def _blank_strings_keep_interp(text, lang):
    """Text with string-literal contents blanked, live interpolations kept.

    A tainted name that merely appears inside a literal ("call u") is
    inert text, not a variable reference — but f-string `{u}`, JS
    template `${u}` and PHP `"$u"` interpolations ARE live code and are
    kept, so derived-expression taint (issue #222) can see them. String
    prefixes (f/r/b/u) are blanked too, so `u"..."` does not read as a
    reference to a variable named u. Only py/js/go/php are handled; other
    languages are returned unchanged.
    """
    if lang not in ("py", "js", "go", "php"):
        return text
    if '"' not in text and "'" not in text and "`" not in text:
        return text  # no string literal: nothing to blank
    out = []
    i, n = 0, len(text)

    def _interp_end(j, opener, closer):
        """Index just past the `closer` matching the opener at j.

        Strings nested inside the interpolation are skipped as units,
        so a `}` inside one cannot end the interpolation early.
        """
        depth = 0
        while j < n:
            c = text[j]
            if c in "\"'`":
                j = _string_end(j)
                continue
            if c == opener:
                depth += 1
            elif c == closer:
                depth -= 1
                if depth == 0:
                    return j + 1
            j += 1
        return n

    def _string_end(j):
        """Index just past the string starting at j (j at the quote)."""
        q = text[j]
        k = j + 1
        while k < n:
            if text[k] == "\\":
                k += 2
                continue
            if text[k] == q:
                return k + 1
            k += 1
        return n

    while i < n:
        # --- string start at i? (pos-based matching: text[i:] would copy
        # the rest of the line on every character, quadratic on long lines)
        prefix, quote, triple, interp = "", None, False, False
        if lang == "py":
            m = _PY_PREFIX_RE.match(text, i)
            pre = m.group(0)
            j = i + len(pre)
            if text[j:j + 3] in ("\"\"\"", "'''"):
                quote, triple = text[j:j + 3], True
            elif j < n and text[j] in "\"'":
                quote = text[j]
            if quote:
                prefix, interp = pre, ("f" in pre or "F" in pre)
        elif lang == "js":
            if text[i] in "\"'`":
                quote = text[i]
                interp = quote == "`"
        elif lang == "go":
            if text[i] in "\"`":
                quote = text[i]
        elif lang == "php":
            if text[i] in "\"'":
                quote = text[i]
                interp = quote == '"'
        if quote is None:
            out.append(text[i])
            i += 1
            continue
        # blank the prefix + opening quote
        open_end = i + len(prefix) + len(quote)
        out.append(" " * (open_end - i))
        i = open_end
        close = quote[-1] if triple else quote
        # --- consume the string body ---
        while i < n:
            c = text[i]
            if c == "\\":
                out.append("  ")
                i += 2
                continue
            if triple:
                if text[i:i + 3] == quote:
                    out.append("   ")
                    i += 3
                    break
            elif c == close:
                out.append(" ")
                i += 1
                break
            if interp and lang == "py" and c == "{":
                if text[i + 1:i + 2] == "{":
                    out.append("  ")
                    i += 2
                    continue
                end = _interp_end(i, "{", "}")
                out.append("{")
                out.append(_blank_strings_keep_interp(
                    text[i + 1:end - 1], lang))
                out.append("}")
                i = end
                continue
            if interp and lang == "py" and c == "}":
                if text[i + 1:i + 2] == "}":
                    out.append("  ")
                    i += 2
                    continue
                out.append(" ")
                i += 1
                continue
            if interp and lang == "js" and c == "$" \
                    and text[i + 1:i + 2] == "{":
                end = _interp_end(i + 1, "{", "}")
                out.append("${")
                out.append(_blank_strings_keep_interp(
                    text[i + 2:end - 1], lang))
                out.append("}")
                i = end
                continue
            if interp and lang == "php" and c == "$":
                m = _PHP_VAR_RE.match(text, i)
                if m:
                    out.append(m.group(0))
                    i += len(m.group(0))
                    if i < n and text[i] == "[":
                        end = _interp_end(i, "[", "]")
                        out.append("[")
                        out.append(_blank_strings_keep_interp(
                            text[i + 1:end - 1], lang))
                        out.append("]")
                        i = end
                    continue
                if text[i + 1:i + 2] == "{":
                    end = _interp_end(i + 1, "{", "}")
                    out.append("${")
                    out.append(_blank_strings_keep_interp(
                        text[i + 2:end - 1], lang))
                    out.append("}")
                    i = end
                    continue
                out.append(" ")
                i += 1
                continue
            if interp and lang == "php" and c == "{" \
                    and text[i + 1:i + 2] == "$":
                end = _interp_end(i, "{", "}")
                out.append("{")
                out.append(_blank_strings_keep_interp(
                    text[i + 1:end - 1], lang))
                out.append("}")
                i = end
                continue
            out.append(" ")
            i += 1
    return "".join(out)


# Bare calls that build a string from their argument instead of
# validating it: taint flows through them (issue #222).
_PURE_CTORS = {"py": {"str"}, "js": {"String"}, "go": set(), "php": set()}
# Last segment of a dotted callee that builds a string from its
# arguments: `"{}".format(u)`, `fmt.Sprintf("%s", q)`.
_STRING_BUILDERS = {"format", "Sprintf", "sprintf"}
# Keywords that look like calls (`if (u)`) but are not function calls.
_CALL_KEYWORDS = {"if", "elif", "else", "for", "while", "return", "switch",
                  "catch", "and", "or", "not", "in", "is", "typeof", "echo",
                  "foreach", "elseif"}


def _var_ref(code, var):
    """True if `var` is referenced as a value, not as a property name.

    `myctx.query.id` must not count as a reference to a variable named
    `id` (issue #222 follow-up): the name after a `.` is a property,
    while `u.strip()`, `d["k"]` and `u + "x"` reference the variable.
    """
    return re.search(r"(?<![\w$.@])" + re.escape(var) + r"(?![\w])",
                     code) is not None


def _strip_nonpropagating_calls(code, tainted, lang):
    """Code with bare function-call spans removed (issue #222).

    A call may validate or sanitize, so `sanitize(u)` and
    `path.resolve(BASE, f)` do not propagate taint. Kept: a call on a
    tainted receiver (`u.strip()`, `args.get(...)`), a known-pure
    constructor (`str(u)`, `String(u)`), and a known string-builder
    (`"...".format(u)`, `fmt.Sprintf("%s", q)`).
    """
    out = []
    i, n = 0, len(code)
    while i < n:
        m = _IDENT_RE.match(code, i)
        if not m:
            out.append(code[i])
            i += 1
            continue
        name = m.group(0)
        j = i + len(name)
        k = j
        while k < n and code[k] == " ":
            k += 1
        if k < n and code[k] == "(" and name not in _CALL_KEYWORDS:
            # immediate receiver: identifier before `.` / `->` ahead of
            # this callee (`u` in `u.strip(`, `$args` in `$args->get(`).
            # A backwards scan (no code[:q] slice) keeps long lines fast.
            recv = None
            p = i - 1
            while p >= 0 and code[p] == " ":
                p -= 1
            if p >= 0 and code[p] == ".":
                recv = _ident_ending_at(code, p)
            elif p >= 1 and code[p - 1:p + 1] == "->":
                recv = _ident_ending_at(code, p - 1)
            keep = ((recv is not None and recv in tainted)
                    or name in _PURE_CTORS.get(lang, ())
                    or name in _STRING_BUILDERS)
            if not keep:
                depth, p = 0, k
                while p < n:
                    c = code[p]
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    p += 1
                end = p + 1 if p < n else n
                out.append(" " * (end - i))
                i = end
                continue
        out.append(code[i:j])
        i = j
    return "".join(out)


def _ident_ending_at(code, end):
    """Identifier ending just before `end`, or None (issue #222).

    A backwards scan over identifier characters only, so the cost is
    the identifier length, not the line length.
    """
    j = end
    while j > 0 and (code[j - 1].isalnum() or code[j - 1] in "_$"):
        j -= 1
    if j < end and (code[j].isalpha() or code[j] in "_$"):
        return code[j:end]
    return None


_derived_pat_cache = {}


def _derived_pat(tainted):
    """Compiled value-reference pattern for a tainted-name set,
    memoised: the set grows one name at a time during a fixpoint, so
    rebuilding and recompiling the alternation on every call would
    thrash the regex cache."""
    key = tuple(tainted)
    pat = _derived_pat_cache.get(key)
    if pat is None:
        names = "|".join(re.escape(v) for v in tainted)
        pat = re.compile(r"(?<![\w$.@])(?:" + names + r")(?![\w])")
        if len(_derived_pat_cache) >= 256:
            _derived_pat_cache.clear()
        _derived_pat_cache[key] = pat
    return pat


def _derived_taint(rhs, tainted, lang):
    """Tainted var flowing into an assignment RHS through a pure derived
    expression (issue #222), or None.

    Concatenation, interpolation, method/attribute access on the tainted
    value, subscripting, conditionals and container literals all carry
    the taint; a bare function call wrapping the value (sanitize(u),
    escape(u)) does not — the call may validate — except for known-pure
    constructors (str(u), String(u)) and string-builders
    (`"...".format(u)`, `fmt.Sprintf`). String-literal contents are
    inert: a tainted name that merely appears inside one does not count,
    while f-string / template / PHP-double-quoted interpolations are
    live code.
    """
    if lang not in ("py", "js", "go", "php") or not tainted:
        return None
    # One combined value-reference pattern for all tainted names: a
    # single C-level regex pass over the RHS instead of one search per
    # name. It is also the cheap gate — blanking and call-stripping
    # only remove references, so a raw RHS with no value reference
    # cannot gain one. The second search runs only when the gate
    # passes, and returns the matched name directly.
    pat = _derived_pat(tainted)
    if pat.search(rhs) is None:
        return None
    code = _strip_nonpropagating_calls(
        _blank_strings_keep_interp(rhs, lang), tainted, lang)
    # A line holding several statements (`a = 1; b = u`, minified
    # `var a = 1, b = u`) matches the first assignment and swallows the
    # rest into its RHS — a tainted name there belongs to a later
    # statement, not this one, so the flow must not be attributed here.
    # A trailing `;` is just the statement terminator.
    body = code.strip()
    if body.endswith(";"):
        body = body[:-1]
    if ";" in body or re.search(r",\s*[A-Za-z_$][\w$]*\s*=", body):
        return None
    m = pat.search(code)
    return m.group(0) if m else None


_AUGASSIGN_PATTERNS = {
    "py": re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*\+=\s*(.+)"),
    "js": re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\+=\s*(.+)"),
    "go": re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*\+=\s*(.+)"),
    # PHP string concat-assign is `.=`; numeric `+=` does not build a path.
    "php": re.compile(r"(?<!\w)(\$[A-Za-z_]\w*)\s*\.=\s*(.+)"),
}


def _augassign_match(code, lang):
    """(lhs, rhs) for `lhs += rhs` (PHP: `lhs .= rhs`), else None."""
    pat = _AUGASSIGN_PATTERNS.get(lang)
    if not pat:
        return None
    m = pat.search(code)
    return (m.group(1), m.group(2)) if m else None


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
            if lang == "js" and "{" in pat:
                continue  # JS destructuring: group(1) is a name list,
                # not a single variable. The Ruby sigil pattern
                # ([@$]{1,2}...) only has a `{1,2}` quantifier, so it
                # must NOT be skipped: `@q = q` copies into @q, and
                # skipping it would match the bare `q` inside `@q`.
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
                    if desc is None and lang == "js" and "{" in pat:
                        # Destructuring the request object itself
                        # (`const {query} = req`, issue #222): each name
                        # is user input, like req.query.
                        bare = rhs.strip().rstrip(";").strip()
                        if bare in ("req", "request"):
                            desc = bare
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
        if lang == "rs":
            # stdin reads into an existing buffer (`read_line(&mut x)`)
            # taint the buffer, not an assignment result (issue #43).
            m = re.search(
                r"(?:stdin\s*\(\s*\)|(?<![A-Za-z0-9_.])stdin)\s*\.\s*"
                r"read_(?:line|to_string)\s*\(\s*&mut\s+([A-Za-z_]\w*)",
                code)
            if m:
                tainted.setdefault(m.group(1), m.group(0).strip()[:60])
    changed = True
    while changed:
        changed = False
        for line in lines:
            code = _code_line(line, lang)
            copy = _copy_assign(code, lang)
            if copy and copy[1] in tainted and copy[0] not in tainted:
                tainted[copy[0]] = tainted[copy[1]]
                changed = True
            if (lang in ("py", "js", "go", "php") and tainted
                    and "=" in code and not copy):
                # Taint flows through derived expressions (issue #222):
                # `p = "/data/" + u`, `p = u.strip()`, `p = f"{u}"`.
                # Skipped for plain copies (handled above) and for lines
                # with no assignment at all.
                for pat in ASSIGN_PATTERNS[lang]:
                    m = _assign_match(code, pat, lang)
                    if not m:
                        continue
                    if lang == "js" and "{" in pat:
                        break  # destructuring: handled in the first pass
                    # avoid `==`, `!=`, `<=`, `>=` false matches: a
                    # comparison is not an assignment.
                    if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*",
                                code[m.start():]):
                        continue
                    lhs, rhs = m.group(1), m.group(2)
                    src = _derived_taint(rhs, tainted, lang)
                    if src and lhs not in tainted:
                        tainted[lhs] = tainted[src]
                        changed = True
                    break
                # Augmented assignment: `p += u` / PHP `$p .= $u`.
                aug = _augassign_match(code, lang)
                if aug:
                    src = _derived_taint(aug[1], tainted, lang)
                    if src and aug[0] not in tainted:
                        tainted[aug[0]] = tainted[src]
                        changed = True
            if lang == "rs":
                # taint flows through format!/concat builds of a tainted
                # value (issue #43): `let u = format!("...{}", x)`.
                for pat in ASSIGN_PATTERNS["rs"]:
                    m = _assign_match(code, pat, "rs")
                    if not m:
                        continue
                    lhs, rhs = m.group(1), m.group(2)
                    src_var = _rs_format_taint(rhs, tainted)
                    if src_var and lhs not in tainted:
                        tainted[lhs] = tainted[src_var]
                        changed = True
                    break
    return tainted


# Inter-procedural taint (issue #223), within one file: py / js / go only.
_FUNC_DECL = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    "js": re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*"
                     r"([A-Za-z_$][\w$]*)\s*\("),
    "go": re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),
    "rs": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+"
                     r"([A-Za-z_]\w*)\s*\("),
}
# JS class / object methods have no `function` keyword: `run(cmd) { ... }`.
# A line starting with a name followed by `(...) {` is a method definition
# unless the name is a control keyword (issue #387).
_JS_METHOD_DECL = re.compile(
    r"^\s*(?:(?:static|async|get|set|private|public|protected|readonly|"
    r"override)\s+)*\*?\s*([A-Za-z_$][\w$]*)\s*\(")
_JS_CTRL_KEYWORDS = {"if", "for", "while", "switch", "catch", "with",
                     "do", "else", "try", "return", "class", "function"}
_FUNC_HEAD = {
    "py": r"\bdef\s+",
    "js": r"\bfunction\s*\*?\s*",
    "go": r"\bfunc\s+(?:\([^)]*\)\s*)?",
    "rs": r"\bfn\s+",
}
_PARAM_NAME = {
    "py": r"\s*\*{0,2}([A-Za-z_]\w*)",
    "js": r"\s*(?:\.\.\.)?([A-Za-z_$][\w$]*)",
    "go": r"\s*([A-Za-z_]\w*)",
    # Rust: plain `name: Type`, or a destructured extractor parameter
    # `Query(params): Query<Params>` — the inner name is the parameter.
    "rs": r"\s*(?:(?:web::)?(?:Query|Json|Form|Path)\s*\(\s*(?:mut\s+)?"
          r"([A-Za-z_]\w*)\s*\)|(?:mut\s+)?([A-Za-z_]\w*)\s*:)",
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
        code = _code_line(line, lang)
        m = _FUNC_DECL[lang].match(code)
        args = None
        if m:
            args = call_args(line, _FUNC_HEAD[lang] + re.escape(m.group(1)))
        elif lang == "js":
            # Class / object methods have no `function` keyword:
            # `run(cmd) { ... }` (issue #387). A bare call `run(cmd);`
            # must not become a span, so the declaration must open a
            # block — `)` followed by `{`, allowing a TS return type.
            mm = _JS_METHOD_DECL.match(code)
            if mm and mm.group(1) not in _JS_CTRL_KEYWORDS:
                m = mm
                args, nxt = _call_args_at(
                    line, r"(?<![\w$])" + re.escape(mm.group(1)))
                if (args is None or nxt is None
                        or not re.match(r"(?::[^;{]*)?\{",
                                        line[nxt:].lstrip())):
                    m = None
        if not m:
            continue
        name = m.group(1)
        if args is None:
            args = call_args(line, _FUNC_HEAD[lang] + re.escape(name))
        params = []
        if args and args.strip():
            for part in _split_top_level_args(args):
                pm = re.match(_PARAM_NAME[lang], part)
                # the Rust pattern has two groups (destructured extractor
                # vs plain `name: Type`); take whichever matched.
                params.append(next((g for g in pm.groups() if g), None)
                              if pm else None)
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


def _call_sites(lines, lang, name, method=False):
    """Argument lists (top-level split) of each call `name(...)`.

    Declaration headers are skipped so `def run(x):` never seeds itself,
    while calls placed on the same line after `:` / `{` (issue #388)
    are still collected. `obj.name(...)` is ignored unless method=True,
    which collects those `obj.name(...)` calls (issue #387).
    """
    if method:
        pat = r"\." + re.escape(name)
    else:
        pat = r"(?<![\w.$])" + re.escape(name)
    call_re = re.compile(pat + r"\s*\(")
    sites = []
    for i, line in enumerate(lines):
        if name not in line:
            continue  # neither a declaration nor a call of `name`
        code = _code_line(line, lang)
        dm = _FUNC_DECL[lang].match(code)
        if dm:
            _, nxt = _call_args_at(
                line, _FUNC_HEAD[lang] + re.escape(dm.group(1)))
            sep = ":" if lang == "py" else "{"
            pos = line.find(sep, nxt) if nxt is not None else -1
            if pos < 0:
                continue
            body = line[pos + 1:]
            if not call_re.search(_code_line(body, lang)):
                continue
            for args in _iter_call_args([body] + lines[i + 1:], 1, pat):
                sites.append(_split_top_level_args(args))
            continue
        if not call_re.search(code):
            continue
        for args in _iter_call_args(lines, i + 1, pat):
            sites.append(_split_top_level_args(args))
    return sites


def _returner_desc(text, returners):
    """Source description if text calls a tainted-return helper, else None.

    Plain helpers match `name(`; a helper recorded under "method:name"
    (issue #387) matches `obj.name(` instead, so a plain `get(` call is
    never tainted by a method returner of the same name.
    """
    if not returners:
        return None
    # Only helpers actually called in the text can match; collect the
    # called names once instead of compiling a regex per returner on
    # every check (issue #393). Order and matching are unchanged.
    called = set(re.findall(r"([A-Za-z_$][\w$]*)\s*\(", text))
    for name, desc in returners.items():
        if name.startswith("method:"):
            if name[7:] not in called:
                continue
            if re.search(r"\." + re.escape(name[7:]) + r"\s*\(", text):
                return desc
        elif name in called and re.search(
                r"(?<![\w.$])" + re.escape(name) + r"\s*\(", text):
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


def _span_is_method(lines, lang, start, name, params):
    """True if the function span starting at `start` is a method.

    py: a `def` indented inside a `class` block; go: a `func` with a
    receiver `(...)` before the name; js: a span matched as a class /
    object method rather than a `function` declaration; rs: a first
    parameter that is `self` (issue #387).
    """
    decl = _code_line(lines[start], lang)
    if lang == "go":
        return bool(re.match(r"^\s*func\s+\(", decl))
    if lang == "js":
        return not _FUNC_DECL["js"].match(decl)
    if lang == "rs":
        args = call_args(lines[start], _FUNC_HEAD["rs"] + re.escape(name))
        if args:
            first = _split_top_level_args(args)[0].strip()
            return bool(re.match(r"^&?\s*(?:mut\s+)?self\b", first))
        return False
    if lang == "py":
        ind = _indent(lines[start])
        if ind == 0:
            return False
        for j in range(start - 1, -1, -1):
            if not lines[j].strip():
                continue
            if _indent(lines[j]) < ind:
                return bool(re.match(r"^\s*class\s+[A-Za-z_]", lines[j]))
        return False
    return False


def _method_arg_offset(lines, lang, start, name, params):
    """Call-arg index of the first real parameter of a method span.

    Python methods carry their receiver (`self`/`cls`) as params[0]
    while call sites pass no receiver, so their arguments start at
    params[1]. Go receivers are already stripped by _FUNC_DECL and
    JS methods have none, so both use 0 (issue #387).
    """
    if lang == "py":
        return 1 if params and params[0] in ("self", "cls") else 0
    if lang == "rs":
        args = call_args(lines[start], _FUNC_HEAD["rs"] + re.escape(name))
        if args:
            first = _split_top_level_args(args)[0].strip()
            if re.match(r"^&?\s*(?:mut\s+)?self\b", first):
                return 1
        return 0
    return 0


def _interproc_facts(lines, lang):
    """(scoped, returners) for helpers defined and called in this file.

    scoped: [(param, start, end, source)] for a parameter that every call
    site passes tainted data (a tainted variable, a direct source, or a
    call to a tainted-return helper); the taint holds only inside that
    function's lines. returners: {func_name: source} for a helper that
    returns tainted data on some path. Functions with no call sites keep
    clean parameters, and so does a parameter passed clean on any call,
    to avoid false positives. Iterated to a fixpoint, bounded.

    Methods are matched by name to `obj.method(...)` call sites, with
    the receiver skipped when mapping arguments to parameters, and a
    method that returns tainted data is recorded under "method:name"
    so it only taints `obj.name(` calls (issue #387).
    """
    returners = {}
    if lang not in _FUNC_DECL:
        return [], returners
    funcs = _function_spans(lines, lang)
    if not funcs:
        return [], returners
    seeded = {}  # (function index, param index) -> source
    if lang == "rs":
        # Framework-registered handlers have no call sites, so their
        # extractor parameters (axum Query/Json/Form/Path, actix-web
        # web::Query/...) are never seeded by the call-site walk —
        # seed them directly (issue #43).
        for fi, (name, start, _end, params) in enumerate(funcs):
            decl_args = call_args(lines[start], _FUNC_HEAD["rs"]
                                  + re.escape(name))
            if not decl_args:
                continue
            for k, part in enumerate(_split_top_level_args(decl_args)):
                if k >= len(params) or not params[k]:
                    continue
                hit = _rs_extractor_param(part)
                if hit:
                    seeded[(fi, k)] = "%s extractor parameter" % hit[0]
    # Per-function facts that do not depend on taint — method-ness,
    # return expressions and call sites — are collected once, before
    # the fixpoint (issue #393). Re-collecting every function's call
    # sites by rescanning the whole file on every round made scan
    # time super-linear in the function count.
    func_info = []
    for name, start, end, params in funcs:
        is_method = _span_is_method(lines, lang, start, name, params)
        # Method returners are keyed "method:name" so _returner_desc
        # only matches them as `obj.name(` calls (issue #387).
        key = "method:" + name if is_method else name
        # Method call sites pass no receiver: their arguments start
        # at params[offset] (issue #387).
        offset = (_method_arg_offset(lines, lang, start, name, params)
                  if is_method else 0)
        returns = []
        for idx in range(start, end + 1):
            m = re.search(r"\breturn\b(.*)", _code_line(lines[idx], lang))
            if m:
                returns.append(m.group(1))
        sites = _call_sites(lines, lang, name, method=is_method)
        func_info.append((key, offset, returns, sites))
    for _ in range(len(funcs) + 1):
        flat = {funcs[fi][3][k]: desc for (fi, k), desc in seeded.items()}
        tainted = find_tainted_vars(lines, lang, returners, flat)
        new_rets = dict(returners)
        for key, _offset, returns, _sites in func_info:
            if key in new_rets:
                continue
            for expr in returns:
                desc = _flow_desc(expr, tainted, lang, returners)
                if desc:
                    new_rets[key] = desc
                    break
        new_seeded = dict(seeded)
        for fi, (name, start, _end, params) in enumerate(funcs):
            _key, offset, _returns, sites = func_info[fi]
            if not sites:
                continue
            for k, pname in enumerate(params):
                if not pname or (fi, k) in new_seeded or k < offset:
                    continue
                descs = [_flow_desc(args[k - offset], tainted, lang,
                                    returners)
                         if k - offset < len(args) else None
                         for args in sites]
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
    am = None
    if lang in ("py", "js", "go", "php") and tainted and "=" in code:
        # Taint flows through derived expressions (issue #222). The
        # first real assignment match is kept in `am` so the clear
        # branch below can reuse it instead of re-matching the line.
        for pat in ASSIGN_PATTERNS[lang]:
            m = _assign_match(code, pat, lang)
            if not m:
                continue
            if lang == "js" and "{" in pat:
                break  # destructuring: handled by find_tainted_vars
            # avoid `==`, `!=`, `<=`, `>=` false matches: a comparison
            # is not an assignment.
            if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*",
                        code[m.start():]):
                continue
            am = m
            lhs, rhs = m.group(1), m.group(2)
            src = _derived_taint(rhs, tainted, lang)
            if src:
                tainted[lhs] = tainted[src]
                origin[lhs] = ind
                return
            break
        # Augmented assignment: `p += u` / PHP `$p .= $u`.
        aug = _augassign_match(code, lang)
        if aug:
            src = _derived_taint(aug[1], tainted, lang)
            if src:
                tainted[aug[0]] = tainted[src]
                origin[aug[0]] = ind
                return
    if lang == "rs":
        # taint flows through a format!/concat build of a tainted value
        # (issue #43): `let u = format!("...{}", x)`.
        for pat in ASSIGN_PATTERNS["rs"]:
            m = _assign_match(code, pat, "rs")
            if not m:
                continue
            lhs, rhs = m.group(1), m.group(2)
            src_var = _rs_format_taint(rhs, tainted)
            if src_var:
                tainted[lhs] = tainted[src_var]
                origin[lhs] = ind
                return
            break
    if not clear:
        return
    if am is not None:
        # Reuse the assignment match the derived block already found
        # (it is a real assignment: comparisons were skipped there).
        lhs, rhs = am.group(1), am.group(2)
        op = code[am.end(1):am.start(2)]
        if "||" not in op and "&&" not in op:
            # A tainted name that merely appears inside a string literal
            # (`bson.M{"username": "fixed"}`, issue #222) is inert text,
            # not a reference — so a mention that survives only inside a
            # literal must not block clearing. The blanker runs only when
            # the raw check blocks, keeping the common clean-reassignment
            # path fast.
            if lhs in tainted and ind <= origin.get(lhs, 0):
                if tainted_in_call(rhs, tainted) is None:
                    del tainted[lhs]
                    origin.pop(lhs, None)
                elif tainted_in_call(
                        _blank_strings_keep_interp(rhs, lang),
                        tainted) is None:
                    del tainted[lhs]
                    origin.pop(lhs, None)
        return
    for pat in ASSIGN_PATTERNS[lang]:
        m = _assign_match(code, pat, lang)
        if not m or (lang == "js" and "{" in pat):
            # JS destructuring only: group(1) is a name list, not a
            # single variable. The Ruby sigil pattern's `{1,2}`
            # quantifier must not trigger this skip — it would match
            # the bare `q` inside `@q` and clear the wrong variable.
            continue
        lhs, rhs = m.group(1), m.group(2)
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", code[m.start():]):
            continue
        op = code[m.end(1):m.start(2)]
        if "||" in op or "&&" in op:
            continue  # conditional assignment: never clears
        # A tainted name that merely appears inside a string literal
        # (`bson.M{"username": "fixed"}`, issue #222) is inert text, not
        # a reference — so a mention that survives only inside a literal
        # must not block clearing. The blanker runs only when the raw
        # check blocks, keeping the common clean-reassignment path fast.
        if lhs in tainted and ind <= origin.get(lhs, 0):
            if tainted_in_call(rhs, tainted) is None:
                del tainted[lhs]
                origin.pop(lhs, None)
            elif tainted_in_call(
                    _blank_strings_keep_interp(rhs, lang),
                    tainted) is None:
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
        if m.start() > 0 and code[m.start() - 1] == "$":
            # $$var = ... writes through a variable variable, not to
            # $var itself (issue #360): it must not untaint $var.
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


_IDENT_RE = re.compile(r"[@$]?[A-Za-z_$][\w$]*")


def tainted_in_call(arg_text, tainted):
    """Return the tainted var name flowing into this call, or None.

    The identifiers present in the text are collected once and only
    tainted names among them get the whole-word regex check (issue
    #393): with hundreds of tainted variables, running a freshly
    compiled per-variable regex for each one on every call made the
    interprocedural fixpoint super-linear. Iteration stays in
    tainted-map order, and a name that is not identifier-shaped
    still goes through word_in, so results are unchanged.
    """
    if not tainted:
        return None
    present = set(_IDENT_RE.findall(arg_text))
    for var in tainted:
        if var not in present and _IDENT_RE.fullmatch(var):
            continue
        if word_in(arg_text, var):
            return var
    return None


def _source_call_text(args, m):
    r"""The full source call, not the pattern's prefix (issue #573).

    TAINT_SOURCES patterns stop where the shape ends — ``input\s*\(`` ends at
    the opening paren, and ``os\.environ\.get\s*\(\s*['"]HTTP_`` ends inside
    the key string — so `m.group(0)` is a stub like `input(`. Left as-is it
    reached the console and the JSON/SARIF `taint_flow` field as
    `taint: input( -> system`. Extend to the balanced closing paren, tracking
    quotes so a `)` inside the argument does not end the call early.

    The scan starts at the match, not after it, so a pattern that ends inside a
    string (`...HTTP_`) is recognised as already being inside one. Patterns
    with no unbalanced paren (`request.args`, `sys.argv`) are returned
    unchanged.
    """
    text = m.group(0)
    if "(" not in args[m.start():m.end()]:
        return text
    depth = 0
    quote = None
    escaped = False
    for j in range(m.start(), len(args)):
        ch = args[j]
        if escaped:
            escaped = False
            continue
        if quote:
            if ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and j >= m.end() - 1:
                return args[m.start():j + 1]
    return text


def _flow_in(args, tainted, lang):
    """Taint flow into call arguments against an explicit tainted map.

    Returns (var_name_or_None, source_text_or_None). Detects variables
    assigned from tainted sources AND direct source usage such as
    query($_GET['id']) (1-hop).
    """
    if args is None:
        return None, None
    if lang == "rs":
        # A tainted name that merely appears inside a string literal
        # (a column named like the variable, `format!("... id ...")`)
        # is inert text, not a variable reference. Blank literal
        # contents first; `format!` `{...}` interpolations are live
        # code and are kept by _rs_strip_strings.
        args = _rs_strip_strings(args)
    var = tainted_in_call(args, tainted)
    if var:
        return var, tainted[var]
    for pat in TAINT_SOURCES[lang]:
        m = re.search(pat, args)
        if m:
            return None, _source_call_text(args, m)
    return None, None


def _py_comment_at(line):
    """Index where a `#` comment starts on a Python line, or None.

    The `#` must lie outside a string literal: a `#` inside quotes
    (``"#tag"``, ``f"{x}#y"``) is text, not a comment. No other
    language is handled here — `_in_string` already treats `//`
    comments as non-code for js/go/php/cs/rs.
    """
    in_str = None
    i = 0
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
        elif ch == "#":
            return i
        i += 1
    return None


# Characters that can change paren/string state while scanning a call's
# arguments. _call_args_at jumps between them instead of walking every
# character (issue #141).
_PAREN_SCAN_RE = re.compile(r"""["'`\\()]""")


def _call_args_at(line, func_pat, pos=0, lang=None):
    """Argument text of the first func_pat( ... ) call at or after pos.

    Returns (args, next_pos), where next_pos is the index just past
    the call's closing paren, or (None, None) if no call is found.
    Handles nested parens and skips quoted strings, so a `)` inside a
    string literal does not end the call. An unterminated call returns
    the rest of the line with next_pos at its end, as call_args did.

    A match that starts inside a string literal or a comment is not
    a call at all — sink-shaped text that does not run (``# os.system(b)``,
    ``x = "os.system(b)"``) must not be reported (issue #386). When
    `lang` is given, `_in_string` also treats `//` comments as
    non-code for js/go/php/cs/rs, and a `#` comment ends the code
    for py; without it only string literals are skipped.
    """
    comment_at = _py_comment_at(line) if lang == "py" else None
    dnf, ci = _required_literals(func_pat)
    if dnf is not None:
        # the function name must occur at or after pos, or no call
        # can match here (issue #141: skips a whole-line finditer
        # scan for every sink name the line never mentions)
        hay = line[pos:]
        if not _dnf_matches(hay, dnf, ci,
                            hay.lower() if ci else None):
            return None, None
    for m in re.finditer(func_pat + r"\s*\(", line[pos:]):
        start = pos + m.start()
        if comment_at is not None and start >= comment_at:
            return None, None
        if _in_string(line, start, lang):
            continue
        break
    else:
        return None, None
    i = pos + m.end()
    depth = 1
    start = i
    in_str = None
    n = len(line)
    while i < n:
        m2 = _PAREN_SCAN_RE.search(line, i)
        if m2 is None:
            break
        j = m2.start()
        ch = line[j]
        if in_str:
            if ch == "\\":
                i = j + 2
                continue
            if ch == in_str:
                in_str = None
            i = j + 1
        elif ch in "\"'`":
            in_str = ch
            i = j + 1
        elif ch == "(":
            depth += 1
            i = j + 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return line[start:j], j + 1
            i = j + 1
        else:  # backslash outside a string: plain character
            i = j + 1
    return line[start:], len(line)  # unterminated; return what we have


def call_args(line, func_pat, lang=None):
    """Extract the argument text of the first func_pat( ... ) call on a line.

    Handles one level of nested parens. Returns None if no call found.
    """
    args, _ = _call_args_at(line, func_pat, lang=lang)
    return args


def call_args_all(line, func_pat, lang=None):
    """Extract the argument text of every func_pat( ... ) call on a line.

    Same paren/string handling as call_args, applied to each call in
    turn (issue #386): a second sink on the same line, e.g.
    ``os.system(a); os.system(b)``, must be reported too. Returns []
    when the line holds no call; an unterminated call ends the scan.

    A call nested inside another call's arguments is reported too:
    ``os.popen(shlex.quote(os.popen(cmd).read()))`` hides the inner
    sink from a scan that only advances past the outer call — the
    outer call is sanitised away, so without the nested scan the
    inner sink is missed entirely. Nested calls are found by
    rescanning each call's argument text; matches inside strings
    and comments stay excluded, so quoted sink-shaped text is not
    mistaken for a call.
    """
    out = []
    pos = 0
    while True:
        args, nxt = _call_args_at(line, func_pat, pos, lang=lang)
        if args is None:
            return out
        out.append(args)
        # Nested sink calls inside this call's arguments.
        out.extend(call_args_all(args, func_pat, lang=lang))
        if nxt >= len(line):
            return out
        pos = nxt
    return out


def _first_arg(args):
    """Return the first top-level comma-separated argument."""
    parts = _split_top_level_args(args)
    return parts[0] if parts else args


# Characters that can change nesting/string state while splitting
# arguments. _split_top_level_args jumps between them instead of
# walking every character (issue #141).
_SPLIT_SCAN_RE = re.compile(r"""["'`\\(),\[\]{}]""")


def _split_top_level_args(args):
    """Split argument text on top-level commas (nesting/string aware)."""
    parts = []
    depth = 0
    in_str = None
    start = 0
    i = 0
    n = len(args)
    while i < n:
        m = _SPLIT_SCAN_RE.search(args, i)
        if m is None:
            break
        j = m.start()
        ch = args[j]
        if in_str:
            if ch == "\\":
                i = j + 2
                continue
            if ch == in_str:
                in_str = None
            i = j + 1
        elif ch in "\"'`":
            in_str = ch
            i = j + 1
        elif ch in "([{":
            depth += 1
            i = j + 1
        elif ch in ")]}":
            depth -= 1
            i = j + 1
        elif ch == "," and depth == 0:
            parts.append(args[start:j])
            start = j + 1
            i = j + 1
        else:  # backslash outside a string: plain character
            i = j + 1
    parts.append(args[start:])
    return parts


def _iter_call_args(lines, start_line, func_pat):
    """Yield the argument text of every func_pat(...) call starting on
    start_line (1-based), collecting across physical lines until the
    parens balance. Handles several calls on one line.
    """
    text = "\n".join(lines[start_line - 1:])
    first_line = lines[start_line - 1]
    dnf, ci = _required_literals(func_pat)
    if dnf is not None and not _dnf_matches(
            first_line, dnf, ci,
            first_line.lower() if ci else None):
        return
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
    # The (?<!\w) guard on every name (issue #489) keeps the search
    # from retrying at each position inside a long run of word
    # characters, where \w* backtracks to the end of the line
    # looking for `=` -- O(n^2) on a 10 KB comment/string line that
    # happens to contain the gate literals. Same guard as
    # ASSIGN_PATTERNS; a match can only start where an identifier
    # starts, which is also the name group 1 should capture.
    pats = {
        "js": [
            rf"(?<![\w$])([A-Za-z_$][\w$]*)\s*{eq}\s*`[^`]*\$\{{",
            rf"(?<![\w$])([A-Za-z_$][\w$]*)\s*{eq}\s*(?:{qstr}|`[^`]*`)\s*\+\s*(?![\s'\"`])",
            rf"(?<![\w$])([A-Za-z_$][\w$]*)\s*{eq}\s*[A-Za-z_$][\w$.\[\]()]*\s*\+\s*['\"`]",
        ],
        "py": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*f['\"]",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*%\s*(?:\(|\w)",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\.format\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\+\s*(?![\s'\"])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*['\"]",
        ],
        "go": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::=|{eq})\s*fmt\.Sprintf\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::=|{eq})\s*(?:{dq}|`[^`]*`)\s*\+\s*(?![\s\"`])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::=|{eq})\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*[\"`]",
        ],
        "php": [
            rf"(?<!\w)(\$[A-Za-z_]\w*)\s*{eq}\s*\"[^\"]*\$",
            rf"(?<!\w)(\$[A-Za-z_]\w*)\s*{eq}\s*{qstr}\s*\.\s*(?![\s'\"])",
            rf"(?<!\w)(\$[A-Za-z_]\w*)\s*{eq}\s*\$[A-Za-z_]\w*(?:->\w+|\[\s*['\"]?\w+['\"]?\s*\])*\s*\.\s*['\"]",
        ],
        # C#: $"..." interpolation, string.Format(...), and "..." + var
        # concatenation. `var`/`string` prefixes are skipped by the
        # search, which lands on the variable name.
        "cs": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*\$\"[^\"]*\{{",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*(?:string|String)\.Format\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*(?:{dq})\s*\+\s*(?![\s\"])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*{eq}\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*\"",
        ],
        # Rust: format!(...) and string concat with + (String + &str).
        # Also "<lit>".to_string() / String::from("<lit>") + &var, where
        # the owned literal hides the concat from the plain patterns.
        "rs": [
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*format!\s*\(",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:{dq}|`[^`]*`)\s*\+\s*(?![\s\"`])",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*[A-Za-z_][\w.\[\]()]*\s*\+\s*[\"`]",
            rf"(?<!\w)([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:{dq}\s*\.\s*(?:to_string|to_owned)\s*\(\s*\)|String::from\s*\(\s*{dq}\s*\))\s*\+\s*(?![\s\"`])",
        ],
    }
    if lang == "rb":
        # Ruby: any interpolating string form — "...", `...`, %Q, %x,
        # bare %() — with live #{...}. A line regex cannot see paired
        # %Q delimiters (braces nest), so reuse _rb_interp_present,
        # which already knows %Q (and stays silent for %q, %w, %i).
        # Statements are split from the joined text, so a %Q literal
        # spanning lines — or holding a `;` — stays one statement.
        # `=>` and `==` are not assignments, and a hash literal's
        # values are bound parameters at a where() sink, not SQL text.
        sites = []
        text = _rb_code_text("\n".join(lines))
        line_starts = [0]
        for i, ch in enumerate(text):
            if ch == "\n":
                line_starts.append(i + 1)
        spans = _rb_string_spans(text)
        for off, stmt in _rb_statement_spans(text):
            m = _rb_assign_match(stmt, spans, off)
            if not m:
                continue
            var, op, rhs = m
            if op != "=" or _rb_hash_literal(rhs):
                continue
            if _rb_interp_present(rhs):
                ln = 1
                while ln < len(line_starts) and line_starts[ln] <= off:
                    ln += 1
                sites.append((var, ln - 1))
        return sites
    sites = []
    lang_pats = pats.get(lang)
    if not lang_pats:
        return sites
    # DNF pre-filter per pattern, computed once (issue #141: each
    # pattern scan over a minified line costs ~0.15 s).
    gated = [(_required_literals(p), p) for p in lang_pats]
    need_lower = any(ci for (_dnf, ci), _p in gated)
    for idx, line in enumerate(lines):
        code = _code_line(line, lang)
        if lang == "rs" and re.search(r"(?<![=!<>])=\s*$", code) \
                and idx + 1 < len(lines):
            # rustfmt puts the format! on the next line (`let q =\n
            # format!(...)`); join it so the site is still found.
            code = code + " " + _code_line(lines[idx + 1], lang).strip()
        code_lower = code.lower() if need_lower else None
        for (dnf, ci), pat in gated:
            if dnf is not None \
                    and not _dnf_matches(code, dnf, ci, code_lower):
                continue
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
        self._fmt_asof_line = 0  # lines replayed into _fmt_asof_state (rs)
        self._fmt_asof_state = set()
        self._fmt_stmts = None  # [(lineno, indent, col, off, stmt)] (rb)
        self._fmt_spans = None  # string spans of the joined code text
        self._fmt_idx = 0       # statements replayed so far (rb)
        self._fmt_pos = (0, 0)  # sink position state is current for (rb)
        self._fmt_state = set()
        self._fmt_hash_state = {}  # var -> indent of its hash assignment
        self._fmt_truthy = {}   # var -> True/False (nil/false is False)
        self._loop_tail_cache = {}  # loop head -> whole-body back-edge taint
        self._rb_code_lines = None  # comment-stripped lines, built once

    def formatted_at(self, lineno):
        """Formatted vars whose assignment's function encloses lineno."""
        idx = lineno - 1
        return {name for name, start, end in self._fmt_scoped
                if start <= idx <= end}

    def _fmt_statements(self):
        """[(lineno, indent, col, off, stmt)] for the file, built once.

        Statements are split from the comment-stripped whole text
        (`_rb_code_text`), so a multi-line `%Q` assignment stays one
        statement and each statement knows where it starts — the
        incremental replay below can stop at a sink position. `indent`
        is the leading whitespace of the statement's physical line:
        a hash assignment nested inside an if/else may not run, so the
        replay records how deep it sits.
        """
        if self._fmt_stmts is None:
            code_text = _rb_code_text("\n".join(self.lines))
            self._fmt_spans = _rb_string_spans(code_text)
            line_starts = [0]
            for i, ch in enumerate(code_text):
                if ch == "\n":
                    line_starts.append(i + 1)
            stmts, ln = [], 1
            for off, stmt in _rb_statement_spans(code_text):
                while ln < len(line_starts) and line_starts[ln] <= off:
                    ln += 1
                start = line_starts[ln - 1]
                line_indent = _indent(code_text[start:line_starts[ln]]
                                      if ln < len(line_starts)
                                      else code_text[start:])
                stmts.append((ln, line_indent,
                              off - line_starts[ln - 1], off, stmt))
            self._fmt_stmts = stmts
        return self._fmt_stmts

    def _ruby_state_asof(self, lineno, col=None):
        """(formatted, {var: indent}) Ruby vars as of a sink position.

        `find_formatted_vars` is file-wide, so a variable interpolated
        later in the file — or reassigned to a constant before the sink
        — would wrongly flag an earlier or cleaned `where(q)`. Replay
        assignments in order instead. A plain `=` assignment to an
        interpolated string adds the name; a plain `=` to anything
        else removes it (and the hash mark). `||=`/`&&=` assign only
        when Ruby's truthiness says so — `nil`/`false` lets `||=`
        assign, a truthy value lets `&&=` assign — so the replay
        tracks each variable's known truthiness and treats an
        unknown prior value conservatively (an interpolated RHS is
        assumed to assign; a clean RHS is assumed not to). A hash
        literal assignment records the name with its indent and does
        NOT clear the formatted flag: a hash assignment nested inside
        an if may not run, so the sink decides the exemption from the
        recorded indent (only a hash at or above the sink's indent
        exempts). A statement counts only when it starts before
        the sink (lineno, col); with col=None the whole sink line
        counts. Incremental like taint_asof (#228): only statements
        since the last call are replayed, restarting when a caller
        moves backwards. Other languages keep the file-wide set.
        """
        if self.lang != "rb":
            return set(self.formatted), {}
        limit = (lineno, col if col is not None else float("inf"))
        if limit < self._fmt_pos:
            self._fmt_idx = 0
            self._fmt_state = set()
            self._fmt_hash_state = {}
            self._fmt_truthy = {}
        stmts = self._fmt_statements()
        spans = self._fmt_spans
        while self._fmt_idx < len(stmts):
            slineno, sindent, scol, soff, stmt = stmts[self._fmt_idx]
            if (slineno, scol) >= limit:
                break
            m = _rb_assign_match(stmt, spans, soff)
            if m:
                var, op, rhs = m
                truthy = self._fmt_truthy.get(var)
                if op == "=":
                    assigns = True
                elif op == "||=":
                    assigns = True if truthy is False \
                        else False if truthy is True else None
                else:  # "&&="
                    assigns = True if truthy is True \
                        else False if truthy is False else None
                if assigns is not False:
                    if _rb_hash_literal(rhs):
                        if assigns is True:
                            self._fmt_hash_state[var] = sindent
                            self._fmt_truthy[var] = True
                    elif _rb_interp_present(rhs):
                        if assigns is True or assigns is None:
                            self._fmt_state.add(var)
                            self._fmt_hash_state.pop(var, None)
                            self._fmt_truthy[var] = True
                    elif assigns is True:
                        self._fmt_state.discard(var)
                        self._fmt_hash_state.pop(var, None)
                        t = _rb_truthiness(rhs, self._fmt_truthy)
                        if t is None:
                            self._fmt_truthy.pop(var, None)
                        else:
                            self._fmt_truthy[var] = t
            self._fmt_idx += 1
        self._fmt_pos = limit
        return set(self._fmt_state), dict(self._fmt_hash_state)

    def formatted_asof(self, lineno, col=None):
        """Formatted (interpolated-string) vars as of a sink line."""
        if self.lang == "rb":
            return self._ruby_state_asof(lineno, col)[0]
        if self.lang == "rs":
            # Same replay for Rust: a format!/concat assignment adds the
            # name, a plain `=` reassignment to a non-built value removes
            # it (a var reassigned to a constant before the sink is no
            # longer a built query), and a copy of a formatted var keeps
            # it. `+=` never matches the assignment patterns, so it
            # leaves the state alone.
            if lineno < self._fmt_asof_line:
                self._fmt_asof_line = 0
                self._fmt_asof_state = set()
            state = self._fmt_asof_state
            while self._fmt_asof_line < lineno \
                    and self._fmt_asof_line < len(self.lines):
                idx = self._fmt_asof_line
                code = _code_line(self.lines[idx], "rs")
                if re.search(r"(?<![=!<>])=\s*$", code) \
                        and idx + 1 < len(self.lines):
                    code = code + " " + _code_line(
                        self.lines[idx + 1], "rs").strip()
                for pat in ASSIGN_PATTERNS["rs"]:
                    m = _assign_match(code, pat, "rs")
                    if not m:
                        continue
                    var, rhs = m.group(1), m.group(2)
                    rhs_clean = rhs.strip().rstrip(";").strip()
                    if _rs_rhs_built(rhs):
                        state.add(var)
                    elif re.fullmatch(r"[A-Za-z_]\w*", rhs_clean):
                        if rhs_clean in state:
                            state.add(var)
                        else:
                            state.discard(var)
                    else:
                        state.discard(var)
                    break
                self._fmt_asof_line += 1
            return set(state)
        return set(self.formatted)

    def hash_vars_asof(self, lineno, col=None):
        """{var: indent} of hash-literal assignments (Ruby)."""
        if self.lang != "rb":
            return {}
        return self._ruby_state_asof(lineno, col)[1]


    def hit(self, rule_id, severity, title, lineno, why, fix, taint=None,
            cwe=None, call=None):
        trace = self._taint_trace(taint, lineno) if taint else None
        return Finding(rule_id, severity, title, self.path, lineno,
                       snippet_of(self.lines, lineno), why, fix, taint,
                       cwe=cwe, trace=trace, call=call)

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


_LITERAL_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f",
                    "v": "\v", "a": "\a"}
_ZERO_WIDTH_ESCAPES = set("bBAZz")
_CLASS_ESCAPES = set("dDwWsS")
# Caps for the DNF pre-filter (issue #141): a pattern with more
# branches than this is left unfiltered rather than slowing every line.
_DNF_MAX_CONJ = 64
_DNF_MAX_PIECES = 8


def _regex_skip_class(src, i):
    """Index just past the [...] starting at src[i] == '['."""
    j = i + 1
    if j < len(src) and src[j] == "^":
        j += 1
    if j < len(src) and src[j] == "]":
        j += 1
    while j < len(src) and src[j] != "]":
        if src[j] == "\\":
            j += 1
        j += 1
    return j + 1


def _regex_matching_paren(src, i):
    """Index just past the ')' matching the '(' at src[i], or None."""
    depth = 0
    j = i
    while j < len(src):
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            j = _regex_skip_class(src, j)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return None


def _regex_split_top_alts(src):
    """Split a pattern into top-level alternatives (depth-0 `|`)."""
    alts, depth, start, i = [], 0, 0, 0
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _regex_skip_class(src, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            alts.append(src[start:i])
            start = i + 1
        i += 1
    alts.append(src[start:])
    return alts


def _regex_quant_allows_zero(src, i):
    """(allows_zero, end_index) for the quantifier at src[i], or None
    if src[i] does not start a quantifier."""
    c = src[i]
    if c == "*":
        return True, i + 1
    if c == "?":
        return True, i + 1
    if c == "+":
        return False, i + 1
    if c == "{":
        m = re.match(r"\{(\d+)(?:,(\d*))?\}", src[i:])
        if not m:
            return None
        return int(m.group(1)) == 0, i + m.end()
    return None


def _regex_parse_seq(src, i, stop_at_paren):
    """Parse one alternative's sequence starting at i.

    Returns (dnf, next_i) where dnf is a list of conjunctions (each a
    list of literal pieces that must all occur in any match of this
    sequence), or (None, next_i) if this sequence cannot be
    pre-filtered. Stops at `|`/`(`/`)` per stop_at_paren, or end.

    Soundness rests on two rules: a piece is only ever a run of
    literal characters that must appear consecutively in the match,
    and a quantifier always ends the current piece — the quantified
    character may repeat (ab+c matches "abbbc", not "abc") or vanish
    (ab?c matches "ac") — so text after it is never adjacent to text
    before it. A group contributes its own DNF (cross-product); a
    zero-allowing quantifier after a group drops the group entirely.
    """
    dnf = [[]]          # list of conjunctions; each is a list of pieces
    run = ""            # literal chars not yet flushed into a piece
    last_was_literal = False

    def flush():
        nonlocal run
        if run:
            for conj in dnf:
                conj.append(run)
            run = ""

    while i < len(src):
        c = src[i]
        if c == "|" and not stop_at_paren:
            break
        if c == ")" and stop_at_paren:
            break
        if c in "^$":
            i += 1
            continue
        if c == ".":
            flush()
            last_was_literal = False
            i += 1
            continue
        if c == "[":
            flush()
            last_was_literal = False
            i = _regex_skip_class(src, i)
            continue
        if c == "\\":
            if i + 1 >= len(src):
                break
            e = src[i + 1]
            if e in _ZERO_WIDTH_ESCAPES:
                i += 2
                continue
            if e in _LITERAL_ESCAPES:
                run += _LITERAL_ESCAPES[e]
                last_was_literal = True
                i += 2
                continue
            if e in _CLASS_ESCAPES or e.isdigit() or e in "xuU" \
                    or e.isalnum():
                # a character class, backreference or hex escape:
                # consumes text but fixes no literal
                flush()
                last_was_literal = False
                i += 2
                continue
            run += e
            last_was_literal = True
            i += 2
            continue
        if c == "(":
            end = _regex_matching_paren(src, i)
            if end is None:
                return None, i
            head = src[i:end]
            if head.startswith(("(?=", "(?!", "(?<=", "(?<!")):
                # zero-width lookaround: contributes nothing
                flush()
                last_was_literal = False
                i = end
                continue
            if re.match(r"\(\?[A-Za-z]*\)$", head):
                # inline-flags group (?i) etc.: zero-width
                i = end
                continue
            if head.startswith("(?("):
                return None, i  # conditional group: bail
            # consuming group: parse its contents (after the header)
            inner_start = i + 1
            if head.startswith("(?P<"):
                gt = src.find(">", i)
                if gt == -1 or gt >= end:
                    return None, i
                inner_start = gt + 1
            elif head.startswith("(?"):
                colon = src.find(":", i)
                if colon == -1 or colon >= end:
                    return None, i
                inner_start = colon + 1
            sub_dnf = []
            group_has_literal = True
            for alt in _regex_split_top_alts(src[inner_start:end - 1]):
                alt_dnf, _ = _regex_parse_seq(alt, 0, False)
                if alt_dnf is None:
                    # a branch with no literal: a match can go through
                    # it, so the group as a whole requires nothing
                    group_has_literal = False
                    break
                sub_dnf.extend(alt_dnf)
            if not group_has_literal:
                # the group contributes nothing: skip it (and a
                # following quantifier, which is then meaningless)
                q = _regex_quant_allows_zero(src, end) \
                    if end < len(src) else None
                flush()
                i = q[1] if q is not None else end
                last_was_literal = False
                continue
            if not sub_dnf:
                return None, i
            # a zero-allowing quantifier after the group drops it
            q = _regex_quant_allows_zero(src, end) \
                if end < len(src) else None
            if q is not None and q[0]:
                flush()  # the group's optionality splits the piece
                i = q[1]
                last_was_literal = False
                continue
            if q is not None:
                i = q[1]
            else:
                i = end
            flush()
            if len(dnf) * len(sub_dnf) > _DNF_MAX_CONJ:
                return None, i
            dnf = [conj + list(sub) for conj in dnf for sub in sub_dnf]
            last_was_literal = False
            continue
        if c in "*+?":
            # a quantifier breaks adjacency (see docstring)
            if c in "*?" and last_was_literal and run:
                run = run[:-1]  # the quantified char may be absent
            flush()
            i += 1
            last_was_literal = False
            continue
        if c == "{":
            q = _regex_quant_allows_zero(src, i)
            if q is None:
                run += c  # literal brace, not a quantifier
                last_was_literal = True
                i += 1
                continue
            if q[0] and last_was_literal and run:
                run = run[:-1]
            elif last_was_literal and run:
                # {n,m} with n >= 1: the char repeats n times
                m2 = re.match(r"\{(\d+)", src[i:])
                if m2:
                    run += run[-1] * (int(m2.group(1)) - 1)
            flush()
            i = q[1]
            last_was_literal = False
            continue
        run += c
        last_was_literal = True
        i += 1
    flush()
    out = []
    for conj in dnf:
        pieces = [p for p in conj if p]
        if not pieces:
            return None, i
        pieces.sort(key=len, reverse=True)
        out.append(tuple(pieces[:_DNF_MAX_PIECES]))
    if len(out) > _DNF_MAX_CONJ:
        return None, i
    return out, i


@lru_cache(maxsize=4096)
def _required_literals(pattern):
    """(dnf, ignore_case) a regex must match, or (None, ci).

    dnf is a tuple of conjunctions (each a tuple of literal pieces);
    a line can match the pattern only if at least one conjunction's
    pieces all occur in it. Returns None when the pattern cannot be
    pre-filtered (a branch with no literal, verbose mode, a
    non-ASCII literal under IGNORECASE, or too many branches).

    This is the pre-filter behind issue #141: a 1 MB minified line
    makes every regex search cost ~10-100 ms, and most rules have no
    business running on it at all. A conjunction is only ever built
    from literal runs that must appear in the match, so skipping a
    line that fails every conjunction can never drop a finding.
    """
    if hasattr(pattern, "pattern"):
        src = pattern.pattern
        ci = bool(pattern.flags & re.IGNORECASE)
    else:
        src = pattern
        ci = False
    if re.search(r"\(\?[^):]*i", src):
        ci = True  # an inline (?i) anywhere: check case-insensitively
    # leading inline-flags group, e.g. (?i) / (?im-s) / (?x) (bail on x)
    m = re.match(r"\(\?([A-Za-z]*)(-[A-Za-z]*)?\)", src)
    if m:
        flags = (m.group(1) or "") + (m.group(2) or "")
        if "x" in flags:
            return None, False  # verbose mode: spaces/comments not literal
        src = src[m.end():]
    dnf = []
    for alt in _regex_split_top_alts(src):
        alt_dnf, _ = _regex_parse_seq(alt, 0, False)
        if alt_dnf is None:
            return None, ci
        dnf.extend(alt_dnf)
    if not dnf or len(dnf) > _DNF_MAX_CONJ:
        return None, ci
    if ci:
        for conj in dnf:
            for piece in conj:
                if not piece.isascii():
                    return None, ci
    return tuple(dnf), ci


def _dnf_matches(line, dnf, ci, line_lower=None):
    """True if some conjunction's pieces all occur in the line."""
    hay = line_lower if ci else line
    for conj in dnf:
        ok = True
        for piece in conj:
            if (piece.lower() if ci else piece) not in hay:
                ok = False
                break
        if ok:
            return True
    return False


def _gated_search(pattern, text):
    """re.search with a DNF pre-filter (issue #141).

    `pattern` may be a string or a compiled pattern. Returns the
    match or None, exactly like re.search — the pre-filter only skips
    the scan when no conjunction's literals occur in the text, which
    can never drop a match. Use it for searches over whole files or
    very long lines, where a bare regex scan costs ~10-100 ms.
    """
    dnf, ci = _required_literals(pattern)
    if dnf is not None and not _dnf_matches(
            text, dnf, ci, text.lower() if ci else None):
        return None
    return re.search(pattern, text)


def regex_rule(ctx, rule_id, severity, title, patterns, why, fix,
               exclude=None, cwe_cb=None):
    """Generic regex-per-line rule. patterns: {lang: [regex, ...]}.

    cwe_cb, when given, is called as cwe_cb(ctx, lineno, line) for a
    matched line and may return a per-finding CWE id that overrides
    the rule's CWE (e.g. CRY004: GCM nonce CWE-323 vs CBC IV
    CWE-329); returning None keeps the rule default.

    Each pattern is first checked against the literal text it must
    contain (see _required_literals): a line that fails every
    conjunction cannot match, so the regex never runs on it. On
    ordinary lines this is a no-op substring check; on a minified
    line it skips most of the per-pattern regex scans (issue #141).
    """
    findings = []
    compiled = []
    for pat in patterns.get(ctx.lang, []):
        dnf, ci = _required_literals(pat)
        compiled.append((pat, dnf, ci))
    need_lower = any(ci and dnf for _p, dnf, ci in compiled)
    for i, line in enumerate(ctx.lines, 1):
        line_lower = line.lower() if need_lower else None
        for pat, dnf, ci in compiled:
            if dnf is not None \
                    and not _dnf_matches(line, dnf, ci, line_lower):
                continue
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
    r"placeholder|dummy|fake|redacted|<[^>]+>|\{[^}]*\}|\$\{|\bpassword123\b|"
    r"\b123456\b|\bqwerty\b)")


def _secret_value_ok(value):
    v = value.strip()
    if PLACEHOLDER_RE.search(v):
        return False
    if len(set(v)) < 4:          # "aaaaaaa", "xxxxxxxx"
        return False
    return True


# Ruby reads of an environment variable name: ENV["NAME"], ENV.fetch("NAME".
# Only the variable name is removed before matching, so a hardcoded
# fallback on the same line (ENV["K"] || "secret", ENV.fetch("K", "secret"))
# is still checked.
_RB_ENV_NAME = re.compile(
    r"\bENV\s*\[\s*['\"][^'\"]*['\"]\s*\]|\bENV\.fetch\(\s*['\"][^'\"]*['\"]")


def _rb_without_env_names(line):
    return _RB_ENV_NAME.sub("ENV", line)


def _rb_secret_value_ok(pattern, line):
    """For a Ruby line, judge the value the pattern captured (its last
    group), not whatever quoted text ends the line, so a placeholder
    followed by a comment or a comma is still recognised."""
    m = re.search(pattern, _rb_without_env_names(line))
    return m is None or _secret_value_ok(m.group(m.lastindex))


# Ruby secret assignments: `key = "..."`, `KEY = "..."`, `key ||= "..."`,
# `key: "..."`, `:key => "..."`, `"key" => "..."` and `config[:key] = "..."`.
_RB_SEC001 = (
    r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
    r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?['\"]?\]?\s*"
    r"(?:=>|\|\|=|=|:)\s*['\"]([^'\"\s]{12,})['\"]")

_RB_SEC002 = (
    r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])['\"]?\]?\s*"  # loophalt: skip=SEC005
    r"(?:=>|\|\|=|=|:)\s*['\"]([^'\"\s]{4,})['\"]")


# ---------------------------------------------------------------------------
# SEC — hardcoded secrets
# ---------------------------------------------------------------------------

def rule_SEC001(ctx):
    """Hardcoded API key / token / secret."""
    pats = {
        "js": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*[:=]\s*"
               r"['\"]([^'\"\s]{12,})['\"]"],
        "py": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*=\s*"
               r"['\"]([^'\"\s]{12,})['\"]"],
        "go": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*[:=]\s*"
               r"\"([^\"]{12,})\""],
        "php": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
                r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*=>?\s*"
                r"['\"]([^'\"\s]{12,})['\"]"],
        "cs": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*[:=]\s*"
               r"\"([^\"]{12,})\""],
        "rs": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|"  # loophalt: skip=SEC005
               r"access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*(?::[^=]+)?=\s*"
               r"\"([^\"]{12,})\""],
        "rb": [_RB_SEC001],
        # IaC (issue #485): HCL `key = "value"`, YAML `key: value` (quotes
        # optional), Dockerfile `ENV KEY=value` / `ARG KEY=value`.
        "tf": [r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*=\s*\"([^\"\s]{12,})\""],
        "yaml": [r"(?i)^\s*(api[_-]?key|apikey|api[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|secret[_-]?token|client[_-]?secret)(?:_\d+|\d+)?\s*:\s*['\"]?([^'\"\s]{12,})['\"]?\s*$"],
        "docker": [r"(?i)(?<![A-Za-z0-9])(API[_-]?KEY|API[_-]?SECRET|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|SECRET[_-]?KEY|SECRET[_-]?TOKEN|CLIENT[_-]?SECRET)(?:_\d+|\d+)?\s*[=\s]\s*['\"]?([^'\"\s]{12,})['\"]?"],
    }

    def exclude(line):
        if ctx.lang == "rb":
            return not _rb_secret_value_ok(_RB_SEC001, line)
        if re.search(r"(?i)(process\.env|os\.environ|getenv)", line):
            return True
        if ctx.lang in ("tf", "yaml", "docker"):
            # IaC values are frequently unquoted (`password: changeme`,
            # `ENV KEY=changeme`) and HCL/YAML interpolate `${...}`, so the
            # placeholder filter has to read the bare trailing token. A value
            # that starts with `$` is a shell/variable reference
            # (`ENV DB_PASSWORD=$DB_PASSWORD`) and never a literal secret.
            m = re.search(r"[=:]\s*['\"]?([^'\"\s]+)['\"]?\s*$", line)
            if m is None or m.group(1).startswith("$"):
                return True
            return not _secret_value_ok(m.group(1))
        # the secret value is the last quoted string on the line; a
        # trailing `;` (Rust) must not hide it from the placeholder
        # check.
        m = re.search(r"['\"]([^'\"]+)['\"]\s*;?\s*$", line)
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
        "js": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]"],
        "py": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*=\s*['\"]([^'\"\s]{4,})['\"]"],
        "go": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*[:=]\s*\"([^\"]{4,})\""],
        "php": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*=>?\s*['\"]([^'\"\s]{4,})['\"]"],
        "cs": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*[:=]\s*\"([^\"]{4,})\""],
        "rs": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*(?::[^=]+)?=\s*\"([^\"]{4,})\""],
        "rb": [_RB_SEC002],
        # IaC (issue #485): the same three assignment shapes as SEC001.
        "tf": [r"(?i)(?<![A-Za-z0-9])(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*=\s*\"([^\"\s]{4,})\""],
        "yaml": [r"(?i)^\s*(passw(or)?d|passwd|pwd)(?:_\d+|\d+)?(?![A-Za-z])\s*:\s*['\"]?([^'\"\s]{4,})['\"]?\s*$"],
        "docker": [r"(?i)(?<![A-Za-z0-9])(PASSW(or)?D|PASSWD|PWD)(?:_\d+|\d+)?(?![A-Za-z])\s*[=\s]\s*['\"]?([^'\"\s]{4,})['\"]?"],
    }

    def exclude(line):
        if ctx.lang == "rb":
            return not _rb_secret_value_ok(_RB_SEC002, line)
        if re.search(r"(?i)(process\.env|os\.environ|getenv|getpass|prompt\s*\()", line):
            return True
        if ctx.lang in ("tf", "yaml", "docker"):
            m = re.search(r"[=:]\s*['\"]?([^'\"\s]+)['\"]?\s*$", line)
            if m is None or m.group(1).startswith("$"):
                return True
            return not _secret_value_ok(m.group(1))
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
            for lang in ("js", "py", "go", "php", "cs", "rs", "rb",
                         # IaC files hold credentials as often as code does
                         # (issue #485): .tf, Kubernetes YAML and Dockerfiles.
                         "tf", "yaml", "docker")}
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
            for lang in ("js", "py", "go", "php", "cs", "rs", "rb",
                         "tf", "yaml", "docker")}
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
        "cs": re.compile(r"\"([^\"]{20,})\""),
        "rs": re.compile(r"\"([^\"]{20,})\""),
        "rb": re.compile(r"['\"]([^'\"\s]{20,})['\"]"),
        # IaC (issue #485): HCL and YAML quote the value; a Dockerfile ENV line
        # may leave it bare, so the closing quote is optional there.
        "tf": re.compile(r"\"([^\"\s]{20,})\""),
        "yaml": re.compile(r"['\"]?([^'\"\s]{20,})['\"]?"),
        "docker": re.compile(r"=([^\s'\"]{20,})"),
    }
    # don't double-report lines already caught by SEC001/SEC002
    findings = []
    lit = str_pat[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if not _gated_search(name_pat, line):
            continue
        if _gated_search(r"(?i)(process\.env|os\.environ|getenv|getpass)", line):
            continue
        if ctx.lang == "rb":
            line = _rb_without_env_names(line)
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
        # A sink call may wrap across lines (Prettier style), so collect
        # each call's full argument list with _iter_call_args instead of
        # matching line-by-line (issue #262). The guard keeps lines with
        # no sink from paying for joining the rest of the file.
        if not re.search(r"\.(query|execute)\s*\(", line):
            continue
        for args in _iter_call_args(ctx.lines, i, r"\.(query|execute)"):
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


def _py_imports_module(lines, module):
    for line in lines:
        statement = line.split("#", 1)[0].split(";", 1)[0]
        parts = statement.split(None, 1)
        if len(parts) != 2 or parts[0] != "import":
            continue
        for item in parts[1].split(","):
            names = item.split()
            if names and names[0].split(".", 1)[0] == module:
                return True
    return False


def _sqli_py(ctx):
    # SQLAlchemy text() is a sink only when the file imports it — a bare
    # text() elsewhere (e.g. an lxml element) is not SQL at all. The
    # qualified sqlalchemy.text() form needs `import sqlalchemy`.
    sa_text_imported = any(
        re.search(r"^\s*from\s+sqlalchemy[\w.]*\s+import\b[^\n#]*\btext\b",
                  line)
        for line in ctx.lines)
    sa_module = sa_text_imported or _py_imports_module(ctx.lines, "sqlalchemy")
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
            # Gate the unbounded receiver match on a cheap literal-anchored
            # search, and bound the receiver itself: the unanchored
            # ([\w.]+) pattern is quadratic on long lines (a 50 KB line
            # took ~8 s) because the engine retries at every position.
            # The gate fails in ~0.1 ms when .raw/.extra is absent; the
            # {1,200} bound caps the cost when one is present (a real
            # Django manager/queryset chain is far shorter) and the
            # engine can still start the match later in the line, so
            # captures are preserved (#522).
            m = (re.search(r"([\w.]{1,200})\.(raw|extra)\s*\(", line)
                 if re.search(r"\.(?:raw|extra)\s*\(", line) else None)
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
    # DOMXPath::query() is XPath, not SQL — rule_XPATH001 owns it, so a
    # ->query() on a DOMXPath variable must not fire SQLI004 (issue #161).
    # The exclusion is scoped to that sink call only: a database sink on
    # the same line (mysqli_query, a non-DOMXPath ->query()) still counts.
    domxpath = _php_domxpath_vars(ctx.lines)
    out = []
    for i, line in enumerate(ctx.lines, 1):
        sink_args = []
        for m in re.finditer(r"(mysql_query|mysqli_query)\s*\(", line):
            args = call_args(line[m.start():],
                             r"(mysql_query|mysqli_query)")
            if args is not None:
                sink_args.append(args)
        sink_args += _php_query_sink_args(line, domxpath, False)
        for args in sink_args:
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
                break
            if taint_var and "?" not in args:
                out.append(ctx.hit(
                    "SQLI004", "high", "Tainted input into SQL query (PHP)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "query")))
                break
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
        # Mask string literals inside the expression: "#{ 'params' }"
        # interpolates a constant word, not the params source.
        var, src = ctx.flow(_rb_mask_string_contents(expr), lineno)
        if var or src:
            return var, src
    # Shorthand interpolation: "#@path", "#@@count", "#$home" inside
    # a double-quoted (or %Q / backtick) string interpolate the
    # variable directly, with no #{...} wrapper. Only interpolating
    # spans survive the blanking above, so '#@...' in a single-quoted
    # literal or a comment never reaches here.
    for m in re.finditer(r"(?<!\\)#(@@?[A-Za-z_]\w*|\$[A-Za-z_]\w*)",
                         text):
        var, src = ctx.flow(m.group(1), lineno)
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
            if (_m.start(), args) in seen:
                continue  # same call found twice (paren + command-style)
            seen.add((_m.start(), args))
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            # State as of the sink call itself: statements after it on
            # the same line must not leak in (a later %Q assignment
            # cannot taint this call, a later clean reassignment
            # cannot hide it). A variable holding a hash literal is
            # a bound condition, not SQL text, in either branch — but
            # only when the hash assignment sits at or above this
            # sink's indent: a hash assigned inside an if may not
            # have run, so the variable may still hold a string.
            formatted, hash_vars = ctx._ruby_state_asof(i, _m.start())
            sink_indent = _indent(line)
            hash_held = lambda v: v is not None and v in hash_vars \
                and hash_vars[v] <= sink_indent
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
            elif first in formatted and not hash_held(first):
                out.append(ctx.hit("SQLI005", "high",
                                   "SQL injection via interpolated string (Ruby)",
                                   i, SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "where")))
            elif (taint_var or taint_src) and "?" not in args \
                    and not _rb_hash_condition(args) \
                    and not hash_held(taint_var):
                # hash conditions (where(name: x)) are parameterized and
                # safe; a bare tainted variable — or a direct source such
                # as params[:query] with no variable — as the query is not.
                out.append(ctx.hit(
                    "SQLI005", "high", "Tainted input into SQL query (Ruby)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "where")))
    return out


def _cs_interp_present(text):
    """True when text holds a live C# `$"..."` interpolation."""
    return re.search(r'\$@?"[^"]*\{(?!\{)', text) is not None


def _cs_efcore_placeholder_free(query: str) -> bool:
    """True when a raw-SQL argument carries no EF Core parameter placeholder.

    `FromSqlRaw("... = {0}", name)` and `ExecuteSqlRaw("... = @p0", name)` pass
    their values as parameters; a query with neither `{n}` nor `@name` has to
    interpolate them into the text instead.
    """
    return not re.search(r"\{\d+\}|@[A-Za-z_]", query)


def _sqli_cs(ctx):
    """C# SqlCommand / SqlDataAdapter / CommandText built from user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for name in ("SqlCommand", "SqlDataAdapter"):
            args = call_args(code, r"new\s+" + name)
            if args is None:
                continue
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_cs_interp_present(first)
                       or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                       or "String.Format(" in first
                       or "string.Format(" in first
                       or first in ctx.formatted_at(i))
            if dynamic:
                out.append(ctx.hit(
                    "SQLI006", "high",
                    "SQL injection via string building (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, name)))
            elif taint_var and "@" not in first:
                # A bare tainted variable as the query text is not a
                # parameter: only a literal with @placeholders is safe.
                out.append(ctx.hit(
                    "SQLI006", "high", "Tainted input into SQL query (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, name)))
        # EF Core's raw-SQL escape hatches (issue #481). FromSqlRaw and
        # ExecuteSqlRaw are the modern path to raw SQL, and plain SqlCommand is
        # the legacy one, so leaving these out missed how most current C#
        # reaches the database. The parameterised forms must stay silent:
        # `FromSqlRaw("... WHERE Name = {0}", name)` passes `name` through a
        # placeholder, and `FromSqlInterpolated($"...{name}")` is parameterised
        # by EF Core itself.
        for ef in (r"\.FromSqlRaw", r"\.FromSqlInterpolated",
                   r"\.FromSql", r"\.ExecuteSqlRaw",
                   r"\.ExecuteSqlInterpolated"):
            args = call_args(code, ef)
            if args is None:
                continue
            first = _first_arg(args).strip()
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_cs_interp_present(first)
                       or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                       or "String.Format(" in first
                       or "string.Format(" in first
                       or first in ctx.formatted_at(i))
            if ef == r"\.FromSqlInterpolated" or ef == r"\.ExecuteSqlInterpolated":
                # The interpolated form is parameterised unless the argument is
                # a string built some other way.
                if _cs_interp_present(first):
                    continue
            if dynamic:
                out.append(ctx.hit(
                    "SQLI006", "high",
                    "SQL injection via string building (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "EF Core raw SQL")))
            elif taint_var and _cs_efcore_placeholder_free(first):
                out.append(ctx.hit(
                    "SQLI006", "high", "Tainted input into SQL query (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "EF Core raw SQL")))
        # cmd.CommandText = <query> — the query can be set after the
        # parameterless constructor, so the assignment is a sink too.
        m = re.search(r"\.CommandText\s*=\s*(.+?);?\s*$", code)
        if m:
            first = m.group(1).strip()
            taint_var, taint_src = ctx.flow(first, i)
            dynamic = (_cs_interp_present(first)
                       or re.search(r'"\s*\+\s*|\+\s*"', first) is not None
                       or "String.Format(" in first
                       or "string.Format(" in first
                       or first in ctx.formatted_at(i))
            if dynamic:
                out.append(ctx.hit(
                    "SQLI006", "high",
                    "SQL injection via string building (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "CommandText")))
            elif taint_var and "@" not in first:
                out.append(ctx.hit(
                    "SQLI006", "high", "Tainted input into SQL query (C#)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "CommandText")))
    return out


def _sqli_rs(ctx):
    """Rust SQL injection (issue #43).

    Sinks are the query/execute methods (sqlx `query`/`query_as`,
    rusqlite `Connection::execute`, `client.query`) — a SQL string
    built with `format!` or `+` concat, a `format!`-assigned variable,
    or a tainted variable with no `?`/`$1` placeholder fires. A
    parameterized call (`?` / `$1` placeholders, or a plain literal)
    stays silent. Mirrors _sqli_go, including the literal guard: a
    bare literal cannot carry taint, so a tainted variable name that
    merely appears inside a literal (e.g. a column named like the
    variable) must not flag. Taint is judged on the query argument
    alone (a tainted bound value does not implicate a fixed query),
    and a direct source (`query(&env::args()...)`) counts without an
    intervening variable. A `format!` with no `{}` placeholder is a
    fixed query, and a variable reassigned to a constant before the
    sink is no longer a built query.
    """
    out = []
    # `query_as::<_, User>(...)` (turbofish) is a sink too.
    sink = (r"(?:\.query(?:_as)?|\.execute|sqlx::query(?:_as)?)"
            r"(?:\s*::\s*<[^>]*>)?")
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(sink + r"\s*\(", line):
            continue
        for args in _iter_call_args(ctx.lines, i, sink):
            first = _first_arg(args).strip()
            # Taint is judged on the query argument alone: a tainted
            # bound value (`query(q, &[id])` with a fixed q) is not SQL
            # injection, and a direct source needs no intervening var.
            taint_var, taint_src = ctx.flow(first, i)
            first_bare = first.lstrip("&").strip()
            # content-preserving views of a formatted variable: q.as_str()
            m_view = re.match(
                r"^([A-Za-z_]\w*)\s*\.\s*(?:as_str|as_ref)\s*\(\s*\)$",
                first_bare)
            if m_view:
                first_bare = m_view.group(1)
            # A direct format! counts only when it interpolates or takes
            # tainted input; `format!("...")` with no `{}` is a fixed
            # query, not a build.
            fmt_direct = False
            if "format!" in first:
                m_fmt = re.search(
                    r'format!\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"', first)
                fmt_direct = (bool(m_fmt and "{" in m_fmt.group(1))
                              or taint_var is not None
                              or taint_src is not None)
            if (fmt_direct
                    or re.search(
                        r'"\s*\+\s*|\+\s*"|'
                        r'\.(?:to_string|to_owned)\s*\(\s*\)\s*\+',
                        first) is not None
                    or first_bare in ctx.formatted_asof(i)):
                out.append(ctx.hit("SQLI007", "high",
                                   "SQL injection via string building (Rust)", i,
                                   SQLI_WHY, SQLI_FIX,
                                   taint=_taint_note(taint_var, taint_src,
                                                     "query")))
            elif (taint_var or taint_src) and "?" not in first \
                    and "$1" not in first \
                    and not is_string_literal(first):
                out.append(ctx.hit(
                    "SQLI007", "high", "Tainted input into SQL query (Rust)", i,
                    SQLI_WHY, SQLI_FIX,
                    taint=_taint_note(taint_var, taint_src, "query")))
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
            # Every call on the line, not just the first (issue #386):
            # exec(a); exec(b) is two sinks, not one — the same
            # all-calls loop CMD002 uses, so the JavaScript half of
            # the issue is covered too.
            fired = False
            for args in call_args_all(line, func, ctx.lang):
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
                        taint=_taint_note(taint_var, taint_src, "exec"),
                        call=args))
                    fired = True
            if fired:
                break
    return out


def _py_call_end(expr, open_paren):
    """Index of the `)` closing the `(` at open_paren, or None when the
    parenthesis is never closed. Quoted strings are skipped, so a `)`
    inside a string literal does not end the call."""
    depth = 0
    in_str = None
    k = open_paren
    n = len(expr)
    while k < n:
        ch = expr[k]
        if in_str:
            if ch == "\\":
                k += 1
            elif ch == in_str:
                in_str = None
        elif ch in "\"'":
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return None


def _strip_py_calls(expr, pat):
    """Remove every `pat(...)` call, argument list included.

    The match is only taken outside string literals and the call's
    parentheses are balanced, so a `)` inside a string literal or a
    nested call does not cut the removal short.
    """
    out = []
    i = 0
    n = len(expr)
    while i < n:
        # Find the next match outside string literals.
        j = i
        in_str = None
        m = None
        while j < n:
            ch = expr[j]
            if in_str:
                if ch == "\\":
                    j += 1
                elif ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            else:
                m = pat.match(expr, j)
                if m:
                    break
            j += 1
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i:m.start()])
        close = _py_call_end(expr, m.end() - 1)
        if close is None:
            out.append(expr[m.start():])
            break
        i = close + 1
    return "".join(out)


def _strip_py_shell_sanitizers(expr):
    """Remove shlex.quote(...) calls from an expression.

    shlex.quote() quotes a value so it cannot break out of its shell
    argument, so whatever it wraps is safe for the CMD rule family
    (issue #385) — mirroring _strip_php_shell_sanitizers() for
    escapeshellarg()/escapeshellcmd() (issue #263). Matches only
    outside string literals; parentheses are balanced and quoted
    strings are skipped, so a `)` inside a string literal does not
    end the call.
    """
    return _strip_py_calls(expr, re.compile(r"\bshlex\.quote\s*\("))


def _py_args_literal_only(expr):
    """True when an expression holds only string literals, numbers and
    the shell=True keyword — i.e. nothing dynamic remains once the
    shlex.quote() calls were stripped (issue #385)."""
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', expr)
    code = re.sub(r"'(?:\\.|[^'\\])*'", "''", code)
    code = re.sub(r"\b\d+(?:\.\d+)?\b", "", code)
    code = re.sub(r"\b(shell|True|False|None)\b", "", code)
    code = re.sub(r"[\s+,=()\"']", "", code)
    return code == ""


def _py_last_assignment(ctx, var, upto):
    """Right-hand side of var's last assignment before line `upto`, or
    None when the variable is never assigned in the file."""
    rhs = None
    pat = re.compile(r"\s*" + re.escape(var) + r"\s*=\s*(.+?)\s*$")
    for line in ctx.lines[:upto - 1]:
        m = pat.match(line)
        if m:
            rhs = m.group(1)
    return rhs


def _py_var_shell_safe(ctx, var, upto):
    """True when a Python variable's last assignment before line `upto`
    builds its value only from string literals, numbers and
    shlex.quote() calls — e.g.
    cmd = "ls " + shlex.quote(user)
    Mirrors _php_var_shell_safe() for escapeshellarg() (issue #263).
    """
    rhs = _py_last_assignment(ctx, var, upto)
    if rhs is None:
        return False
    cleaned = _strip_py_shell_sanitizers(rhs)
    return _py_args_literal_only(cleaned)


# Numeric casts (issue #726). int() and float() can only produce a
# number, so a value built from them — plus str() around that number —
# cannot carry a shell metacharacter, no matter what was passed in.
# CMD002 used to flag `os.system("ls " + str(int(user)))` and
# `n = int(user); os.system(n)`, because the sink-side taint check still
# saw the source mention and _cmd_dynamic() treats any identifier as
# dynamic. These helpers answer the narrower question the rule needs:
# is there anything left in the argument that *could* be a command?
_PY_NUMERIC_CAST_RE = re.compile(r"\b(?:int|float)\s*\(")
_PY_STR_CALL_RE = re.compile(r"\bstr\s*\(")
_PY_IDENTIFIER_RE = re.compile(r"\b([A-Za-z_]\w*)\b")
_PY_NOT_VARS = frozenset(("str", "int", "float", "shell",
                          "True", "False", "None"))


def _strip_py_numeric_str(expr):
    """Remove str(...) wrappers whose argument is only literals/numbers.

    str(int(x)) / str(float(x)) stringify a number, which adds no shell
    metacharacters (issue #726). A str(...) around anything else, e.g.
    str(user), is left alone: the caller decides whether what it wraps
    is numeric-only.
    """
    out = []
    i = 0
    n = len(expr)
    while i < n:
        j = i
        in_str = None
        m = None
        while j < n:
            ch = expr[j]
            if in_str:
                if ch == "\\":
                    j += 1
                elif ch == in_str:
                    in_str = None
            elif ch in "\"'":
                in_str = ch
            else:
                m = _PY_STR_CALL_RE.match(expr, j)
                if m:
                    break
            j += 1
        if not m:
            out.append(expr[i:])
            break
        close = _py_call_end(expr, m.end() - 1)
        if close is not None and _py_args_literal_only(
                expr[m.end():close]):
            out.append(expr[i:m.start()])
            i = close + 1
        else:
            out.append(expr[i:m.end()])
            i = m.end()
    return "".join(out)


def _py_numeric_only_expr(expr, ctx, upto, seen=None):
    """True when `expr` cannot carry a shell metacharacter.

    Removes int()/float() casts, str() wrappers around the resulting
    numbers, and substitutes every variable whose own value is
    numeric-only; whatever is left must be string literals, numbers and
    keywords. Variables are resolved through their last assignment
    before line `upto`, recursively, with `seen` guarding cycles
    (issue #726).
    """
    if seen is None:
        seen = set()
    cleaned = _strip_py_calls(expr, _PY_NUMERIC_CAST_RE)

    def repl(match):
        name = match.group(1)
        if name in _PY_NOT_VARS or name in seen:
            return name
        seen.add(name)
        rhs = _py_last_assignment(ctx, name, upto)
        if rhs is not None and _py_numeric_only_expr(rhs, ctx, upto, seen):
            return "0"
        return name

    cleaned = _PY_IDENTIFIER_RE.sub(repl, cleaned)
    # After substitution, str() wraps a number again: str(int(user))
    # became str(0) once the cast was stripped, and n = float(user)
    # became 0 inside str(n).
    cleaned = _strip_py_numeric_str(cleaned)
    return _py_args_literal_only(cleaned)


def rule_CMD002(ctx):
    """Python os.system / shell=True with dynamic command."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for func in (r"os\.system", r"os\.popen",
                     r"subprocess\.(call|run|Popen|check_output)"):
            # Every call on the line, not just the first (issue #386):
            # os.system(a); os.system(b) is two sinks, not one.
            for args in call_args_all(line, func, ctx.lang):
                if "subprocess" in func and not re.search(
                        r"shell\s*=\s*True", args):
                    continue  # list-form subprocess without shell: safe
                # shlex.quote() sanitises what it wraps, so strip those
                # calls before judging the arguments (issue #385),
                # mirroring the escapeshellarg() handling in rule_CMD004
                # (issue #263). Judge taint on the cleaned arguments so a
                # partially sanitised command still names the tainted part.
                clean_args = _strip_py_shell_sanitizers(args)
                if clean_args != args and _py_args_literal_only(clean_args):
                    continue  # fully sanitised: nothing dynamic left
                # int()/float() can only produce digits, so a command
                # assembled from them — and from variables holding them —
                # cannot carry a shell metacharacter, even though the
                # taint engine still sees the source mention (issue #726).
                if _py_numeric_only_expr(clean_args, ctx, i):
                    continue
                first = _first_arg(clean_args).strip()
                bare = re.fullmatch(r"([A-Za-z_]\w*)", first)
                if bare and _py_var_shell_safe(ctx, bare.group(1), i):
                    continue  # built only from literals + shlex.quote()
                args = clean_args
                asof = ctx.taint_asof(i)
                dyn, taint_var = _cmd_dynamic(args, asof)
                if dyn:
                    if taint_var:
                        taint = (f"{ctx.tainted[taint_var] if taint_var in ctx.tainted else asof[taint_var]}"
                                 f" -> {func.split('.')[-1]}")
                    else:
                        # Direct source, e.g. os.system(sys.argv[1]): no
                        # tainted variable, so _cmd_dynamic gives no note
                        # and the finding ranks P2. Consult ctx.flow(),
                        # as CMD001/CMD003 do, to surface the source.
                        _flow_var, flow_src = ctx.flow(args, i)
                        taint = _taint_note(_flow_var, flow_src,
                                            func.split('.')[-1])
                    out.append(ctx.hit(
                        "CMD002", "critical",
                        "Command injection via shell (Python)", i,
                        CMD_WHY,
                        "Use subprocess.run([...]) with an argument list and "
                        "shell=False (the default).",
                        taint=taint, call=args))
    return out


# Literal patterns for Go allowlist guards (issue #264). The identifier
# is never interpolated into a pattern: each regex captures a generic
# identifier and the code compares it in Python, so this module no
# longer trips its own REDOS002 rule the way the old
# `re.search(... + esc + tail ...)` lines did.
_GO_ALLOW_MAP_RE = re.compile(r"!\s*(\w+)\s*\[\s*(\w+)\s*\]")
_GO_ALLOW_COMMA_OK_RE = re.compile(
    r",\s*ok\s*:?=\s*(\w+)\s*\[\s*(\w+)\s*\]\s*;\s*!ok\b")
_GO_ALLOW_CONTAINS_RE = re.compile(
    r"!\s*slices\.Contains\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)")
_GO_ALLOW_SWITCH_RE = re.compile(r"^\s*switch\s+(\w+)\s*\{")
_GO_EXIT_RE = re.compile(
    r"\breturn\b|\bpanic\s*\(|\bos\.Exit\s*\(|\blog\.Fatal\w*\s*\("
    r"|\blog\.Panic\w*\s*\(")
_GO_STRING_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"|`[^`]*`|\'(?:[^\'\\]|\\.)*\'')
_GO_FUNC_RE = re.compile(r"\bfunc\s*(\(|[A-Za-z_])")
_GO_CASE_RE = re.compile(r"\bcase\s")
_GO_DEFAULT_RE = re.compile(r"\bdefault\s*:")
_GO_ASSIGN_OP_RE = re.compile(r":=|(?<![=!<>])=(?!=)")


def _strip_go_strings(line):
    """Go line with string and rune literals blanked, so a guard (or an
    exit) mentioned inside a literal is not mistaken for code."""
    return _GO_STRING_RE.sub('""', line)


def _go_block_end_and_exits(lines, start, open_col):
    """(end_line, exits) for the { ... } block opening at
    lines[start][open_col].

    end_line is the 0-based index of the line holding the matching `}`.
    exits is True when a top-level statement of the block exits
    (return / panic / os.Exit / log.Fatal* / log.Panic*); an exit
    nested inside an inner if/for/switch does not count, since it may
    not run.
    """
    depth = 0
    exits = False
    started = False
    for j in range(start, len(lines)):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        k = open_col if j == start else 0
        while k < len(code):
            ch = code[k]
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return j, exits
            elif started and depth == 1 and _GO_EXIT_RE.match(code, k):
                exits = True
            k += 1
    return len(lines) - 1, exits


def _go_switch_has_exiting_default(lines, start, open_col):
    """True if the switch opening at lines[start][open_col] has a
    `default:` clause whose body exits at its top level AND every
    `case` clause lists only string literals — an unmatched value can
    then never reach a sink after the switch (issue #264). A switch
    with no default, a default that only logs, or a non-literal case
    (a value the switch does not constrain) does not count: any other
    value falls through to the sink unvalidated."""
    depth = 0
    in_default = False
    default_exits = False
    all_literal = True
    for j in range(start, len(lines)):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        k = open_col if j == start else 0
        while k < len(code):
            ch = code[k]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return default_exits and all_literal
            elif depth == 1:
                m = _GO_DEFAULT_RE.match(code, k)
                if m:
                    in_default = True
                    k += len(m.group(0))
                    continue
                m = _GO_CASE_RE.match(code, k)
                if m:
                    in_default = False
                    colon = code.find(":", m.end())
                    if colon < 0:
                        all_literal = False
                        k = len(code)
                    else:
                        rest = code[m.end():colon].replace(
                            '""', "").replace(",", "").strip()
                        if rest:
                            all_literal = False
                        k = colon + 1
                    continue
                if in_default and _GO_EXIT_RE.match(code, k):
                    default_exits = True
            k += 1
    return default_exits and all_literal


def _go_reassigned(line, name):
    """True if this line assigns to `name` (`:=`, `=`, `+=`, `++`, ...).

    A guard validated the old value; after a reassignment the sink
    sees a new, unvalidated one (issue #264). Comparisons (`==`,
    `!=`) are not assignments."""
    code = _strip_go_strings(_code_line(line, "go"))
    for stmt in code.split(";"):
        m = _GO_ASSIGN_OP_RE.search(stmt)
        if m and word_in(stmt[:m.start()], name):
            return True
        # `++` / `--` are statements, not expressions, in Go: a plain
        # substring search is enough (and avoids a regex Sonar flags
        # for super-linear backtracking).
        for op in ("++", "--"):
            idx = stmt.find(op)
            if idx >= 0 and word_in(stmt[:idx], name):
                return True
    return False


def _go_collection_tainted(lines, start, upto, collection, name):
    """True if the allowlist `collection` is built from `name` before
    line `upto` — e.g. `allowed := []string{mode}` or
    `allowed[mode] = true` — so membership in it proves nothing about
    the value (issue #264)."""
    for j in range(start, upto):
        code = _strip_go_strings(_code_line(lines[j], "go"))
        for stmt in code.split(";"):
            m = _GO_ASSIGN_OP_RE.search(stmt)
            if (m and word_in(stmt[:m.start()], collection)
                    and word_in(stmt, name)):
                return True
    return False


def _go_allowlist_hit(code, name):
    """(shape, brace, collection) of the allowlist guard on this line
    for `name`, or (None, -1, None). `brace` is the index of the guard
    block's opening `{` in `code`; `collection` is the allowlist
    variable for the map / comma-ok / slices.Contains shapes (None for
    a switch). `code` must already be comment- and string-stripped;
    the identifier must match exactly, so a guard for `mode` never
    validates `mode2` (issue #264).

    Recognised shapes:
    - map-membership check: `if !allowed[name] { ... }`
    - comma-ok form: `if _, ok := allowed[name]; !ok { ... }`
    - slice membership: `if !slices.Contains(allowed, name) { ... }`
    - switch over the value: `switch name {`
    A positive check (`if allowed[name] {`) does not count: execution
    reaches a sink after the block whether or not the check passed.
    Whether the guard actually validates is decided by the caller:
    the rejection branch (or the switch's default) must exit, the
    guard must be in the same function as the sink, and the value
    must not be reassigned before the sink.
    """
    m = _GO_ALLOW_MAP_RE.search(code)
    if m and m.group(2) == name:
        return "map", code.find("{", m.end()), m.group(1)
    m = _GO_ALLOW_COMMA_OK_RE.search(code)
    if m and m.group(2) == name:
        return "comma-ok", code.find("{", m.end()), m.group(1)
    m = _GO_ALLOW_CONTAINS_RE.search(code)
    if m and m.group(2) == name:
        return "contains", code.find("{", m.end()), m.group(1)
    m = _GO_ALLOW_SWITCH_RE.search(code)
    if m and m.group(1) == name:
        return "switch", m.end() - 1, None  # the `{` is the last char matched
    return None, -1, None


def _go_allowlisted(ctx, expr, var, lineno):
    """True if `var` was checked against an allowlist before the sink
    at lineno (issue #264).

    The guard must be in the same function as the sink — a guard in
    an earlier, unrelated function does not count. A map / comma-ok /
    slices.Contains guard counts only when its rejection branch exits
    (return / panic / os.Exit / log.Fatal*), its `if` carries no extra
    `&&` conjunct, and the allowlist collection was not itself built
    from the value. A switch counts only when it has a `default:`
    whose body exits and every `case` lists string literals. A guard
    stops counting once the value is reassigned. A check after the sink
    never counts.
    """
    names = []
    for n in (var, expr.strip()):
        if n and n not in names:
            names.append(n)
    start = 0
    for j in range(lineno - 2, -1, -1):
        if _GO_FUNC_RE.search(
                _strip_go_strings(_code_line(ctx.lines[j], "go"))):
            start = j
            break
    for j in range(start, lineno - 1):  # lines strictly before the sink
        code = _strip_go_strings(_code_line(ctx.lines[j], "go"))
        for name in names:
            shape, brace, collection = _go_allowlist_hit(code, name)
            if shape is None or brace < 0:
                continue
            hdr = code[:brace]
            m_if = re.search(r"\bif\b", hdr)
            if m_if and "&&" in hdr[m_if.start():]:
                # Extra conjunct: the exit needs more than the
                # allowlist check (e.g. `if !allowed[mode] && enforce`),
                # so an unallowlisted value can still reach the sink.
                continue
            if shape == "switch":
                if not _go_switch_has_exiting_default(ctx.lines, j, brace):
                    continue
            elif not _go_block_end_and_exits(ctx.lines, j, brace)[1]:
                continue
            if (collection is not None and _go_collection_tainted(
                    ctx.lines, start, j, collection, name)):
                continue
            if any(_go_reassigned(ctx.lines[k], name)
                   for k in range(j + 1, lineno - 1)):
                continue
            return True
    return False


def rule_CMD003(ctx):
    """Go exec.Command with dynamic args / sh -c."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"exec\.Command")
        if args is None:
            continue
        taint_var, taint_src = ctx.flow(args, i)
        # Direct sources count too: ctx.flow() returns a bare source
        # (e.g. os.Args[1]) as taint_src with no tainted variable, and
        # using it straight in exec.Command is just as injectable as
        # routing it through a variable first (issue #384).
        if re.search(r'"sh"\s*,\s*"-c"', args) and (
                taint_var or taint_src
                or re.search(r",\s*[a-zA-Z_]\w*\s*\)?\s*$", args)):
            out.append(ctx.hit(
                "CMD003", "critical", "Shell invocation via exec.Command (Go)",
                i, CMD_WHY,
                "Call the binary directly with exec.Command(name, args...) "
                "and never route user input through sh -c.",
                taint=_taint_note(taint_var, taint_src, "exec.Command")))
        elif taint_var or taint_src:
            tainted_vars = [v for v in ctx.taint_asof(i)
                            if word_in(args, v)]
            direct = any(re.search(p, _strip_go_strings(args))
                         for p in TAINT_SOURCES["go"])
            if (not direct and tainted_vars
                    and all(_go_allowlisted(ctx, args, v, i)
                            for v in tainted_vars)):
                # Every tainted argument was validated against an
                # explicit allowlist before the sink (issue #264): each
                # value can only be one of the listed literals, so it
                # cannot inject an argument. One unvalidated argument —
                # or a taint source written inline in the call — keeps
                # the finding. (A bare source such as os.Args[1] is
                # caught by `direct` above, issue #384; taint_src is
                # the source description and is set whenever any taint
                # flows, so it must not gate the silence.)
                continue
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


def _php_backtick_spans(line):
    """Backtick shell-exec spans on one PHP line, as (start, end, content).

    A backtick outside a string literal or comment opens a shell-exec
    span (PHP's backtick operator, equivalent to shell_exec()); the
    span closes at the next unescaped backtick. Backticks inside '...'
    / "..." strings or //, # and /* */ comments are literal text, not
    execution (issue #482). A span left open at end of line is read to
    end of line: like the named-function branch of rule_CMD004,
    detection is per line, and the opening line is the right one to
    report.
    """
    spans = []
    i, n = 0, len(line)
    in_str = None
    in_block = False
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
            if ch == "\\":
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
        if line.startswith("//", i) or ch == "#":
            break  # rest of the line is a comment
        if ch in "\"'":
            in_str = ch
            i += 1
            continue
        if ch == "`":
            j = i + 1
            content = []
            while j < n:
                if line[j] == "\\" and j + 1 < n:
                    content.append(line[j:j + 2])
                    j += 2
                    continue
                if line[j] == "`":
                    break
                content.append(line[j])
                j += 1
            spans.append((i, j, "".join(content)))
            i = j + 1
            continue
        i += 1
    return spans


def _php_backtick_judge(content):
    """Backtick span content with escape sequences neutralised.

    Inside a backtick span, ``\\$`` is a literal dollar (no
    interpolation) while ``\\\\$`` is a literal backslash followed by
    a live ``$`` — so blank each escape pair (keeping positions) and
    let the callers judge the result: a ``$`` that survives is a real
    interpolation, and taint flow sees only real variables.
    """
    out = []
    i, n = 0, len(content)
    while i < n:
        if content[i] == "\\" and i + 1 < n:
            out.append("  ")
            i += 2
            continue
        out.append(content[i])
        i += 1
    return "".join(out)


def rule_CMD004(ctx):
    """PHP exec/system/shell_exec/passthru/backtick with dynamic command."""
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
    # PHP backtick operator: `cmd` is exactly shell_exec(cmd), so a
    # span built from user input is command injection (issue #482).
    # A span holding only a constant literal stays silent, matching
    # the is_string_literal exemption above; a span whose value is
    # built only from escapeshellarg() stays silent too (issue #263).
    for i, line in enumerate(ctx.lines, 1):
        for _start, _end, content in _php_backtick_spans(line):
            if not content.strip():
                continue
            clean = _strip_php_shell_sanitizers(content)
            judge = _php_backtick_judge(clean)
            # Unlike a named call, a backtick span is a whole command:
            # the variable is one argument among literal words, so the
            # bare-variable exemption above does not apply. Instead the
            # span stays silent when every $var it interpolates is
            # shell-safe (built only from literals / escapeshellarg(),
            # issue #263) — e.g. `ls $safe` with $safe escaped.
            span_vars = re.findall(r"\$\{?([A-Za-z_]\w*)\}?", judge)
            if span_vars and all(
                    _php_var_shell_safe(ctx, "$" + v, i)
                    for v in span_vars):
                continue
            taint_var, taint_src = ctx.flow(judge, i)
            if "$" in judge or taint_var:
                out.append(ctx.hit(
                    "CMD004", "critical",
                    "Command injection via backtick operator (PHP)", i,
                    CMD_WHY,
                    "Use escapeshellarg() on every argument, or avoid "
                    "shell execution entirely.",
                    taint=_taint_note(taint_var, taint_src,
                                         "backtick operator")))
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


def rule_CMD006(ctx):
    """C# Process.Start / ProcessStartInfo with user-controlled input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for pat, sink in ((r"Process\.Start", "Process.Start"),
                          (r"new\s+ProcessStartInfo", "ProcessStartInfo")):
            args = call_args(code, pat)
            if args is None:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            dynamic = (_cs_interp_present(args)
                       or re.search(r'"\s*\+\s*|\+\s*"', args) is not None
                       or _first_arg(args).strip() in ctx.formatted_at(i))
            # cmd.exe / powershell with a /c / -Command flag routes the
            # rest through a shell: only a dynamic argument makes it
            # injection, like Go's sh -c (CMD003).
            shell = (re.search(r'(?i)"(cmd(\.exe)?|powershell(\.exe)?)"',
                               args) is not None
                     and re.search(r'"(-c|/c|-Command)\b', args) is not None)
            if shell and (taint_var or taint_src or dynamic
                         or re.search(r"[A-Za-z_]\w*\s*\)?\s*$", args)):
                out.append(ctx.hit(
                    "CMD006", "critical",
                    f"Shell invocation via {sink} (C#)", i,
                    CMD_WHY,
                    "Call the binary directly with an argument array and "
                    "never route user input through cmd.exe /c or "
                    "powershell -Command.",
                    taint=_taint_note(taint_var, taint_src, sink)))
            elif taint_var or taint_src:
                out.append(ctx.hit(
                    "CMD006", "high",
                    f"Tainted arg to {sink} (C#)", i,
                    "User input reaches a process argument. Lower risk than "
                    "a shell, but argument injection is still possible.",
                    "Validate/allowlist the argument; avoid cmd.exe /c and "
                    "powershell -Command entirely.",
                    taint=_taint_note(taint_var, taint_src, sink)))
            elif dynamic:
                out.append(ctx.hit(
                    "CMD006", "high",
                    f"Dynamic command via {sink} (C#)", i,
                    CMD_WHY,
                    "Call the binary directly with an argument array and "
                    "never build the command from dynamic strings.",
                    taint=_taint_note(taint_var, taint_src, sink)))
        # psi.Arguments = <value> — the arguments can be set after the
        # ProcessStartInfo constructor, so the assignment is a sink too.
        m = re.search(r"\.Arguments\s*=\s*(.+?);?\s*$", code)
        if m:
            rhs = m.group(1).strip()
            taint_var, taint_src = ctx.flow(rhs, i)
            dynamic = (_cs_interp_present(rhs)
                       or re.search(r'"\s*\+\s*|\+\s*"', rhs) is not None
                       or rhs in ctx.formatted_at(i))
            if taint_var or taint_src or dynamic:
                out.append(ctx.hit(
                    "CMD006", "high",
                    "Tainted/dynamic Arguments on ProcessStartInfo (C#)", i,
                    "User input reaches a process argument. Lower risk than "
                    "a shell, but argument injection is still possible.",
                    "Validate/allowlist the argument; avoid cmd.exe /c and "
                    "powershell -Command entirely.",
                    taint=_taint_note(taint_var, taint_src, "Arguments")))
    return out


def rule_CMD007(ctx):
    """Rust Command::new with sh -c / tainted args (issue #43).

    `Command::new("sh").arg("-c").arg(cmd)` hands the shell a string
    the attacker controls (critical); a tainted program or argument
    without a shell is argument injection (high). A literal program
    with literal args — including a literal `-c` argument — stays
    silent. Builder chains split across lines are read as a whole.
    The `-c` flag is shell severity only for a shell program (or an
    unknown, variable program); `cmd` with `/C` is the Windows shell
    form. String-literal contents are inert: a tainted name that
    merely appears inside a literal ("echo cmd") is not a reference.
    """
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if "Command::new" not in line:
            continue
        args = call_args(line, r"Command::new")
        if args is None:
            continue
        # Join builder-chain continuations (.arg/.args/.output on later
        # lines) so a chain split across lines is judged as a whole.
        chain = _code_line(line, "rs")
        j = i
        while j < len(ctx.lines):
            nxt = _code_line(ctx.lines[j], "rs").strip()
            if nxt.startswith("."):
                chain += " " + nxt
                j += 1
            else:
                break
        first = _first_arg(args).strip()
        prog = first[1:-1] if is_string_literal(first) else None
        # String contents are inert: blank them (keeping format! {…})
        # before flow checks, so a literal word cannot pose as a
        # tainted variable. The shell-flag checks below run on the
        # unblanked chain: they match the literal flags themselves.
        taint_var, taint_src = ctx.flow(_rs_strip_strings(chain), i)
        # .arg("-c") / .args(&["-c", ...]) / .args(["-c", ...]) turns
        # the command into a shell; the whitespace sits inside the
        # optional group, so a long whitespace run cannot make the
        # match quadratic.
        has_dash_c = re.search(
            r"\.args?\s*\(\s*(?:&?\[\s*)?\"-c\"", chain) is not None
        has_slash_c = re.search(
            r"\.args?\s*\(\s*(?:&?\[\s*)?\"/[Cc]\"", chain) is not None
        if prog is None:
            is_shell = has_dash_c or has_slash_c
        elif prog in ("cmd", "cmd.exe"):
            is_shell = has_slash_c
        else:
            is_shell = prog in ("sh", "bash", "zsh", "dash", "ash",
                                "ksh") and has_dash_c
        # a variable passed right after the shell flag (or inside the
        # same .args array) counts as shell input even if the taint
        # map does not know it.
        flag_var = re.search(
            r'(?:"-c"|"/[Cc]")\s*(?:\)\s*)?\.args?\s*\(\s*[A-Za-z_]\w*'
            r'|(?:"-c"|"/[Cc]")\s*,\s*[A-Za-z_]\w*', chain) is not None
        if is_shell and (taint_var or taint_src or flag_var):
            out.append(ctx.hit(
                "CMD007", "critical",
                "Shell invocation via Command::new (Rust)", i,
                CMD_WHY,
                "Call the binary directly with Command::new(name).arg(...) "
                "and never route user input through sh -c.",
                taint=_taint_note(taint_var, taint_src, "Command::new")))
        elif taint_var or taint_src:
            out.append(ctx.hit(
                "CMD007", "high", "Tainted arg to Command::new (Rust)", i,
                "User input reaches a process argument. Lower risk than "
                "sh -c, but argument injection is still possible.",
                "Validate/allowlist the argument; avoid sh -c entirely.",
                taint=_taint_note(taint_var, taint_src, "Command::new")))
    return out


def rule_CMD008(ctx):
    """Ruby Kernel#open / bare open() with leading '|' pipe executes a shell command."""
    out = []
    pat = r"(?<![.\w])(?:Kernel\.)?open"
    for i, _line in enumerate(ctx.lines, 1):
        for m, args in _rb_call_args(ctx, i, pat):
            first = _first_arg(args).strip()
            if not re.match(r"^['\"]\|", first):
                continue
            if _rb_interp_present(first):
                taint_var, taint_src = _rb_interp_flow(ctx, first, i)
            else:
                taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "CMD008", "critical",
                "Command execution via Ruby open() pipe (CWE-78)", i,
                CMD_WHY,
                "Use File.open() for files, URI.open() for URLs, or "
                "IO.popen([cmd, *args]) with an argument array instead of "
                "Kernel#open with a leading '|'.",
                taint=_taint_note(taint_var, taint_src, m.group(0) + "()")))
    return out


# ---------------------------------------------------------------------------
# PATH — path traversal / local file inclusion
# ---------------------------------------------------------------------------

def _py_uses_flask(ctx):
    """True when the file imports Flask (issue #487).

    send_file / send_from_directory are Flask helpers; a bare call in a
    file that never imports Flask is some other function of the same
    name and must stay silent. Mirrors the sqlalchemy.text gate in
    _sqli_py: `import flask` counts, as does
    `from flask import ... send_file` / `... send_from_directory`.
    """
    if _py_imports_module(ctx.lines, "flask"):
        return True
    return any(
        re.search(
            r"^\s*from\s+flask[\w.]*\s+import\b[^#]*"
            r"\b(send_file|send_from_directory)\b",
            line)
        for line in ctx.lines)


FILE_SINKS = {
    "js": [r"(?:fs\.)?(readFile|readFileSync|writeFile|writeFileSync|"
           r"createReadStream|createWriteStream)\s*\("],
    # Python (issue #487): Flask's send_file(path) and
    # send_from_directory(directory, filename) serve a file chosen by
    # the caller — the standard way a Flask app serves user-chosen
    # files. The Flask gate in rule_PATH001 / rule_PATH002 keeps an
    # unrelated local helper of the same name silent.
    "py": [r"(?<![\w.])open\s*\(",
           r"(?<![\w.])send_file\s*\(",
           r"(?<![\w.])send_from_directory\s*\("],
    "go": [r"(?:os|ioutil)\.(Open|OpenFile|ReadFile|WriteFile|Create)\s*\("],
    "php": [r"(?i)\b(file_get_contents|file_put_contents|fopen|readfile|"
            r"include|include_once|require|require_once)\s*\(?"],
    # Ruby (issue #206): File.read/open/write/foreach, IO.read and
    # send_file take the path as their first argument. No trailing
    # r"\s*\(" here: _rb_call_args adds it for parenthesised calls and
    # matches command-style `send_file path` without it. send_data is
    # deliberately absent — its first argument is file *contents*,
    # not a path.
    "rb": [r"\bFile\.(?:read|open|write|foreach)\b",
           r"\bIO\.read\b",
           r"(?<![\w.])send_file\b"],
    # Rust (issue #43): std::fs free functions and File methods take
    # the path as their first argument (also matches std::fs:: / tokio::fs::).
    "rs": [r"\bfs::(?:read|read_to_string|write)\s*\(",
           r"\bFile::(?:open|create)\s*\("],
    # C# (issue #591): System.IO.File.* and FileStream sinks taking path as first arg.
    "cs": [r"\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|"
           r"WriteAllBytes|WriteAllLines|Open|OpenRead|OpenWrite|Create|"
           r"Delete|Copy|Move|AppendAllText)(?:Async)?\s*\(",
           r"\bnew\s+FileStream\s*\("],
}


def _path001_rb(ctx, lineno, stripped):
    """PATH001 on one Ruby line; None when the line is clean.

    Only the first (path) argument is checked — `File.write`'s second
    argument is file contents, not a path. _rb_call_args handles
    parenthesised, command-style (`send_file path`) and multi-line
    calls, on literal-stripped lines so a sink named inside a string
    or a comment stays silent while live #{...} interpolation is kept.
    """
    for pat in FILE_SINKS["rb"]:
        calls = list(_rb_call_args(ctx, lineno, pat, stripped))
        raw_calls = list(_rb_call_args(ctx, lineno, pat))
        # Stripping only removes matches, so equal counts mean the two
        # lists are the same calls in the same order.
        aligned = len(calls) == len(raw_calls)
        for idx, (m, args) in enumerate(calls):
            first = _first_arg(args).strip()
            if not first:
                continue
            # A fixed literal path stays silent; a double-quoted string
            # only counts as a literal when it has no live #{...}.
            if is_string_literal(first) and not _rb_interp_present(first):
                continue
            taint_var, taint_src = ctx.flow(first, lineno)
            dynamic = (taint_var is not None or taint_src is not None
                       or "+" in first or _rb_interp_present(first))
            # ".." is PATH002's territory — check the raw first
            # argument, since stripping blanks the literal that
            # carries the traversal sequence. When the lists do not
            # align (a sink named inside a string literal), do not
            # suppress: fire rather than risk missing the finding.
            raw_first = _first_arg(raw_calls[idx][1]) if aligned else None
            if dynamic and (raw_first is None or ".." not in raw_first):
                return ctx.hit(
                    "PATH001", "high",
                    "File access with user-influenced path", lineno,
                    "An attacker-controlled path reaches a file operation: "
                    "read arbitrary files (/etc/passwd), overwrite code, or "
                    "include remote/local payloads.",
                    "Resolve against an allowlisted base directory "
                    "(realpath + startswith check), reject '..' and absolute "
                    "paths, map input through an allowlist.",
                    taint=_taint_note(taint_var, taint_src,
                                     re.sub(r"\s*\($", "",
                                            m.group(0)).strip() + "()"))
    return None


def rule_PATH001(ctx):
    """File operation on user-influenced path."""
    out = []
    if ctx.lang == "rb":
        # String-literal contents are inert: a call mentioned only
        # inside one ("File.read(params[:x])") must not fire, while
        # live #{...} interpolation inside a string is code and is
        # kept. Comment stripping comes first, so a commented-out
        # call stays silent.
        stripped = [_rb_strip_literals(_code_line(l, "rb"))
                    for l in ctx.lines]
        for i, _line in enumerate(ctx.lines, 1):
            hit = _path001_rb(ctx, i, stripped)
            if hit is not None:
                out.append(hit)
        return out
    flask = _py_uses_flask(ctx) if ctx.lang == "py" else False
    for i, line in enumerate(ctx.lines, 1):
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            if ctx.lang == "rs":
                # a Rust call may split across lines; collect its
                # arguments the same way _sqli_rs does (issue #43).
                args = next(
                    _iter_call_args(ctx.lines, i, re.escape(fname)), None)
            else:
                args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file; / require "x.php";
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if ctx.lang == "py" and fname in ("send_file",
                                               "send_from_directory"):
                # Flask-only sinks (issue #487). Only the second
                # argument of send_from_directory is the
                # user-controlled filename — the first is the trusted
                # base directory and must not by itself trigger.
                if not flask:
                    continue
                if fname == "send_from_directory":
                    parts = _split_top_level_args(args) if args else []
                    args = (parts[1].strip()
                            if len(parts) > 1 else None)
            if args is None or is_string_literal(args):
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
    flask = _py_uses_flask(ctx) if ctx.lang == "py" else False
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "cs":
            line = _code_line(line, "cs")
        for pat in FILE_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            func = m.group(0)
            fname = re.sub(r"\s*\($", "", func)
            if ctx.lang == "rs":
                # a Rust call may split across lines; collect its
                # arguments the same way _sqli_rs does (issue #43).
                args = next(
                    _iter_call_args(ctx.lines, i, re.escape(fname)), None)
            else:
                args = call_args(line, re.escape(fname))
            if args is None:
                # PHP allows paren-less: include $file;
                rest = line[m.end():].strip().rstrip(";").strip()
                args = rest if rest else None
            if ctx.lang == "py" and fname in ("send_file",
                                               "send_from_directory"):
                # Flask-only sinks (issue #487). Only the second
                # argument of send_from_directory is the
                # user-controlled filename — the first is the trusted
                # base directory and must not by itself trigger.
                if not flask:
                    continue
                if fname == "send_from_directory":
                    parts = _split_top_level_args(args) if args else []
                    args = (parts[1].strip()
                            if len(parts) > 1 else None)
            if args is None or ".." not in args:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            if taint_var or taint_src or re.search(
                    r"\+\s*|\.\s*\$|\$\{|(?:\$@?|@\$)\"", args):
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
    imported = _py_imports_module(ctx.lines, "tempfile") or any(
        re.search(r"^\s*from\s+tempfile\s+import\b", line)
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
        "cs": [r"(?i)(MD5\.Create).{0,60}password|"
               r"password.{0,60}(MD5\.Create)"],
        "rs": [r"(?i)(Md5::new|Md5::digest|md5::compute|md5::Md5).{0,60}(?:password|token)|"
               r"(?:password|token).{0,60}(Md5::new|Md5::digest|md5::compute|md5::Md5)"],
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
        "cs": [r"(?i)(SHA1\.Create).{0,60}password|"
               r"password.{0,60}(SHA1\.Create)"],
        "rs": [r"(?i)(Sha1::new|Sha1::digest|sha1::compute|sha1::Sha1).{0,60}(?:password|token)|"
               r"(?:password|token).{0,60}(Sha1::new|Sha1::digest|sha1::compute|sha1::Sha1)"],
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


def rule_CRY006(ctx):
    """SHA-256/SHA-512 used with passwords (fixes #162)."""
    pats = {
        "js": [r"(?i)(\bsha256|\bsha512|createHash\s*\(\s*['\"](sha256|sha512)['\"]).{0,60}password|"
               r"password.{0,60}(\bsha256|\bsha512|createHash\s*\(\s*['\"](sha256|sha512)['\"])"],
        "py": [r"(?i)(hashlib\.sha256|hashlib\.sha512|\bsha256\s*\(|\bsha512\s*\().{0,60}password|"
               r"password.{0,60}(hashlib\.sha256|hashlib\.sha512|\bsha256\s*\(|\bsha512\s*\()"],
        "go": [r"(?i)(sha256\.New|sha256\.Sum256|sha512\.New|sha512\.Sum512).{0,60}password|"
               r"password.{0,60}(sha256\.New|sha256\.Sum256|sha512\.New|sha512\.Sum512)"],
        "php": [r"(?i)(hash\s*\(\s*['\"](sha256|sha512)['\"]).{0,60}password|"
                r"password.{0,60}(hash\s*\(\s*['\"](sha256|sha512)['\"])"],
        "cs": [r"(?i)(SHA256\.Create|SHA512\.Create).{0,60}password|"
               r"password.{0,60}(SHA256\.Create|SHA512\.Create)"],
        "rs": [r"(?i)(Sha256::new|Sha256::digest|sha2::Sha256|Sha512::new|Sha512::digest|sha2::Sha512).{0,60}password|"
               r"password.{0,60}(Sha256::new|Sha256::digest|sha2::Sha256|Sha512::new|Sha512::digest|sha2::Sha512)"],
    }
    findings = regex_rule(
        ctx, "CRY006", "high", "SHA-256/SHA-512 used for password hashing", pats,
        "SHA-256/SHA-512 are fast, unsalted hashes — GPU-friendly, so "
        "password hashes fall to brute force. (Same flaw as MD5/SHA-1, "
        "just with a longer digest.)",
        "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords.")
    if ctx.lang == "rb":
        for digest in ("SHA256", "SHA512"):
            findings.extend(_rb_password_digest_findings(
                ctx, "CRY006", digest, "SHA-256/SHA-512 used for password hashing",
                "SHA-256/SHA-512 are fast, unsalted hashes — GPU-friendly, so "
                "password hashes fall to brute force.",
                "Use bcrypt, scrypt or Argon2id (never fast hashes) for passwords."))
    return findings


def rule_CRY007(ctx):
    """Weak bcrypt/argon2 cost factor (fixes #484)."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "py":
            m = re.search(
                r"\bbcrypt\.gensalt\s*\(\s*(?:rounds\s*=\s*)?(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    if n <= 4:
                        out.append(ctx.hit(
                            "CRY007", "high",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a trivial cost factor is "
                            "barely better than a fast hash — 2^4 iterations "
                            "fall to brute force on modern hardware.",
                            "Raise the cost: bcrypt.gensalt(rounds=12) or "
                            "higher (OWASP recommends at least 10)."))
                    else:
                        out.append(ctx.hit(
                            "CRY007", "medium",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a low cost factor is cheaper "
                            "to brute-force than the recommended minimum.",
                            "Raise the cost: bcrypt.gensalt(rounds=12) or "
                            "higher (OWASP recommends at least 10)."))
                continue
            if re.search(r"\bargon2\.PasswordHasher\s*\(", line):
                tm = re.search(r"time_cost\s*=\s*(\d+)", line)
                mm = re.search(r"memory_cost\s*=\s*(\d+)", line)
                if tm and int(tm.group(1)) < 2:
                    out.append(ctx.hit(
                        "CRY007", "medium",
                        f"argon2 time cost {tm.group(1)} (below the "
                        f"recommended minimum of 2)", i,
                        "An Argon2 hasher with time_cost below 2 does too "
                        "little work — password hashes fall to brute force.",
                        "Raise argon2 to at least time_cost=2 and "
                        "memory_cost=19456 (OWASP minimums)."))
                elif mm and int(mm.group(1)) < 19456:
                    out.append(ctx.hit(
                        "CRY007", "medium",
                        f"argon2 memory cost {mm.group(1)} KiB (below the "
                        f"recommended minimum of 19456 KiB)", i,
                        "An Argon2 hasher with memory_cost below 19456 KiB "
                        "does too little work — password hashes fall to "
                        "brute force.",
                        "Raise argon2 to at least time_cost=2 and "
                        "memory_cost=19456 (OWASP minimums)."))
        elif ctx.lang == "js":
            m = re.search(
                r"\bbcrypt(?:js)?\.(?:hash|genSalt)(?:Sync)?\s*\(\s*"
                r"[^,]+,\s*(\d+)", line)
            if not m:
                m = re.search(
                    r"\bbcrypt(?:js)?\.genSalt(?:Sync)?\s*\(\s*(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    if n <= 4:
                        out.append(ctx.hit(
                            "CRY007", "high",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a trivial cost factor is "
                            "barely better than a fast hash — 2^4 iterations "
                            "fall to brute force on modern hardware.",
                            "Raise the cost: bcrypt.hash(pw, 12) or higher "
                            "(OWASP recommends at least 10)."))
                    else:
                        out.append(ctx.hit(
                            "CRY007", "medium",
                            f"bcrypt cost factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a low cost factor is cheaper "
                            "to brute-force than the recommended minimum.",
                            "Raise the cost: bcrypt.hash(pw, 12) or higher "
                            "(OWASP recommends at least 10)."))
        elif ctx.lang == "php":
            # PHP's password_hash() with an explicit low cost. The option array
            # may sit on the same line as the call or on the next line of the
            # same statement, so the cost is looked for on this line and the
            # following one.
            if re.search(r"\bpassword_hash\s*\(", line):
                # Collect the whole statement: the option array is often on a
                # later line of the same call. Stop at the first closing
                # `);`, capped so a malformed file cannot pull in a later,
                # unrelated call.
                window_lines = [line]
                if ");" not in line:
                    for nxt in ctx.lines[i:i + 5]:
                        window_lines.append(nxt)
                        if ");" in nxt:
                            break
                window = " ".join(window_lines)
                if "PASSWORD_BCRYPT" in window:
                    cm = re.search(r"['\"]cost['\"]\s*=>\s*(\d+)", window)
                    if cm:
                        n = int(cm.group(1))
                        if n < 10:
                            severity = "high" if n <= 4 else "medium"
                            reason = (
                                "A bcrypt hash with a trivial cost factor is "
                                "barely better than a fast hash — 2^4 "
                                "iterations fall to brute force on modern "
                                "hardware." if n <= 4 else
                                "A bcrypt hash with a low cost factor is "
                                "cheaper to brute-force than the recommended "
                                "minimum.")
                            out.append(ctx.hit(
                                "CRY007", severity,
                                f"bcrypt cost factor {n} (below the "
                                f"recommended minimum of 10)", i, reason,
                                "Raise the cost: password_hash($pw, "
                                "PASSWORD_BCRYPT, ['cost' => 12])."))
        elif ctx.lang == "cs":
            m = re.search(
                r"\bBCrypt\.HashPassword\s*\(\s*[^,]+,\s*"
                r"(?:workFactor\s*[:=]\s*)?(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    if n <= 4:
                        out.append(ctx.hit(
                            "CRY007", "high",
                            f"bcrypt work factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a trivial work factor is "
                            "barely better than a fast hash — 2^4 iterations "
                            "fall to brute force on modern hardware.",
                            "Raise the work factor: "
                            "BCrypt.HashPassword(pw, 12) or higher (OWASP "
                            "recommends at least 10)."))
                    else:
                        out.append(ctx.hit(
                            "CRY007", "medium",
                            f"bcrypt work factor {n} (below the recommended "
                            f"minimum of 10)", i,
                            "A bcrypt hash with a low work factor is cheaper "
                            "to brute-force than the recommended minimum.",
                            "Raise the work factor: "
                            "BCrypt.HashPassword(pw, 12) or higher (OWASP "
                            "recommends at least 10)."))
        elif ctx.lang == "go":
            m = re.search(
                r"\bbcrypt\.GenerateFromPassword\s*\(\s*[^,]+,\s*(\d+)", line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    severity = "high" if n <= 4 else "medium"
                    why = (
                        "A bcrypt hash with a trivial cost factor is "
                        "barely better than a fast hash — 2^4 iterations "
                        "fall to brute force on modern hardware."
                        if n <= 4
                        else "A bcrypt hash with a low cost factor is cheaper "
                        "to brute-force than the recommended minimum."
                    )
                    out.append(ctx.hit(
                        "CRY007", severity,
                        f"bcrypt cost factor {n} (below the recommended "
                        f"minimum of 10)", i, why,
                        "Raise the cost: bcrypt.GenerateFromPassword(pw, 12) "
                        "or higher (OWASP recommends at least 10)."))
        elif ctx.lang == "rs":
            m = re.search(
                r"\bbcrypt::(?:hash|hash_with_result)\s*\(\s*[^,]+,\s*(\d+)",
                line)
            if m:
                n = int(m.group(1))
                if n < 10:
                    severity = "high" if n <= 4 else "medium"
                    why = (
                        "A bcrypt hash with a trivial cost factor is "
                        "barely better than a fast hash — 2^4 iterations "
                        "fall to brute force on modern hardware."
                        if n <= 4
                        else "A bcrypt hash with a low cost factor is cheaper "
                        "to brute-force than the recommended minimum."
                    )
                    out.append(ctx.hit(
                        "CRY007", severity,
                        f"bcrypt cost factor {n} (below the recommended "
                        f"minimum of 10)", i, why,
                        "Raise the cost: bcrypt::hash(pw, 12) "
                        "or higher (OWASP recommends at least 10)."))
    return out


def rule_CRY003(ctx):
    """DES / 3DES / RC4 / deprecated ciphers."""
    pats = {
        "js": [r"createCipher\s*\(", r"(?i)['\"]des(-ede3?)?['\"]",  # loophalt: skip=CRY003
               r"(?i)['\"]rc4['\"]"],
        "py": [r"(?i)\bDES(\.new|_new)?\s*\(", r"(?i)\bARC4\s*\("],
        "go": [r"\bdes\.NewCipher\b", r"\bdes\.NewTripleDESCipher\b",
               r"\brc4\.NewCipher\b"],
        "php": [r"(?i)['\"]des(-ede3?)?['\"]", r"MCRYPT_DES\b"],  # loophalt: skip=CRY003
        "cs": [r"\bDES\.Create\s*\(", r"\bTripleDES\.Create\s*\(",
               r"\bDESCryptoServiceProvider\b",
               r"\bTripleDESCryptoServiceProvider\b"],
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


# Tokens the CRY004 JS lexer can act on. _js_hardcoded_cipher_ivs jumps
# between them instead of walking every character (issue #141: the old
# loop visited each character of a minified line even when the file
# never mentions createCipheriv).
_JS_CIPHER_TOKEN_RE = re.compile(
    r"//|/\*|['\"`]|createCipheriv|[A-Za-z_$][A-Za-z0-9_$]*")


def _js_hardcoded_cipher_ivs(source):
    """Yield (offset, algorithm) for static third arguments to
    createCipheriv calls; algorithm is the call's static first
    argument, or None when it is not a static string."""
    if "createCipheriv" not in source:
        return
    end = len(source)
    i = 0
    while i < end:
        m = _JS_CIPHER_TOKEN_RE.search(source, i)
        if m is None:
            break
        j = m.start()
        tok = m.group(0)
        if tok == "//":
            newline = source.find("\n", j + 2)
            i = end if newline < 0 else newline + 1
            continue
        if tok == "/*":
            close = source.find("*/", j + 2)
            i = end if close < 0 else close + 2
            continue
        if tok in "'\"":
            i = _js_string_end(source, j, end) or end
            continue
        if tok == "`":
            i = _js_template_end(source, j, end) or end
            continue
        if tok == "createCipheriv":
            # a longer identifier (xcreateCipheriv / createCipherivx)
            # is a different token, not a call
            if (j and (source[j - 1].isalnum() or source[j - 1] in "_$")) \
                    or (m.end() < end and (source[m.end()].isalnum()
                                           or source[m.end()] in "_$")):
                i = m.end()
                continue
            open_paren = _js_skip_space_comments(source, m.end(), end)
            if open_paren >= end or source[open_paren] != "(":
                i = m.end()
                continue
            args = _js_call_args(source, open_paren)
            if args and len(args) >= 3:
                arg_start, arg_end = args[2]
                value = _js_static_string(source, arg_start, arg_end)
                if value is not None and len(value) >= 8:
                    algorithm = _js_static_string(source, *args[0])
                    yield j, algorithm
            i = m.end()
            continue
        i = m.end()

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
    # Rust: the RustCrypto `cbc` crate takes the IV as an explicit
    # constructor argument — `Encryptor` / `Decryptor::new` (or
    # `new_from_slices`), optionally `cbc::`-qualified and with a
    # turbofish (`::<Aes128>`). The IV is the second argument, so the
    # patterns require a comma before the literal: a byte-string /
    # array literal in the FIRST argument is the key, not the IV.
    # Fixed-byte forms are `GenericArray::from_slice(b"...")`,
    # `b"...".into()`, `[0u8; 16]` repeats and `[1u8, 2u8, ...]`
    # element lists. A variable IV, an OsRng / rand IV and a short
    # (< 8 byte) literal stay silent, as does a multi-line call (the
    # table is per-line, like the other branches). The segment between
    # the comma and the literal excludes `)` and `/`, so a literal in
    # a trailing comment cannot match.
    _rs_new = (r"(?:cbc::)?(?:Encryptor|Decryptor)"
               r"(?:::<[^>]*>)?::new(?:_from_slices)?\s*\(")
    pats = {
        "js": [r"(?i)\biv\s*=\s*['\"][0-9a-fA-F]{16,}['\"]"],
        "py": [r"(?i)\biv\s*=\s*[b]?['\"][^'\"]{8,}['\"]"],
        "go": [r"(?i)\biv\s*:?=\s*\[\]byte\s*\(\s*\"[^\"]{8,}\""],
        "php": [r"(?i)\$iv\s*=\s*['\"][^'\"]{8,}['\"]"],
        # Ruby: OpenSSL::Cipher#iv= with a fixed string. The setter
        # form (`.iv =`) is required — a bare `iv =` local may never
        # reach a cipher. Double-quoted strings containing `#{...}`
        # interpolation are built at runtime, not hardcoded, so the
        # lookahead excludes them; single-quoted strings never
        # interpolate. `==` comparisons cannot match: after the
        # first `=` the pattern needs a quote, not a second `=`.
        "rb": [r"\.iv\s*=\s*'(?:[^'\\]|\\.){8,}'",
               r'\.iv\s*=\s*"(?![^"]*#\{)(?:[^"\\]|\\.){8,}"',
               r"\.iv\s*=\s*%[qQ]\{(?:[^}\\]|\\.){8,}\}"],
        # C#: SymmetricAlgorithm.IV is a settable byte[] property, so
        # a fixed IV arrives as bytes built from a string literal
        # (Encoding.*.GetBytes / Convert.FromBase64String /
        # FromHexString) or as a byte-array / collection-expression
        # literal with fixed elements. The assignment may be a plain
        # `.IV =` or an object-initializer `IV =` after `{` or `,`.
        # Interpolated $"..." strings are built at runtime and
        # cannot match (the quote must follow GetBytes(, optionally
        # verbatim @"), a variable argument cannot match, and `==`
        # comparisons cannot match. An all-zero array is CRY005's
        # case, so the array arms require a non-zero element; a
        # non-zero fixed array is reported by both rules, the same
        # overlap the Python branches already have.
        "cs": [r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*[^;]*\.GetBytes\s*\(\s*@?\"(?:[^\"\\]|\\.){8,}\"",
               r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*(?:System\.)?Convert\.From(?:Base64|Hex)String\s*\(\s*@?\"(?:[^\"\\]|\\.){8,}\"",
               r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*new\s+byte\s*\[\s*\d*\s*\]\s*\{(?=[^}]*\b(?:0[xX]0*[1-9a-fA-F]|0[bB][01]*1|[1-9]\d*)\b)(?:\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,){7,}\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,?\s*\}",
               r"(?:\.|\{\s*|,\s*)IV\s*=(?!=)\s*\[(?=[^\]]*\b(?:0[xX]0*[1-9a-fA-F]|0[bB][01]*1|[1-9]\d*)\b)(?:\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,){7,}\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*,?\s*\]"],
        "rs": [_rs_new + r"[^;]*,[^;)/]*\bb\"(?:[^\"\\]|\\.){8,}\"",
               _rs_new + r"[^;]*,[^;)/]*\[\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*(?:u8\s*)?;\s*\d+\s*\]",
               _rs_new + r"[^;]*,[^;)/]*\[\s*(?:\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*(?:u8)?\s*,){7,}\s*(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)\s*(?:u8)?\s*\]"],
    }
    findings = regex_rule(
        ctx, "CRY004", "medium", "Hardcoded IV", pats,
        "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for "
        "GCM, can destroy confidentiality entirely.",
        "Generate a fresh random IV per encryption (crypto.randomBytes / "
        "os.urandom / crypto/rand / SecureRandom.random_bytes / "
        "RandomNumberGenerator.GetBytes or aes.GenerateIV()) and store "
        "it with the ciphertext.",
        cwe_cb=_cry004_cwe)
    if ctx.lang == "js":
        source = "\n".join(ctx.lines)
        for offset, algorithm in _js_hardcoded_cipher_ivs(source):
            line = source.count("\n", 0, offset) + 1
            findings.append(ctx.hit(
                "CRY004", "medium", "Hardcoded IV", line,
                "Reusing a fixed IV with CBC/GCM leaks plaintext patterns and, for GCM, can destroy confidentiality entirely.",
                "Generate a fresh random IV per encryption (crypto.randomBytes / os.urandom / crypto/rand / SecureRandom.random_bytes / RandomNumberGenerator.GetBytes or aes.GenerateIV()) and store it with the ciphertext.",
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
            if not _gated_search(pat + r"\s*\(", line):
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


def rule_EVAL006(ctx):
    """Python dynamic import of a user-controlled module name (issue #366)."""
    out = []
    sinks = [
        ("importlib.import_module", r"importlib\s*\.\s*import_module"),
        ("__import__", r"(?<![\w.])__import__"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            first = first.strip()
            if not first:
                continue
            if is_string_literal(first) or is_single_string_literal(first):
                continue
            taint_var, taint_src = ctx.flow(first, i)
            dynamic = (
                re.match(r"""f['"]""", first) is not None
                or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
                or ".format(" in first
                or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first) is not None
                or first in ctx.formatted_at(i)
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "EVAL006", "critical",
                "Dynamic import of user-controlled module",
                i,
                "importlib.import_module() and __import__() load and execute "
                "an arbitrary module — a user-controlled module name gives "
                "arbitrary code execution.",
                "Never import a user-controlled module name. Use an "
                "allowlist of permitted modules and import only those.",
                taint=_taint_note(taint_var, taint_src, name)))
    return out


def rule_EVAL008(ctx):
    """JS dynamic require / import of a user-controlled module name (issue #370)."""
    out = []
    sinks = [
        ("require", r"(?<![\w.])require"),
        ("import", r"(?<![\w.])import"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not re.search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            first = first.strip()
            if not first:
                continue
            if is_string_literal(first):
                continue
            # is_single_string_literal() treats a template literal as one
            # literal even when it interpolates ${...}, so an interpolated
            # template must not be skipped here.
            if is_single_string_literal(first) and "${" not in first:
                continue
            taint_var, taint_src = ctx.flow(first, i)
            dynamic = (
                re.search(r"\$\{", first) is not None
                or re.search(r"""['"`]\s*\+\s*|\+\s*['"`]""", first) is not None
                or first in ctx.formatted_at(i)
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "EVAL008", "critical",
                "Dynamic require / import of user-controlled module",
                i,
                "require() and dynamic import() load and execute an "
                "arbitrary module — a user-controlled module name gives "
                "arbitrary code execution.",
                "Never require or import a user-controlled module name. "
                "Use an allowlist of permitted modules and load only those.",
                taint=_taint_note(taint_var, taint_src, name)))
    return out


# ctypes loads a shared library and runs its initialisers, so a
# user-controlled path is native code execution (issue #723). The
# dynamic-argument test mirrors EVAL006: a bare literal path is fine,
# anything interpolated, concatenated or tainted fires.
_LIB001_SINKS = [
    ("ctypes.CDLL", r"ctypes\s*\.\s*CDLL"),
    ("ctypes.WinDLL", r"ctypes\s*\.\s*WinDLL"),
    ("ctypes.cdll.LoadLibrary",
     r"ctypes\s*\.\s*(?:cdll|windll|oledll)\s*\.\s*LoadLibrary"),
    ("cdll.LoadLibrary", r"(?<![\w.])cdll\s*\.\s*LoadLibrary"),
]


def _lib001_dynamic(first, ctx, lineno):
    """(taint_var, taint_src) for a run-time-chosen library path, else
    (None, None).

    A bare string literal is a fixed path; f-strings, %-formatting,
    .format(), concatenation and a tainted value all mean the path is
    chosen at run time (issue #723).
    """
    if is_string_literal(first) or is_single_string_literal(first):
        return None, None
    taint_var, taint_src = ctx.flow(first, lineno)
    dynamic = (
        re.match(r"""f['"]""", first) is not None
        or re.search(r"""['"]\s*%\s*(\(|\w)""", first) is not None
        or ".format(" in first
        or re.search(r"""['"]\s*\+\s*|\+\s*['"]""", first) is not None
        or first in ctx.formatted_at(lineno)
    )
    if not (dynamic or taint_var or taint_src):
        return None, None
    return taint_var, taint_src


def rule_LIB001(ctx):
    """Native library loaded from a user-controlled path (Python)."""
    out = []
    sinks = list(_LIB001_SINKS)
    # `from ctypes import CDLL` puts the sink in the module namespace,
    # where the qualified patterns above never see it. The bare forms
    # are only added when that import exists, so an unrelated CDLL(...)
    # call in some other code base stays silent.
    if any(re.search(r"from\s+ctypes\s+import\b", line)
           for line in ctx.lines):
        sinks.append(("CDLL", r"(?<![\w.])CDLL"))
        sinks.append(("LoadLibrary", r"(?<![\w.])LoadLibrary"))
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            first = first.strip()
            if not first:
                continue
            taint_var, taint_src = _lib001_dynamic(first, ctx, i)
            if taint_var is None and taint_src is None:
                continue
            out.append(ctx.hit(
                "LIB001", "high",
                "Native library loaded from a user-controlled path (Python)",
                i,
                "ctypes.CDLL() / CDLL.LoadLibrary() load a shared library "
                "and run its initialisers with the process's privileges — a "
                "path the user controls is arbitrary native code execution, "
                "the same risk class as an unsafe deserializer.",
                "Load only libraries from a fixed, allowlisted directory: "
                "resolve the requested name against a hardcoded list and "
                "reject anything else.",
                taint=_taint_note(taint_var, taint_src, name)))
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
# EVAL005 — Node vm module executes user-controlled code (issue #365)
# ---------------------------------------------------------------------------

def rule_EVAL005(ctx):
    """Node vm module executes user-controlled code (JS)."""
    out = []
    sinks = [
        ("runInNewContext", r"\bvm\s*\.\s*runInNewContext"),
        ("runInThisContext", r"\bvm\s*\.\s*runInThisContext"),
        ("runInContext", r"\bvm\s*\.\s*runInContext"),
        ("compileFunction", r"\bvm\s*\.\s*compileFunction"),
    ]
    for i, line in enumerate(ctx.lines, 1):
        for name, pat in sinks:
            if not _gated_search(pat + r"\s*\(", line):
                continue
            args = call_args(line, pat)
            if args is None or not _dynamic_arg(ctx, args, i):
                continue
            first = _first_arg(args)
            taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "EVAL005", "high", "Node vm module executes user-controlled code", i,
                f"vm.{name}() compiles a string to code and executes "
                "it — the same arbitrary-code-execution risk class "
                "as eval(). A vm context is not a sandbox.",
                "Never pass user-controlled code to the vm module. "
                "Refactor to static functions or a lookup table.",
                taint=_taint_note(taint_var, taint_src, f"vm.{name}()")))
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
# constantize on user-controlled input; PHP call_user_func /
# variable method calls / variable variables; Python getattr / setattr
# with a user-controlled attribute name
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
    String#constantize on a tainted class name. PHP: call_user_func /
    call_user_func_array with a tainted callable, variable method calls
    ($obj->$method()), and variable variables ($$var / ${$var}).
    Python: getattr / setattr with a tainted attribute name."""
    if ctx.lang == "py":
        out = []
        # getattr(obj, name) / setattr(obj, name, value) with a
        # user-controlled attribute name. A literal name
        # (getattr(obj, "name")) is safe; a tainted variable, a direct
        # source, or a dynamically built name (f-string / % /
        # concatenation with user input) is not. Method calls
        # (obj.getattr(...)) are not the builtin and are skipped by the
        # lookbehind, as in the PHP branch.
        for i, line in enumerate(ctx.lines, 1):
            for callee, args in _py_call_args_guarded(
                    ctx, i, r"(?<![\w.])(getattr|setattr)"):
                name = callee.rstrip("(").strip().lstrip(".")
                parts = _split_top_level_args(args)
                if len(parts) < 2:
                    continue
                attr = parts[1].strip()
                if not attr or is_single_string_literal(attr):
                    continue
                taint_var, taint_src = ctx.flow(attr, i)
                if taint_var is None and taint_src is None:
                    continue
                out.append(ctx.hit(
                    "DISP001", "high",
                    f"{name}() with user-controlled attribute name", i,
                    f"{name}() turns a string into an attribute access, "
                    "so a user-controlled attribute name hands the "
                    "attacker every attribute on the object — including "
                    "private and dunder ones.",
                    "Only dispatch attribute names from an allowlist, "
                    "or map the input to a fixed set of attributes.",
                    taint=_taint_note(taint_var, taint_src,
                                     f"{name}()")))
        return out
    if ctx.lang == "php":
        out = []
        for i, line in enumerate(ctx.lines, 1):
            # Comment stripping comes first, so a sink named only in a
            # comment stays silent.
            code = _strip_line_comment(line, ("//", "#"))
            # call_user_func / call_user_func_array with a tainted
            # callable. A literal callable ('strtolower',
            # "Class::method") is safe; a tainted variable, a direct
            # superglobal, a concatenation with user input, or an array
            # callable holding a tainted method name is not.
            # Method/static calls ($obj->call_user_func(),
            # Foo::call_user_func()) are not the global function and
            # are skipped by the lookbehind, as in EVAL003.
            cuf = [m for m in re.finditer(
                r"(?<![\w>:])call_user_func(?:_array)?\s*\(", code)
                if not _in_string(code, m.start(), "php")]
            if cuf:
                for args in _iter_call_args(
                        ctx.lines, i,
                        r"(?<![\w>:])call_user_func(?:_array)?"):
                    parts = _split_top_level_args(args)
                    first = parts[0].strip() if parts else ""
                    if not first or _is_constant_payload(first):
                        continue
                    tainted_here = _php_tainted_asof(ctx.lines, i)
                    taint_var, taint_src = _flow_in(
                        first, tainted_here, "php")
                    if taint_var is None and taint_src is None:
                        continue
                    out.append(ctx.hit(
                        "DISP001", "high",
                        "call_user_func() with user-controlled callable", i,
                        "call_user_func() turns a string into a function "
                        "call, so a user-controlled callable hands the "
                        "attacker every function in scope.",
                        "Only dispatch callables from an allowlist, or map "
                        "the input to a fixed set of callables.",
                        taint=_taint_note(taint_var, taint_src,
                                         "call_user_func()")))
            # Variable method calls: $obj->$method() / $obj->{$method}()
            # with a tainted method name. A fixed name ($obj->save())
            # never matches: the pattern requires $ after ->.
            for m in re.finditer(
                    r"->\s*(?:\$([A-Za-z_]\w*)"
                    r"|\{\s*([^}]+?)\s*\})\s*\(",
                    code):
                if _in_string(code, m.start(), "php"):
                    continue
                expr = ("$" + m.group(1)) if m.group(1) else m.group(2)
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(
                    expr, tainted_here, "php")
                if taint_var is None and taint_src is None:
                    continue
                out.append(ctx.hit(
                    "DISP001", "high",
                    "variable method call with user-controlled name", i,
                    "$obj->$method() turns a string into a method call, "
                    "so a user-controlled method name hands the attacker "
                    "every method on the object.",
                    "Only dispatch method names from an allowlist, or map "
                    "the input to a fixed set of methods.",
                    taint=_taint_note(taint_var, taint_src,
                                     "variable method call")))
            # Variable variables: $$var / ${$var} on tainted input —
            # the attacker picks which variable is read or overwritten.
            for m in re.finditer(
                    r"\$\{\s*([^}]+?)\s*\}|\$\$([A-Za-z_]\w*)",
                    code):
                if _in_string(code, m.start(), "php"):
                    continue
                inner = m.group(1) or ("$" + m.group(2))
                tainted_here = _php_tainted_asof(ctx.lines, i)
                taint_var, taint_src = _flow_in(
                    inner, tainted_here, "php")
                if taint_var is None and taint_src is None:
                    continue
                out.append(ctx.hit(
                    "DISP001", "high",
                    "variable variable with user-controlled name", i,
                    "$$var turns a string into a variable name, so a "
                    "user-controlled name hands the attacker any "
                    "variable in scope.",
                    "Never build variable names from user input; read "
                    "named keys explicitly.",
                    taint=_taint_note(taint_var, taint_src,
                                     "variable variable")))
        return out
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
# EVAL009 — PHP create_function() with user-controlled code (issue #371)
# ---------------------------------------------------------------------------

def rule_EVAL009(ctx):
    """create_function() compiling user-controlled code (PHP)."""
    if ctx.lang != "php":
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Skip method/static calls ($obj->create_function(),
        # Foo::create_function()): only the global function compiles
        # code at runtime.
        if re.search(r"(->|::)\s*create_function\s*\(", line):  # loophalt: skip=REDOS002
            continue
        # Every create_function() call starting on this line, with its
        # full argument list even when the call spans lines.
        for args in _iter_call_args(ctx.lines, i,
                                   r"(?<![\w>:])create_function"):
            parts = _split_top_level_args(args)
            if len(parts) < 2:
                continue
            # The second argument is the code body; the first (the
            # parameter list) is inert.
            second = parts[1].strip()
            if not second:
                continue
            if _is_constant_payload(second):
                continue  # literal body — smelly but not exploitable
            # Taint as of this call only: assignments after it, and
            # reassignments to trusted data before it, do not count.
            tainted_here = _php_tainted_asof(ctx.lines, i)
            taint_var, taint_src = _flow_in(second, tainted_here,
                                            ctx.lang)
            dynamic = (
                # concatenation: '...' . $x / $x . '...' / $a . $b
                re.search(r"""['"]\s*\.\s*|\.\s*['"]|\.\s*\$""", second)
                is not None
                # double-quoted interpolation: "...$x..." / "...{$x}..."
                or re.search(r'"[^"]*\$[A-Za-z_{]', second) is not None
            )
            if not (dynamic or taint_var or taint_src):
                continue
            out.append(ctx.hit(
                "EVAL009", "critical",
                "create_function() with user-controlled code",
                i,
                "create_function() compiles its second argument into a "
                "function at runtime — it is eval() in disguise. A "
                "user-controlled body gives arbitrary code execution.",
                "Never pass user-controlled code to create_function(). "
                "Use a closure or a named function instead.",
                taint=_taint_note(taint_var, taint_src,
                                 "create_function()")))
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
        "rb": [r"Net::HTTP\.(get|post|put|delete|head|request)\s*\(",
               r"URI\.open\s*\(",
               r"URI\.parse\s*\(",
               r"HTTParty\.(get|post|put|delete|patch|head)\s*\(",
               r"RestClient\.(get|post|put|delete|patch)\s*\(",
               r"Faraday\.(get|post|put|delete|patch)\s*\("],
        # Rust free functions are self-gating on the `reqwest::`
        # prefix; a file with no reqwest use cannot match them.
        # C# has no ungated sink: every HttpClient call needs a
        # proven receiver (see the gate below).
        "rs": [r"reqwest::(get|post|put|delete|head|patch)\s*\("],
        "cs": [],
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
    if ctx.lang == "rb" and any(
            re.search(r"require\s+['\"]open-uri['\"]", l)
            for l in ctx.lines):
        # Kernel#open fetches a URL only with open-uri loaded; without it
        # a bare open() is a plain file open (PATH001's territory), so the
        # bare form is gated on the require like the Python aiohttp gate
        # above. The lookbehind keeps File.open / URI.open out (they have
        # their own patterns or are file opens).
        pats.append(r"(?<![\w.])open\s*\(")
    if ctx.lang == "cs":
        # An HttpClient call is only a sink on a receiver the file
        # actually constructs as an HttpClient: a bare
        # `client.GetAsync(...)` on some other object takes an id, not
        # a URL, so the receiver must be proven. `var c = new
        # HttpClient();`, `HttpClient c = new HttpClient();` and the
        # target-typed `HttpClient c = new();` all count, as does a
        # `new HttpClient().GetAsync(...)` chain (issue #476).
        methods = (r"(GetAsync|PostAsync|PutAsync|DeleteAsync|"
                   r"SendAsync|GetStringAsync|GetStreamAsync)")
        receivers = set()
        for line in ctx.lines:
            m = re.search(r"([A-Za-z_]\w*)\s*=\s*new\s+HttpClient\s*\(",
                          line)
            if m:
                receivers.add(m.group(1))
            m = re.search(r"HttpClient\s+([A-Za-z_]\w*)\s*=\s*new\s*\(\s*\)",
                          line)
            if m:
                receivers.add(m.group(1))
        for recv in sorted(receivers):
            pats.append(r"\b" + re.escape(recv) + r"\." + methods + r"\s*\(")
        if any(re.search(r"new\s+HttpClient\s*\(", l) for l in ctx.lines):
            pats.append(r"new\s+HttpClient\s*\(\s*\)\s*\.\s*"
                        + methods + r"\s*\(")
    if ctx.lang == "rs" and any("reqwest" in l for l in ctx.lines):
        # Client chains need the receiver to be a reqwest client:
        # `Client::new().get(...)` inline, or a variable bound from
        # `Client::new()` (bare or `reqwest::`-qualified). The gate is
        # the same file-local `reqwest` mention as the Go `net/http`
        # import gate above (issue #476).
        methods = r"(get|post|put|delete|head|patch)"
        pats.append(r"reqwest::Client::new\s*\(\s*\)\s*\.\s*"
                    + methods + r"\s*\(")
        pats.append(r"(?<![\w:])Client::new\s*\(\s*\)\s*\.\s*"
                    + methods + r"\s*\(")
        for line in ctx.lines:
            m = re.search(
                r"(?<![A-Za-z0-9_:])([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
                r"(?:reqwest::)?Client::new\s*\(", line)
            if m:
                pats.append(r"\b" + re.escape(m.group(1)) + r"\."
                            + methods + r"\s*\(")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang in ("rb", "cs", "rs"):
            line = _code_line(line, ctx.lang)  # a sink named in a comment is silent
        for pat in pats:
            m = re.search(pat, line)
            if not m:
                continue
            fname = re.sub(r"\s*\($", "", m.group(0))
            if fname == "URI.parse" and not re.search(
                    r"\)\s*\.open\b", line[m.end():]):
                # URI.parse alone fetches nothing; only parse(...).open does.
                continue
            args = call_args(line, re.escape(fname))
            if args is None:
                continue
            if is_string_literal(args) and not (
                    ctx.lang == "rb" and _rb_interp_present(args)):
                # A double-quoted string only counts as a fixed literal
                # when it has no live #{...}: "https://x/#{params[:id]}"
                # is dynamic, not fixed.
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


# Laravel route-registration methods whose first argument is the path
# (``match`` takes the method list first, the path second).
_LARAVEL_ROUTE_METHODS = (
    "get", "post", "put", "patch", "delete", "any", "view",
    "resource", "apiResource")

# Middleware names that look like authentication in Laravel: 'auth',
# 'auth:sanctum', 'auth.basic', Authenticate::class, ...
_PHP_AUTH_MIDDLEWARE = re.compile(
    r"(?i)\bauth\b|authenticat|\blogin\b|\bjwt\b|\bpassport\b|\bsanctum\b")

_PHP_STRING_RE = re.compile(r"\s*(['\"])((?:\\.|(?!\1).)*)\1", re.DOTALL)


def _php_mask_comments(text):
    """``text`` with PHP comments blanked out, offsets preserved.

    ``//``, ``#`` and ``/* */`` comments become spaces (newlines kept),
    so a route named only in a comment cannot fire and a trailing
    ``// AUTH001`` fixture note cannot masquerade as middleware.
    Strings are kept — route paths and middleware names live in them —
    and ``#[`` opens a PHP 8 attribute, not a comment.
    """
    out = list(text)
    i, n = 0, len(text)
    in_str = None
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "'\"":
            in_str = ch
            i += 1
            continue
        if text.startswith("//", i) or (
                ch == "#" and not text.startswith("#[", i)):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for j in range(i, end):
                if out[j] != "\n":
                    out[j] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _php_string_spans(code):
    """[(start, end)] of quoted strings in comment-masked PHP code."""
    spans = []
    i, n = 0, len(code)
    in_str = None
    start = 0
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                spans.append((start, i + 1))
                in_str = None
            i += 1
            continue
        if ch in "'\"":
            in_str = ch
            start = i
        i += 1
    if in_str:
        spans.append((start, n))
    return spans


def _php_in_string(spans, pos):
    """True if pos lies inside one of the string spans."""
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        if spans[mid][1] <= pos:
            lo = mid + 1
        elif spans[mid][0] > pos:
            hi = mid
        else:
            return True
    return False


def _php_span(text, open_idx, opener="(", closer=")"):
    """(inner_text, end_idx) for the bracket at open_idx, string-aware.

    end_idx is just past the matching closer, or len(text) if the
    bracket never closes.
    """
    depth = 0
    in_str = None
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in "'\"":
            in_str = ch
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], i + 1
        i += 1
    return text[open_idx + 1:], len(text)


def _php_string_arg(arg):
    """The string literal at the start of a PHP argument, or None.

    A concatenated path (``'/admin/' . $id``) yields its literal head,
    which is enough to judge sensitivity; a bare variable yields None.
    """
    m = _PHP_STRING_RE.match(arg or "")
    return m.group(2) if m else None


def _php_join_path(prefixes, path):
    """Join route prefixes and a path into one normalised path."""
    parts = []
    for part in list(prefixes) + [path]:
        part = (part or "").strip("/")
        if part:
            parts.append(part)
    return "/" + "/".join(parts)


def _auth001_laravel(ctx, code, spans):
    """Laravel branch of AUTH001: ``Route::`` registrations.

    Each ``Route::`` chain is parsed into its segments (verb, prefix,
    middleware, group, ...). A route's effective path joins its chain
    prefix and any enclosing ``->group(...)`` prefixes; it is covered
    when auth-shaped middleware appears anywhere in its chain or on an
    enclosing group, in either the fluent form
    (``->middleware('auth')``) or the group-array form
    (``['middleware' => 'auth']``).
    """
    out = []
    groups = []   # (body_start, body_end, prefix, auth)
    routes = []   # (offset, path, chain_prefix, chain_auth)
    for m in re.finditer(r"\bRoute::", code):
        if _php_in_string(spans, m.start()):
            continue
        pos = m.end()
        segments = []   # (name, args, args_start)
        first = True
        while True:
            if first:
                sm = re.match(r"\s*(\w+)\s*\(", code[pos:])
            else:
                sm = re.match(r"\s*->\s*(\w+)\s*\(", code[pos:])
            if not sm:
                break
            paren = pos + sm.end() - 1
            args, pos = _php_span(code, paren)
            segments.append((sm.group(1), args, paren + 1))
            first = False
        if not segments:
            continue
        prefix = ""
        auth = False
        for name, args, _start in segments:
            if name == "prefix":
                prefix = _php_string_arg(_first_arg(args)) or prefix
            elif name == "middleware":
                auth = auth or bool(_PHP_AUTH_MIDDLEWARE.search(args))
        for name, args, args_start in segments:
            if name == "group":
                gprefix, gauth = prefix, auth
                pm = re.search(
                    r"['\"]prefix['\"]\s*=>\s*(['\"])((?:\\.|(?!\1).)*)\1",
                    args)
                if pm:
                    gprefix = pm.group(2)
                mm = re.search(
                    r"['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|"
                    r"(['\"])(?:\\.|(?!\2).)*\2)", args)
                if mm and _PHP_AUTH_MIDDLEWARE.search(mm.group(1)):
                    gauth = True
                fm = re.search(r"\bfunction\s*\(", args)
                if fm:
                    brace = args.find("{", fm.end())
                    if brace != -1:
                        _body, body_end = _php_span(
                            code, args_start + brace, "{", "}")
                        groups.append((args_start + brace, body_end,
                                       gprefix, gauth))
                break
            if name in _LARAVEL_ROUTE_METHODS or name == "match":
                parts = _split_top_level_args(args)
                if name == "match":
                    arg = parts[1] if len(parts) > 1 else ""
                else:
                    arg = parts[0] if parts else ""
                path = _php_string_arg(arg)
                if path is not None:
                    routes.append((m.start(), path, prefix, auth))
                break
    for offset, path, prefix, auth in routes:
        enclosing = sorted(
            (g for g in groups if g[0] < offset < g[1]),
            key=lambda g: g[0])
        full = _php_join_path([g[2] for g in enclosing] + [prefix], path)
        if _SENSITIVE_PATH.search(full) and not (
                auth or any(g[3] for g in enclosing)):
            out.append(ctx.hit(
                "AUTH001", "medium",
                "Sensitive Laravel route without auth middleware?",
                code.count("\n", 0, offset) + 1,
                "A Laravel route under /admin (or similar) shows no auth "
                "middleware on the route or its group — it may be exposed "
                "to anonymous users. (Heuristic: verify manually.)",
                "Add authentication middleware (e.g. ->middleware('auth')) "
                "to the route or its group."))
    return out


def _php_attr_attaches(code, attr_end, decl_start):
    """True if an attribute directly precedes a declaration.

    The gap between the attribute's closing ``]`` and the declaration
    may hold further attributes and visibility keywords, but no ``;``
    or braces — those would mean the attribute belonged to an earlier
    declaration (a property, say) instead.
    """
    gap = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"",
                 "''", code[attr_end:decl_start])
    return not re.search(r"[;{}]", gap)


def _auth001_symfony(ctx, code, spans):
    """Symfony branch of AUTH001: ``#[Route]`` attributes.

    A method's effective path joins its class-level ``#[Route]``
    prefix; it is covered by ``#[IsGranted]`` / ``#[Security]`` on the
    method or its class. An invokable controller routed by its
    class-level attribute alone is checked the same way.
    """
    out = []
    attrs = []   # (start, end, kind, path)
    for am in re.finditer(r"#\[\s*(Route|IsGranted|Security)\s*\(", code):
        if _php_in_string(spans, am.start()):
            continue
        args, end = _php_span(code, am.end() - 1)
        if end < len(code) and code[end] == "]":
            end += 1
        if am.group(1) == "Route":
            pm = re.search(r"\bpath\s*:\s*(['\"])((?:\\.|(?!\1).)*)\1", args)
            path = pm.group(2) if pm else _php_string_arg(_first_arg(args))
            attrs.append((am.start(), end, "route", path))
        else:
            attrs.append((am.start(), end, "auth", None))
    if not any(kind == "route" for _s, _e, kind, _p in attrs):
        return out
    classes = []   # (body_start, body_end, prefix, auth, route_offset)
    for cm in re.finditer(r"(?<![\w:])class\s+(\w+)", code):
        if cm.group(1) in ("extends", "implements") or \
                _php_in_string(spans, cm.start()):
            continue
        brace = code.find("{", cm.end())
        if brace == -1:
            continue
        _body, body_end = _php_span(code, brace, "{", "}")
        prefix, auth, route_off = "", False, None
        for start, end, kind, path in attrs:
            if end <= cm.start() and _php_attr_attaches(code, end,
                                                        cm.start()):
                if kind == "route" and path is not None:
                    prefix, route_off = path, start
                elif kind == "auth":
                    auth = True
        classes.append((brace, body_end, prefix, auth, route_off))
    for fm in re.finditer(r"\bfunction\s+(\w+)\s*\(", code):
        if _php_in_string(spans, fm.start()):
            continue
        enclosing = None
        for cls in classes:
            if cls[0] < fm.start() < cls[1] and (
                    enclosing is None or cls[0] > enclosing[0]):
                enclosing = cls
        prefix = enclosing[2] if enclosing else ""
        auth = enclosing[3] if enclosing else False
        routes = []
        for start, end, kind, path in attrs:
            if end <= fm.start() and _php_attr_attaches(code, end,
                                                        fm.start()):
                if kind == "route":
                    routes.append((start, path))
                elif kind == "auth":
                    auth = True
        if routes:
            for start, path in routes:
                if path is None:
                    continue
                full = _php_join_path([prefix], path)
                if _SENSITIVE_PATH.search(full) and not auth:
                    out.append(ctx.hit(
                        "AUTH001", "medium",
                        "Sensitive Symfony route without IsGranted?",
                        code.count("\n", 0, start) + 1,
                        "A Symfony route under /admin (or similar) has no "
                        "#[IsGranted] (or #[Security]) on the method or "
                        "its class. (Heuristic: verify manually.)",
                        "Add #[IsGranted('ROLE_ADMIN')] (or the fitting "
                        "role) to the method or class, or protect the "
                        "path in security.yaml access_control."))
        elif fm.group(1) == "__invoke" and enclosing and \
                enclosing[4] is not None:
            full = _php_join_path([], prefix)
            if _SENSITIVE_PATH.search(full) and not auth:
                out.append(ctx.hit(
                    "AUTH001", "medium",
                    "Sensitive Symfony route without IsGranted?",
                    code.count("\n", 0, enclosing[4]) + 1,
                    "A Symfony route under /admin (or similar) has no "
                    "#[IsGranted] (or #[Security]) on the method or "
                    "its class. (Heuristic: verify manually.)",
                    "Add #[IsGranted('ROLE_ADMIN')] (or the fitting "
                    "role) to the method or class, or protect the "
                    "path in security.yaml access_control."))
    return out


def _auth001_php(ctx):
    """PHP branch of AUTH001: Laravel routes and Symfony attributes."""
    code = _php_mask_comments("\n".join(ctx.lines))
    spans = _php_string_spans(code)
    out = []
    if re.search(r"\bRoute::", code):
        out.extend(_auth001_laravel(ctx, code, spans))
    if re.search(r"#\[\s*Route\b", code):
        out.extend(_auth001_symfony(ctx, code, spans))
    return out


# C# branch of AUTH001 (ASP.NET Core controllers).
_AUTH001_CS_ACTION = re.compile(
    r"\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|HttpHead|"
    r"HttpOptions|Route)\s*(?:\(\s*\"([^\"]*)\"[^)]*\))?\s*\]")
_AUTH001_CS_ROUTE = re.compile(r"\[Route\s*\(\s*\"([^\"]*)\"")
_AUTH001_CS_AUTHORIZE = re.compile(r"\[Authorize\b")
_AUTH001_CS_ALLOW_ANON = re.compile(r"\[AllowAnonymous\b")
_AUTH001_CS_CLASS = re.compile(
    r"^\s*(?:(?:public|internal|private|protected|sealed|abstract|"
    r"partial|static)\s+)*class\s+(\w+)")
_AUTH001_CS_METHOD = re.compile(
    r"^\s*(?:(?:public|private|protected|internal)\s+)"
    r"(?:(?:static|async|virtual|override|sealed)\s+)*"
    r"[\w<>\[\],\s\?]+\s+(\w+)\s*\([^;{}]*\)\s*(?:\{|=>|;|where\b)?")


def _auth001_cs(ctx):
    """C# branch of AUTH001: ASP.NET Core controllers.

    Attributes sit on the lines directly above a class or action, so
    collect them as pending attributes and consume them at the next
    class/method declaration. A controller-level ``[Route("admin/...")]``
    makes every bare action inside it sensitive; an action-level route
    template (``[HttpGet("admin/users")]``) is sensitive on its own.
    Flag when neither the controller class nor the action carries
    ``[Authorize]`` — and flag an action carrying ``[AllowAnonymous]``
    even when the class is authorized, since that is an explicitly
    public sensitive route.
    """
    out = []
    classes = []  # [route_template, authorized, name, body_depth|None]
    pending = []  # attribute lines directly above the next declaration
    depth = 0
    for i, raw in enumerate(ctx.lines, 1):
        line = raw.split("//")[0]
        stripped = line.strip()
        while classes and classes[-1][3] is not None and classes[-1][3] > depth:
            classes.pop()
        if re.match(r"^\[.*\]\s*$", stripped):
            pending.append(stripped)
        elif not stripped:
            pass  # blank lines do not clear pending attributes
        else:
            m = _AUTH001_CS_CLASS.match(line)
            if m:
                route = None
                auth = False
                for attr in pending:
                    rm = _AUTH001_CS_ROUTE.search(attr)
                    if rm:
                        route = rm.group(1)
                    if _AUTH001_CS_AUTHORIZE.search(attr):
                        auth = True
                pending = []
                classes.append([route, auth, m.group(1), None])
                if "{" in line:
                    classes[-1][3] = depth + line.count("{") - line.count("}")
            else:
                mm = _AUTH001_CS_METHOD.match(line)
                if mm and classes:
                    route = None
                    auth = False
                    anon = False
                    for attr in pending:
                        am = _AUTH001_CS_ACTION.search(attr)
                        if am and am.group(2):
                            route = am.group(2)
                        if _AUTH001_CS_AUTHORIZE.search(attr):
                            auth = True
                        if _AUTH001_CS_ALLOW_ANON.search(attr):
                            anon = True
                    pending = []
                    cls_route, cls_auth, cls_name, _ = classes[-1]
                    # constructors share the class name — not actions
                    if mm.group(1) != cls_name:
                        effective = route if route is not None else cls_route
                        if effective is not None and _SENSITIVE_PATH.search("/" + effective):
                            if anon:
                                out.append(ctx.hit(
                                    "AUTH001", "medium",
                                    "Sensitive route marked [AllowAnonymous]?",
                                    i,
                                    "An action under /admin (or similar) is "
                                    "explicitly marked [AllowAnonymous], so "
                                    "it is public by design. (Heuristic: "
                                    "verify manually.)",
                                    "Remove [AllowAnonymous] from the "
                                    "sensitive action or add [Authorize]."))
                            elif not cls_auth and not auth:
                                out.append(ctx.hit(
                                    "AUTH001", "medium",
                                    "Sensitive route without [Authorize]?",
                                    i,
                                    "A controller action under /admin (or "
                                    "similar) shows no [Authorize] on the "
                                    "action or its controller — it may be "
                                    "exposed to anonymous users. "
                                    "(Heuristic: verify manually.)",
                                    "Add [Authorize] (plus a role/policy "
                                    "check) to the controller or action."))
                else:
                    pending = []
        delta = line.count("{") - line.count("}")
        depth += delta
        for cls in classes:
            if cls[3] is None and delta > 0:
                cls[3] = depth
    return out


# Ruby branch of AUTH001 (Rails controllers).
_AUTH001_RB_CLASS = re.compile(
    r"^\s*class\s+([\w:]+)(?:\s*<\s*([\w:]+))?")
_AUTH001_RB_MODULE = re.compile(r"^(\s*)module\s+([\w:]+)")
_AUTH001_RB_DEF = re.compile(
    r"^\s*def\s+(?!self\.)([A-Za-z_]\w*[?!]?)(?![\w=])")
_AUTH001_RB_AUTH = re.compile(
    r"(?<!skip_)before_action\s*\(?\s*:"
    r"(authenticate_user!|require_login|authenticate_admin!)"
    r"(?![A-Za-z0-9_])|"
    r"\bhttp_basic_authenticate_with\b|"
    r"\bauthenticate_or_request_with_http_token\b")
_AUTH001_RB_PRIVATE = re.compile(r"^\s*(?:private|protected)\s*$")
_AUTH001_RB_PUBLIC = re.compile(r"^\s*public\s*$")


def _auth001_rb_class_path(name):
    """"/admin/users/controller" pseudo-path for a Ruby class name."""
    words = []
    for part in name.split("::"):
        words += re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", part)
    return "/" + "/".join(w.lower() for w in words)


def _auth001_rb_modules(lines, lineno, indent):
    """Enclosing module names (outermost first) for a class line.

    Mirrors `_rb_class_body`'s indentation rule: a `module` encloses
    the class when its body — up to the first `end` at the module's
    own indentation — contains the class line.
    """
    mods = []
    for i in range(lineno - 1, -1, -1):
        code = _code_line(lines[i], "rb")
        m = _AUTH001_RB_MODULE.match(code)
        if m and len(m.group(1)) < indent:
            mind = len(m.group(1))
            end = None
            for j in range(i + 1, len(lines)):
                mm = re.match(r"(\s*)end\b", _code_line(lines[j], "rb"))
                if mm and len(mm.group(1)) == mind:
                    end = j
                    break
            if end is None or lineno - 1 < end:
                mods.append((mind, m.group(2)))
                indent = mind
    mods.sort()
    return [name for _, name in mods]


def _auth001_rb(ctx):
    """Ruby branch of AUTH001: Rails admin controllers without auth.

    A controller class counts as sensitive when its (module-qualified)
    name maps onto `_SENSITIVE_PATH` — e.g. `Admin::UsersController`
    or a `UsersController` nested in `module Admin`. Flag each public
    action (`def`) in a sensitive controller whose class body shows no
    authentication: a `before_action` naming `:authenticate_user!`,
    `:require_login` or `:authenticate_admin!`,
    `http_basic_authenticate_with`, or
    `authenticate_or_request_with_http_token`. A `skip_before_action`
    naming an auth callback is not authentication — the lookbehind in
    `_AUTH001_RB_AUTH` keeps it from counting — and neither is auth
    inherited from a parent controller defined elsewhere (known
    limitation: only the class's own body is checked). Actions after a
    bare `private`/`protected` line are helpers, not routes, and stay
    silent, as do `initialize` and class methods.
    """
    out = []
    classes = []  # (body_start, body_end, sensitive)
    for i, raw in enumerate(ctx.lines, 1):
        code = _code_line(raw, "rb")
        m = _AUTH001_RB_CLASS.match(code)
        if m:
            name = m.group(1)
            base = m.group(2)
            indent = len(code) - len(code.lstrip())
            mods = _auth001_rb_modules(ctx.lines, i, indent)
            full = "::".join(mods + [name]) if mods else name
            is_controller = (
                name.split("::")[-1].endswith("Controller")
                or base in ("ApplicationController",
                            "ActionController::Base"))
            sensitive = (is_controller and _SENSITIVE_PATH.search(
                _auth001_rb_class_path(full)) is not None)
            lo, hi = _rb_class_body(ctx.lines, i)
            classes.append((lo, hi, sensitive))
    for lo, hi, sensitive in classes:
        if not sensitive:
            continue
        body = "\n".join(_code_line(l, "rb") for l in ctx.lines[lo:hi])
        if _AUTH001_RB_AUTH.search(body):
            continue
        # No auth in the class body: flag each public action, skipping
        # actions that belong to a nested class (they are that class's
        # own, checked separately).
        nested = [(a, b) for a, b, _ in classes
                  if (a, b) != (lo, hi) and lo <= a and b <= hi]
        private = False
        for j in range(lo, hi):
            if any(a <= j < b for a, b in nested):
                continue
            code = _code_line(ctx.lines[j], "rb")
            if _AUTH001_RB_PRIVATE.match(code):
                private = True
                continue
            if _AUTH001_RB_PUBLIC.match(code):
                private = False
                continue
            if private:
                continue
            dm = _AUTH001_RB_DEF.match(code)
            if dm and dm.group(1) != "initialize":
                out.append(ctx.hit(
                    "AUTH001", "medium",
                    "Sensitive Rails controller action without "
                    "authentication?", j + 1,
                    "A controller action under /admin (or similar) shows "
                    "no before_action authentication (or equivalent) in "
                    "its controller — it may be exposed to anonymous "
                    "users. (Heuristic: verify manually.)",
                    "Add before_action :authenticate_user! (plus a role "
                    "check) to the controller."))
    return out


def rule_AUTH001(ctx):
    """Sensitive route without visible auth middleware (heuristic)."""
    out = []
    if ctx.lang == "go":
        return _auth001_go(ctx)
    if ctx.lang == "php":
        return _auth001_php(ctx)
    if ctx.lang == "cs":
        return _auth001_cs(ctx)
    if ctx.lang == "rb":
        return _auth001_rb(ctx)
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
        "rs": [r"\bCors::permissive\s*\(",
               r"\.allow_any_origin\s*\(",
               r"\.allow_origin\s*\(\s*Any\b",
               r"\bAllowOrigin::any\s*\("],
    }
    return regex_rule(
        ctx, "CORS001", "medium", "Wildcard CORS origin (*)", pats,
        "Any website can read responses from this API, enabling CSRF-style "
        "data theft when credentials are involved.",
        "Allowlist explicit origins instead of '*'.")


_JWT_GO_UNVERIFIED = re.compile(r"\bParseUnverified\s*\(")
_JWT_GO_PARSE = re.compile(r"(?:[A-Za-z_]\w*\.)?(Parse(?:WithClaims)?)\s*\(")
_JWT_CS_PARSE = re.compile(
    r"\bnew\s+JwtSecurityToken\s*\(|\bRead(?:Jwt)?Token\s*\(")
_JWT_CS_NO_VERIFY = re.compile(
    r"\bValidateIssuerSigningKey\s*=\s*false\b")


def _jwt_go_call_args(text, open_idx):
    """Top-level comma-split of the call starting at open_idx ('(').

    Returns the argument strings ([] when the parens never close).
    Strings and comments are already blanked by the caller, so only
    bracket depth matters.
    """
    depth = 0
    args = []
    start = open_idx + 1
    for pos in range(open_idx, len(text)):
        ch = text[pos]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append(text[start:pos].strip())
                return args
        elif ch == "," and depth == 1:
            args.append(text[start:pos].strip())
            start = pos + 1
    return []


def _go_blank_multiline(text):
    """Blank /* */ block comments and multi-line raw strings.

    _code_line strips // comments and _strip_strings blanks string
    contents, but both work per line: a block comment or a backtick
    raw string spanning lines leaks its middle lines through as code,
    so a call named only inside one would false-positive. Blank the
    contents (newlines kept, so line numbers stay aligned); regular
    "..." strings cannot span lines in Go, so per-line handling is
    enough for them.
    """
    out = []
    i, n = 0, len(text)
    in_block = False
    in_raw = False
    in_line = False
    in_str = None
    while i < n:
        ch = text[i]
        if in_block:
            if text.startswith("*/", i):
                out.append("  ")
                in_block = False
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_raw:
            if ch == "`":
                out.append(ch)
                in_raw = False
            else:
                out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if in_line:
            out.append(ch)
            if ch == "\n":
                in_line = False
            i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\":
                if i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if text.startswith("/*", i):
            out.append("  ")
            in_block = True
            i += 2
            continue
        if text.startswith("//", i):
            out.append("//")
            in_line = True
            i += 2
            continue
        if ch == "`":
            out.append(ch)
            in_raw = True
            i += 1
            continue
        if ch in "\"'":
            out.append(ch)
            in_str = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _jwt001_go(ctx):
    """Go (golang-jwt/jwt): ParseUnverified always skips verification,
    and jwt.Parse / ParseWithClaims with a nil key function verifies
    nothing either. A real key function stays silent."""
    blanked = _go_blank_multiline("\n".join(ctx.lines))
    code = [_strip_strings(_code_line(line, "go"))
            for line in blanked.split("\n")]
    text = "\n".join(code)
    out = []
    for m in _JWT_GO_UNVERIFIED.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT parsed without verification", line,
            "ParseUnverified() decodes the token without checking its "
            "signature at all, so anyone can forge claims (e.g. "
            "admin=true) and be trusted as that user.",
            "Use jwt.ParseWithClaims with a key function that returns "
            "the verification key and checks the signing method "
            "(token.Method.(*jwt.SigningMethodHMAC))."))
    for m in _JWT_GO_PARSE.finditer(text):
        name = m.group(1)
        args = _jwt_go_call_args(text, m.end() - 1)
        key_idx = 1 if name == "Parse" else 2
        if len(args) <= key_idx or args[key_idx] != "nil":
            continue
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT parsed without verification", line,
            f"{name}() called with a nil key function verifies "
            "nothing — any forged token is accepted as genuine.",
            "Pass a key function that returns the verification key and "
            "checks the signing method "
            "(token.Method.(*jwt.SigningMethodHMAC)), and pin the "
            "allowed algorithms with jwt.WithValidMethods."))
    return out


def _jwt001_cs(ctx):
    """C# (System.IdentityModel.Tokens.Jwt): new JwtSecurityToken /
    JwtSecurityTokenHandler.ReadJwtToken / ReadToken parse the token
    without checking its signature, and a TokenValidationParameters
    with ValidateIssuerSigningKey = false verifies nothing either.
    A real ValidateToken() call with verification enabled stays
    silent."""
    code = [_strip_strings(_code_line(line, "cs")) for line in ctx.lines]
    text = "\n".join(code)
    out = []
    for m in _JWT_CS_PARSE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT decoded without verification", line,
            "JwtSecurityToken / ReadJwtToken() parses the token without "
            "checking its signature at all, so anyone can forge claims "
            "(e.g. admin=true) and be trusted as that user.",
            "Always use JwtSecurityTokenHandler.ValidateToken() with "
            "TokenValidationParameters that verify the issuer signing "
            "key and pin the allowed algorithms."))
    for m in _JWT_CS_NO_VERIFY.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        out.append(ctx.hit(
            "JWT001", "high", "JWT decoded without verification", line,
            "TokenValidationParameters with ValidateIssuerSigningKey = "
            "false verifies nothing — any forged token is accepted as "
            "genuine.",
            "Set ValidateIssuerSigningKey = true with an IssuerSigningKey "
            "and pin the allowed algorithms."))
    return out


def rule_JWT001(ctx):
    """JWT decoded without verification."""
    if ctx.lang == "go":
        return _jwt001_go(ctx)
    if ctx.lang == "cs":
        return _jwt001_cs(ctx)
    pats = {
        "js": [r"(?i)\bjwt\.decode\s*\("],
        "py": [r"(?i)\bjwt\.decode\s*\("],
        "go": [],
        "php": [r"(?i)JWT::decode\s*\("],
        # Rust (jsonwebtoken): dangerous_insecure_decode never verifies
        # the signature, and Validation with Algorithm::None disables
        # signature checking. A verified decode with an explicit
        # algorithm (e.g. HS256), or decode_header for header peeking,
        # stays silent (issue #471).
        "rs": [r"\bdangerous_insecure_decode\s*(?:::<[^>]*>)?\s*\(",
               r"\bValidation::new\s*\(\s*Algorithm::None\s*\)"],
    }
    if ctx.lang == "rs":
        why = ("dangerous_insecure_decode() / Validation::new("  # loophalt: skip=JWT001
               "Algorithm::None) decodes the token without checking "
               "its signature. Trusting its claims for auth lets "
               "attackers forge tokens (alg=none / key confusion).")
        fix = ("Always use decode() with Validation::new("
               "Algorithm::HS256) (or your RS256) and an explicit "
               "algorithms allowlist.")
    else:
        why = ("jwt.decode() does NOT verify the signature. Trusting "  # loophalt: skip=JWT001
               "its claims for auth lets attackers forge tokens "
               "(alg=none / key confusion).")
        fix = ("Always use jwt.verify() (or equivalent) with an "
               "explicit algorithms allowlist.")
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in pats[ctx.lang]:
            if re.search(pat, line):
                # jwt.decode(..., {complete:true}) style is fine for header  # loophalt: skip=JWT001
                # peeking; flag the risky verify-less trust pattern
                out.append(ctx.hit(
                    "JWT001", "high", "JWT decoded without verification", i,
                    why, fix))
                break
    return out


def rule_TLS001(ctx):
    """TLS certificate verification disabled."""
    pats = {
        "js": [r"rejectUnauthorized\s*:\s*false"],
        "py": [r"\bverify\s*=\s*False\b"],
        "php": [r"CURLOPT_SSL_VERIFYPEER\s*,\s*false"],
        "rb": [r"\.\s*verify_mode\s*=(?:\s|\\\r?\n)*OpenSSL::SSL::VERIFY_NONE\b"],
        "rs": [r"danger_accept_invalid_certs\s*\(\s*true\s*\)"],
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

def _dbg001_rb_test_file(path):
    """True when a Ruby path looks like a test/spec file.

    Debugger calls in tests are ordinary development practice, not
    debug code shipped to production. Rails/Minitest uses test/ and
    RSpec uses spec/; *_test.rb / *_spec.rb / test_*.rb cover the
    filename conventions. The plural tests/ segment is deliberately
    not matched: it is not a Rails convention, and this repo's own
    fixtures live under tests/fixtures.
    """
    parts = [p.lower() for p in re.split(r"[/\\]", path or "") if p]
    if not parts:
        return False
    base = parts[-1]
    if base.endswith(("_test.rb", "_spec.rb")) \
            or base.startswith("test_"):
        return True
    return any(p in ("test", "spec", "specs") for p in parts[:-1])


def _dbg001_rb_nonprod_env(path):
    """True for a Rails development/test environment config file.

    config/environments/development.rb and test.rb set
    consider_all_requests_local = true by default; detailed error
    pages there never reach production users.
    """
    parts = [p.lower() for p in re.split(r"[/\\]", path or "") if p]
    return len(parts) >= 2 and parts[-2] == "environments" \
        and parts[-1] in ("development.rb", "test.rb")


_RB_DBG_CONFIG = re.compile(
    r"\bconsider_all_requests_local\s*=\s*true\b")
_RB_DBG_CALL = re.compile(
    r"\bbinding\.(?:pry|irb)\b"
    r"|(?:^|;|\bthen\b|\bdo\b)\s*(?:byebug|debugger)\b(?!\s*[=:])")


def _dbg001_rb(ctx, why, fix):
    """Ruby DBG001 on comment- and literal-stripped lines.

    Flags Rails' debug-mode switch set to a literal true and debugger
    entry points (binding.pry / binding.irb / byebug / debugger) left
    in shipped code. Comments and inert string contents are stripped
    first, so a commented-out or quoted debugger call stays silent,
    while live #{...} interpolation is kept and still detected. An
    env-gated setting (`= Rails.env.development?`, `= ENV[...]`, or a
    trailing if/unless modifier) is not a literal true and stays
    silent, as do debugger calls in test/spec files.
    """
    test_file = _dbg001_rb_test_file(ctx.path)
    nonprod_env = _dbg001_rb_nonprod_env(ctx.path)
    out = []
    for i, raw in enumerate(ctx.lines, 1):
        code = _rb_strip_literals(_code_line(raw, "rb"))
        m = _RB_DBG_CONFIG.search(code)
        if m and not nonprod_env:
            tail = code[m.end():].split(";")[0]
            gated = re.search(r"\b(?:if|unless)\b", tail) \
                or re.search(r"\bRails\.env\b|\bENV\s*(?:\[|\.fetch)",
                             code)
            if not gated:
                out.append(ctx.hit("DBG001", "medium",
                                   "Debug mode enabled", i, why, fix))
                continue
        if not test_file and _RB_DBG_CALL.search(code):
            out.append(ctx.hit("DBG001", "medium",
                               "Debug mode enabled", i, why, fix))
    return out


_CS_DBG_CALL = re.compile(r"\.UseDeveloperExceptionPage\s*\(")
_CS_DBG_DEV = re.compile(
    r"\.IsDevelopment\s*\(\s*\)"
    r"|\.IsEnvironment\s*\(\s*\"Development\"\s*\)"
    r"|\bEnvironmentName\s*==\s*\"Development\"")
_CS_DBG_TOKEN = re.compile(
    r"\bif\s*\(|\belse\b|[{};]|\.UseDeveloperExceptionPage\s*\(")


def _cs_dbg_condition_gate(cond):
    """True/False if an if-condition gates on the Development
    environment, else None (not an environment check)."""
    m = _CS_DBG_DEV.search(cond)
    if not m:
        return None
    before = cond[:m.start()].rstrip()
    after = cond[m.end():].lstrip()
    negated = bool(re.search(r"!\s*[\w.]*$", before)) \
        or after.startswith("== false") or after.startswith("!= true")
    return not negated


def _dbg001_cs(ctx, why, fix):
    """C# DBG001: UseDeveloperExceptionPage() wired unconditionally.

    ASP.NET Core's developer exception page ships stack traces and
    request details to anyone who triggers an error, so it must be
    gated behind an environment check. A call inside an
    `if (...IsDevelopment())` block (braced, brace-less, or the else
    branch of a negated check), or after an early return for
    non-Development environments, stays silent; every other call
    fires. Calls named only in a comment or a string stay silent.
    """
    out = []
    stack = []            # (gated, if_gate or None) per open brace
    pending = None        # gate of an if/else awaiting its body
    pending_is_if = False
    last_if_gate = None   # gate of the if-block most recently closed
    early_gate_depth = None
    for i, raw in enumerate(ctx.lines, 1):
        code = _code_line(raw, "cs")
        pos = 0
        while True:
            m = _CS_DBG_TOKEN.search(code, pos)
            if not m:
                break
            tok = m.group(0)
            pos = m.end()
            if _in_string(code, m.start(), "cs"):
                continue
            if tok.startswith("if"):
                depth = 1
                j = m.end()
                while j < len(code) and depth:
                    if code[j] == "(":
                        depth += 1
                    elif code[j] == ")":
                        depth -= 1
                    j += 1
                gate = _cs_dbg_condition_gate(code[m.end():j - 1])
                if pending is not None and not pending_is_if:
                    # else-if: both conditions must hold to be gated.
                    gate = pending if gate is None \
                        else bool(pending and gate)
                pending = gate
                pending_is_if = True
                pos = j
            elif tok == "else":
                pending = (not last_if_gate) if last_if_gate is not None \
                    else False
                pending_is_if = False
            elif tok == "{":
                stack.append((bool(pending),
                              pending if pending_is_if else None))
                pending = None
                pending_is_if = False
            elif tok == "}":
                if stack:
                    _gated, if_gate = stack.pop()
                    if if_gate is not None:
                        last_if_gate = if_gate
                if early_gate_depth is not None \
                        and len(stack) < early_gate_depth:
                    early_gate_depth = None
                pending = None
                pending_is_if = False
            elif tok == ";":
                if pending is False and pending_is_if and re.search(
                        r"\b(?:return|throw)\b", code[:m.start()]):
                    # if (!IsDevelopment()) return; — what follows in
                    # this block only runs in Development.
                    early_gate_depth = len(stack)
                pending = None
                pending_is_if = False
            else:  # the UseDeveloperExceptionPage( call itself
                gated = bool(pending) or any(g for g, _ in stack) \
                    or (early_gate_depth is not None
                        and len(stack) >= early_gate_depth)
                if not gated:
                    out.append(ctx.hit("DBG001", "medium",
                                       "Debug mode enabled", i,
                                       why, fix))
    return out


def rule_DBG001(ctx):
    """Debug mode enabled."""
    why = ("Debug mode exposes stack traces, the interactive debugger "
           "and config values to anyone who triggers an error.")
    if ctx.lang == "cs":
        return _dbg001_cs(
            ctx, why,
            "Gate UseDeveloperExceptionPage() behind "
            "app.Environment.IsDevelopment() so the developer "
            "exception page never ships to production.")
    if ctx.lang == "rb":
        return _dbg001_rb(
            ctx, why,
            "Set config.consider_all_requests_local = false in "
            "production (env-gated config) and remove binding.pry / "
            "byebug / debugger calls before shipping.")
    pats = {
        "js": [r"(?i)\bdebug\s*:\s*true\b"],
        "py": [r"\bapp\.run\s*\([^)]*debug\s*=\s*True",
               r"(?i)^DEBUG\s*=\s*True"],
        "go": [r"_\s+\"net/http/pprof\"",
               r"\bpprof\.(?:Handler|Index|Cmdline|Profile|Symbol|Trace)\b",
               r"_\s+\"expvar\"",
               r"\bexpvar\.Handler\s*\("],
        "php": [r"ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?1",
                r"(?i)\bdisplay_errors\s*=\s*On"],
    }
    return regex_rule(
        ctx, "DBG001", "medium", "Debug mode enabled", pats, why,
        "Disable debug in production (env-gated config, DEBUG=False; "
        "in Go, build-tag or flag-gate the pprof/expvar debug server, "
        "or serve it on a separate localhost-only listener).")


def _err001_rb_stmt(text):
    """Text up to the first ';' at bracket depth 0 (end of statement).

    A ';' inside a render/halt argument list (e.g. inside #{...} or a
    hash) is not a statement end, so bracket depth is tracked.
    """
    depth = 0
    for k, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == ";" and depth == 0:
            return text[:k]
    return text


def _err001_rb_args_leak(args, needs_form):
    """True if render/halt args leak exception details to the client.

    A render leaks only through a response body form (json/plain/status/
    body); a halt body is the response itself, so any exception detail
    in its args leaks. Rescue variables are usually `e`, but `error`,
    `exception` and `err` are common too; `$!` is the implicit exception.
    """
    if needs_form and not re.search(r"\b(?:json|plain|status|body)\s*:", args):
        return False
    return re.search(
        r"(?:\b(?:e|error|exception|err)\.(?:message|full_message|backtrace|to_s)"
        r"|\$!\.(?:message|full_message|backtrace|to_s))\b", args) is not None


def _err001_rb_hit(code, start):
    """True if a render/halt call starting on code[start - 1] leaks."""
    line = code[start - 1]
    if not re.search(r"\b(?:render|halt)\b", line):
        return False
    for func_pat, needs_form in ((r"\brender\b", True), (r"\bhalt\b", False)):
        # Parenthesised calls: args may span lines until parens balance.
        for args in _iter_call_args(code, start, func_pat):
            if _err001_rb_args_leak(args, needs_form):
                return True
        # Command-style calls: rest of the line, joined across lines
        # while a hash/array stays open (multiline render json: {...}).
        for m in re.finditer(func_pat + r"(?!\s*\()", line):
            args = _err001_rb_stmt(line[m.end():])
            depth = sum(args.count(c) for c in "([{") - sum(
                args.count(c) for c in ")]}")
            j = start
            while depth > 0 and j < len(code) and j - start < 8:
                args += "\n" + _err001_rb_stmt(code[j])
                depth = sum(args.count(c) for c in "([{") - sum(
                    args.count(c) for c in ")]}")
                j += 1
            if _err001_rb_args_leak(args, needs_form):
                return True
    return False


def _err001_rb(ctx, why, fix):
    """Ruby ERR001 on comment- and literal-stripped lines.

    Comments and inert string contents are stripped first (via the same
    helpers PATH001 uses), so a commented-out render or a quoted example
    stays silent, while live #{...} interpolation is kept and still
    detected.
    """
    code = [_rb_strip_literals(_code_line(l, "rb")) for l in ctx.lines]
    return [ctx.hit("ERR001", "medium", "Exception details leaked to client",
                    i, why, fix)
            for i in range(1, len(code) + 1) if _err001_rb_hit(code, i)]


def rule_ERR001(ctx):
    """Stack traces / exception details sent to the client."""
    why = ("Stack traces and raw exception messages disclose paths, library "
           "versions and internals that help attackers aim exploits.")
    fix = ("Log the full error server-side; return a generic message and "
           "correlation ID to the client.")
    if ctx.lang == "rb":
        return _err001_rb(ctx, why, fix)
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
        why, fix)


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
    # Go (mongo-driver): same method set, capitalised as the driver spells
    # them. FindById has no Go counterpart; the driver has FindOne.
    # FindOneAndUpdate/Delete/Replace are the driver's find-and-modify
    # methods — a request-derived filter passed to them is NOSQL001 too.
    "go": r"\.(Find|FindOne|FindOneAndUpdate|FindOneAndDelete|"
          r"FindOneAndReplace|UpdateOne|UpdateMany|DeleteOne|DeleteMany|"
          r"ReplaceOne|Aggregate|CountDocuments)\s*\(",
    # C# (MongoDB.Driver, issue #473): same method set as Go, plus
    # BsonDocument.Parse, which turns a raw string straight into the
    # query document — user input there is injection by construction.
    "cs": r"\.(Find|FindOne|FindOneAndUpdate|FindOneAndDelete|"
          r"FindOneAndReplace|UpdateOne|UpdateMany|DeleteOne|DeleteMany|"
          r"ReplaceOne|Aggregate|CountDocuments)\s*\(|"
          r"BsonDocument\.Parse\s*\(",
    # Rust (mongodb driver, issue #596): snake_case collection methods.
    "rs": r"\.(find|find_one|find_one_and_update|find_one_and_delete|"
          r"find_one_and_replace|update_one|update_many|delete_one|"
          r"delete_many|replace_one|aggregate|count_documents)\s*\(",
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


# Go scalar conversions of a request read (strconv.Atoi(r.FormValue("id")),
# int64(q)): the value is a scalar, so it cannot smuggle an operator
# array or $where — same idea as the PHP scalar handling above.
_GO_SCALAR_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat"
    r"|ParseBool)|(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32"
    r"|uint64|float32|float64|bool))\s*\(")
_GO_SCALAR_ONLY_RE = re.compile(
    r"\s*(?:strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)"
    r"|(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64"
    r"|float32|float64|bool))\s*\(.*\)\s*;?\s*")


def _go_strip_scalar(text):
    """Text with Go scalar conversions replaced by "0".

    Paren-aware: strconv.Atoi(r.FormValue("id")) nests a call, so a
    flat [^)]* cannot span it. A scalar result cannot carry a document
    or an operator, so it is inert for NOSQL001 either way.
    """
    out = []
    i = 0
    while True:
        m = _GO_SCALAR_CALL_RE.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i:m.start()])
        depth = 0
        j = m.end() - 1  # at the opening paren
        in_str = None
        while j < len(text):
            ch = text[j]
            if in_str:
                if ch == "\\":
                    j += 2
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
                    break
            j += 1
        out.append("0")
        i = j + 1
    return "".join(out)


def _go_balance(text):
    """Net open-delimiter depth of string-stripped text (0 = balanced)."""
    depth = 0
    for ch in _strip_strings(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
    return depth


_GO_FUNC_START_RE = re.compile(r"^\s*func\s")
_GO_MAP_WRITE_RE = re.compile(
    r"([A-Za-z_]\w*)\s*\[[^\]]*\]\s*=(?!=)\s*(.+)")


def _go_collect_rhs(ctx, rhs, lineno):
    """RHS text with continuation lines appended until balanced.

    A composite literal formatted across lines (bson.M{...} with the
    request value on a later line) is one assignment: the first line
    alone (bson.M{) carries no taint. Continuation lines are taken
    comment-stripped; depth is counted on string-stripped text so a
    brace inside a literal does not close the literal early.
    """
    text = rhs
    j = lineno  # 0-based index of the line after the assignment
    while _go_balance(text) > 0 and j < len(ctx.lines):
        nxt = _code_line(ctx.lines[j], "go")
        text += "\n" + nxt
        j += 1
    return text


def _go_var_rhs(ctx, var, upto, _depth=0, _seen=()):
    """(RHS, lineno) of the effective `var := ...` / `var = ...`
    assignment before line `upto` (1-based, exclusive), else (None, None).

    Only the latest assignment counts, so a filter rebuilt from
    literals after a tainted one stays clean — mirrors
    _php_var_shell_safe and _taint_step's indent rule. Used by
    NOSQL001: taint does not propagate through composite literals
    (issue #222), so a filter variable built with bson.M{...tainted...}
    is invisible to ctx.flow and its assignment has to be resolved here.

    Effective assignment: the last one, except a tainted assignment
    survives a later clean one that sits nested deeper (inside an
    if/else or other block) — the nested reassignment may not run, so
    the tainted path stays live. A clean reassignment at the same or
    an outer indent shadows it, as in _taint_step. Assignments are
    looked up only inside the enclosing function, so a same-named
    variable in another function cannot leak in (issue #157 review).

    Aliases are resolved recursively (f2 := f1 checks f1's filter),
    multiline composite literals are collected whole, and indexed map
    writes (filter["k"] = v) after the assignment are appended, since
    they populate the filter the query actually sees.
    """
    # Enclosing function: assignments before it belong to another scope.
    start = 0
    for idx in range(upto - 2, -1, -1):
        if _GO_FUNC_START_RE.match(_code_line(ctx.lines[idx], "go")):
            start = idx + 1
            break
    assigns = []
    for idx in range(start, upto - 1):
        code = _code_line(ctx.lines[idx], "go")
        m = _assign_match(code, ASSIGN_PATTERNS["go"][0], "go")
        if not m or m.group(1) != var:
            continue
        # avoid `==`, `!=`, `<=`, `>=` false matches
        before = code[m.start():]
        if re.match(r"[@$]{0,2}[A-Za-z_$\w]*\s*[=!<>]=\s*", before):
            continue
        assigns.append((m.group(2), idx + 1, _indent(ctx.lines[idx])))
    if not assigns:
        return None, None
    rhs, lineno, ind = assigns[-1]
    # A tainted assignment survives a later clean one nested deeper:
    # walk back for the latest tainted assignment that no assignment
    # between it and the last one shadows (a same-or-outer-indent
    # assignment in between always runs, so it shadows).
    for k in range(len(assigns) - 2, -1, -1):
        e_rhs, e_lineno, e_ind = assigns[k]
        if e_ind >= ind:
            continue
        if any(assigns[j][2] <= e_ind
               for j in range(k + 1, len(assigns) - 1)):
            continue
        full = _go_collect_rhs(ctx, e_rhs, e_lineno)
        tv, ts = ctx.flow(_strip_strings(full), e_lineno)
        if tv or ts:
            rhs, lineno, ind = e_rhs, e_lineno, e_ind
            break
    # Aliases: f2 := f1 resolves to f1's filter (depth-limited, and a
    # cycle such as f1 := f2; f2 := f1 stops at the first repeat).
    alias_target = None
    alias_lineno = None
    bare = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*;?\s*", rhs)
    if bare and _depth < 4 and var not in _seen:
        alias_target = bare.group(1)
        alias_lineno = lineno
        r2, l2 = _go_var_rhs(ctx, alias_target, lineno, _depth + 1,
                             _seen + (var,))
        if r2 is not None:
            rhs, lineno = r2, l2
    rhs = _go_collect_rhs(ctx, rhs, lineno)
    # Indexed map writes populate the filter after its assignment
    # (and, for an alias, after the alias — both names share the map).
    write_from = alias_lineno if alias_target else lineno
    writes = []
    for idx in range(write_from, upto - 1):
        code = _code_line(ctx.lines[idx], "go")
        m = re.search(_GO_MAP_WRITE_RE, code)
        if m and (m.group(1) == var or m.group(1) == alias_target):
            writes.append(code)
    if writes:
        rhs = rhs + "\n" + "\n".join(writes)
    return rhs, lineno


def _go_var_in_scope(ctx, var, upto):
    """True if `var`'s taint at line `upto` comes from this function.

    A same-named variable tainted in another function (or an unseeded
    parameter) must not flag this sink: the file-wide taint map does
    not track function scope, so a `filter` tainted in func a would
    otherwise flag a clean `filter` parameter in func b. A parameter
    the inter-procedural pass seeded as tainted (every call site passes
    tainted data) is in scope for its own function's lines.
    """
    rhs, _lineno = _go_var_rhs(ctx, var, upto)
    if rhs is not None:
        return True
    for (name, start, end, _desc) in ctx.scoped:
        if name == var and start < upto <= end + 1:
            return True
    return False


def _go_call_text(ctx, i, m):
    """Full text of the sink call starting at match `m` on line `i`.

    A Mongo call split across lines (filter on a continuation line)
    is one call: collect lines until the delimiters balance. The
    finding is still reported on the sink line.
    """
    text = _code_line(ctx.lines[i - 1][m.start():], "go")
    depth = _go_balance(text)
    j = i  # 0-based index of the next line
    while depth > 0 and j < len(ctx.lines):
        nxt = _code_line(ctx.lines[j], "go")
        text += "\n" + nxt
        depth += _go_balance(nxt)
        j += 1
    return text


def _go_filter_arg(call_text):
    """Filter argument of a mongo-driver call.

    The filter is the argument after the context (Find(ctx, filter,
    ...)); when no context is passed it is the first argument. The
    update document and options are not the filter, so a tainted
    update with a literal filter stays silent. Returns the whole call
    text when it cannot be parsed, so a malformed call is still
    checked in full.
    """
    open_idx = call_text.find("(")
    if open_idx < 0:
        return call_text
    depth = 0
    in_str = None
    close_idx = -1
    j = open_idx
    while j < len(call_text):
        ch = call_text[j]
        if in_str:
            if ch == "\\":
                j += 2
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
                close_idx = j
                break
        j += 1
    if close_idx < 0:
        return call_text
    parts = _split_top_level_args(call_text[open_idx + 1:close_idx])
    if not parts:
        return call_text
    if len(parts) > 1 and re.match(
            r"\s*(?:context\.|ctx|c)\b", parts[0]):
        return parts[1]
    return parts[0]


def rule_NOSQL001(ctx):
    """User input flowing into a MongoDB-style query.

    Precision limit: Rust checks mongodb-driver sinks via a file-wide
    import/Collection/doc! gate and treats any tainted filter argument
    (including doc! variable bindings) as unsafe even for typed scalars.
    """
    out = []
    sink = _NOSQL_SINKS.get(ctx.lang)
    if not sink:
        return out
    # The PHP sink pattern is a bare method-name match, so it only applies
    # to files that use the MongoDB library (not e.g. Doctrine ORM repos).
    if ctx.lang == "php" and not any("MongoDB" in l for l in ctx.lines):
        return out
    # Same gate for Go: .Find/.FindOne/... exist on other types too, so
    # only files importing the mongo-driver are in scope. NOTE: the gate
    # is file-wide — a .Find on a non-Mongo receiver still fires when
    # the file imports mongo-driver (issue #157 review #10). Checking
    # the receiver's type is a separate design decision, not done here.
    if ctx.lang == "go" and not any("mongo-driver" in l for l in ctx.lines):
        return out
    # Same gate for C#: .Find/.FindOne/... exist on other types too, so
    # only files using the MongoDB driver are in scope (issue #473).
    if ctx.lang == "cs" and not any(
            s in l for l in ctx.lines
            for s in ("MongoDB.Driver", "IMongoCollection<", "MongoClient")):
        return out
    # Same gate for Rust: .find/.find_one/... exist on other types too, so
    # only files using the mongodb driver are in scope (issue #596).
    if ctx.lang == "rs" and not any(
            s in l for l in ctx.lines
            for s in ("mongodb::", "Collection<", "doc!")):
        return out
    for i, line in enumerate(ctx.lines, 1):
        scan_line = _code_line(line, "rs") if ctx.lang == "rs" else line
        m = re.search(sink, scan_line)
        if not m:
            continue
        args = scan_line[m.start():]
        if ctx.lang == "php":
            args = _PHP_SCALAR_SRC_RE.sub("0", args)
        checked = args
        taint_lineno = i
        if ctx.lang == "go":
            # The call may span lines and the filter may sit in a
            # variable: collect the whole call, then check only its
            # filter argument — a tainted update document or option
            # must not flag a literal filter. Scalar casts stay silent.
            args = _go_filter_arg(_go_call_text(ctx, i, m))
            args = _go_strip_scalar(args)
            checked = args
        elif ctx.lang == "rs":
            call_arg, _ = _call_args_at(scan_line[m.start():], r"\.[A-Za-z_]\w*")
            if call_arg is not None:
                parts = _split_top_level_args(call_arg)
                if parts:
                    args = parts[0]
                    checked = args
        taint_var, taint_src = ctx.flow(args, i)
        if ctx.lang == "go" and taint_var and not _go_var_in_scope(
                ctx, taint_var, i):
            # Taint from a same-named variable in another function (or
            # an unseeded parameter) is not this sink's data.
            taint_var = taint_src = None
        where_hit = "$where" in args
        if ctx.lang == "rs" and not (taint_var or taint_src):
            # A filter held in a variable (`let filter = doc! { ... };`)
            # may not carry direct assignment taint on `filter`. Resolve
            # identifiers against their most recent `let` binding.
            for name in re.findall(r"\b([A-Za-z_]\w*)\b", _strip_strings(args)):
                pat_let = re.compile(
                    r"^\s*let\s+(?:mut\s+)?" + re.escape(name)
                    + r"\b(?:\s*:[^=]+)?\s*=\s*(.+)")
                for j in range(i - 1, 0, -1):
                    lm = pat_let.match(_code_line(ctx.lines[j - 1], "rs"))
                    if lm:
                        rhs = lm.group(1)
                        if "$where" in rhs:
                            where_hit = True
                        taint_var, taint_src = ctx.flow(
                            _strip_strings(rhs), j)
                        if taint_var or taint_src:
                            taint_lineno = j
                        break
                if taint_var or taint_src:
                    break
        if ctx.lang == "go" and not (taint_var or taint_src):
            # A filter held in a variable (filter := bson.M{...}) is not
            # tainted: composite literals do not propagate taint (issue
            # #222). Resolve each identifier in the filter against its
            # last assignment and check that instead; string literals
            # are stripped first so a variable name quoted in the
            # filter cannot match itself. Taint is read as of the
            # assignment line, not the sink: a variable reassigned to
            # clean data between the filter build and the sink was
            # still tainted when the filter was built.
            for name in re.findall(r"[A-Za-z_]\w*",
                                   _strip_strings(args)):
                rhs, assign_lineno = _go_var_rhs(ctx, name, i)
                if rhs is None:
                    continue
                if "$where" in rhs:
                    where_hit = True
                checked = _go_strip_scalar(_strip_strings(rhs))
                taint_var, taint_src = ctx.flow(checked, assign_lineno)
                if taint_var and not _go_var_in_scope(
                        ctx, taint_var, assign_lineno):
                    taint_var = taint_src = None
                    continue
                if taint_var or taint_src:
                    taint_lineno = assign_lineno
                    break
        if (ctx.lang == "php" and taint_var
                and _PHP_SCALAR_ONLY_RE.fullmatch(
                    ctx.taint_asof(i).get(taint_var, ""))):
            # $uid = (int)$_GET['id'] carries a scalar, not a structure
            taint_var = taint_src = None
        if ctx.lang == "go" and taint_var:
            # n := strconv.Atoi(r.FormValue("n")) carries a scalar, not
            # a structure — same idea as the PHP check above. Only
            # suppress when every tainted variable in the checked text
            # is a scalar cast; a genuinely tainted one keeps the hit.
            tainted_here = ctx.taint_asof(taint_lineno)
            mentioned = [v for v in tainted_here if word_in(checked, v)]
            if mentioned and all(
                    _GO_SCALAR_ONLY_RE.fullmatch(tainted_here[v] or "")
                    for v in mentioned):
                taint_var = taint_src = None
        if taint_var or taint_src or where_hit:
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
    elif ctx.lang == "cs":
        cs_code = [_code_line(l, "cs") for l in ctx.lines]
        cs_text = "\n".join(cs_code)
        if not re.search(
                r"\b(?:System\.Xml|XmlDocument|XmlReader|"
                r"XmlReaderSettings|XDocument)\b", cs_text):
            return out
        xml_doc_vars = set(re.findall(
            r"\bXmlDocument\s+([A-Za-z_]\w*)\b", cs_text))
        for m in re.finditer(
                r"\b(?:var|[\w.]+)\s+([A-Za-z_]\w*)\s*=\s*new\s+"
                r"XmlDocument\b", cs_text):
            xml_doc_vars.add(m.group(1))
        hardened_docs = set(re.findall(
            r"\b([A-Za-z_]\w*)\s*\.\s*XmlResolver\s*=\s*null\b", cs_text))
        for m in re.finditer(
                r"\b([A-Za-z_]\w*)\s*=\s*new\s+XmlDocument\s*\{"
                r"[^}]*\bXmlResolver\s*=\s*null", cs_text, re.DOTALL):
            hardened_docs.add(m.group(1))
        parse_settings = set(re.findall(
            r"\b([A-Za-z_]\w*)\s*\.\s*DtdProcessing\s*=\s*"
            r"DtdProcessing\.Parse\b", cs_text))
        for m in re.finditer(
                r"\b([A-Za-z_]\w*)\s*=\s*new\s+XmlReaderSettings\s*\{"
                r"[^}]*\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b",
                cs_text, re.DOTALL):
            parse_settings.add(m.group(1))
        for m in re.finditer(
                r"\b([A-Za-z_]\w*)\s*\.\s*DtdProcessing\s*=\s*"
                r"DtdProcessing\.(?:Prohibit|Ignore)\b", cs_text):
            parse_settings.discard(m.group(1))
        has_unhardened_parse = (
            "DtdProcessing.Parse" in cs_text
            and "DtdProcessing.Prohibit" not in cs_text
            and "DtdProcessing.Ignore" not in cs_text)
        unsafe_readers = set()
        for i, code in enumerate(cs_code, 1):
            m_doc = re.search(
                r"\b([A-Za-z_]\w*)\s*\.\s*(LoadXml|Load)\s*\(", code)
            if m_doc:
                recv = m_doc.group(1)
                args = call_args(code[m_doc.start():],
                                 r"\.\s*(?:LoadXml|Load)", lang="cs")
                if recv in xml_doc_vars and recv not in hardened_docs \
                        and args is not None:
                    first = _first_arg(args).strip()
                    verbatim = (not _cs_interp_present(first)
                                and re.fullmatch(r'@"([^"]|"")*"', first))
                    static = verbatim or (
                        not _cs_interp_present(first)
                        and is_string_literal(first)
                        and is_single_string_literal(first))
                    if not static:
                        out.append(ctx.hit(
                            "XXE001", "high",
                            "XML load without XXE hardening", i,
                            "Loading untrusted XML without disabling "
                            "XmlResolver or DTD processing lets a crafted "
                            "document read local files or call internal URLs "
                            "(XXE / SSRF).",
                            "Set doc.XmlResolver = null on XmlDocument, or "
                            "use XmlReader with DtdProcessing.Prohibit."))
                        continue
            m_rdr = re.search(r"\bXmlReader\s*\.\s*Create\s*\(", code)
            if m_rdr:
                args = call_args(code[m_rdr.start():],
                                 r"\bXmlReader\s*\.\s*Create", lang="cs") or ""
                arg_parts = [p.strip() for p in _split_top_level_args(args)]
                uses_parse = (
                    "DtdProcessing.Parse" in args
                    or any(s in arg_parts for s in parse_settings)
                    or (has_unhardened_parse and len(arg_parts) >= 2))
                if uses_parse:
                    m_assign = re.search(
                        r"\b([A-Za-z_]\w*)\s*=\s*XmlReader\s*\.\s*Create\b",
                        code)
                    if m_assign:
                        unsafe_readers.add(m_assign.group(1))
                    out.append(ctx.hit(
                        "XXE001", "high",
                        "XML reader with DtdProcessing.Parse enabled", i,
                        "Enabling DtdProcessing.Parse on XmlReaderSettings "
                        "allows external entity expansion (XXE) and DTD "
                        "billion-laughs DoS on untrusted XML.",
                        "Keep the default DtdProcessing.Prohibit on "
                        "XmlReaderSettings and set XmlResolver = null."))
                    continue
            m_xd = re.search(
                r"\bXDocument\s*\.\s*(Load|Parse)\s*\(", code)
            if m_xd:
                args = call_args(code[m_xd.start():],
                                 r"\bXDocument\s*\.\s*(?:Load|Parse)",
                                 lang="cs") or ""
                arg_parts = [p.strip() for p in _split_top_level_args(args)]
                if any(r in arg_parts for r in unsafe_readers):
                    out.append(ctx.hit(
                        "XXE001", "high",
                        "XDocument load with DTD-enabled XmlReader", i,
                        "Passing an XmlReader with DtdProcessing.Parse to "
                        "XDocument allows external entity expansion (XXE).",
                        "Use DtdProcessing.Prohibit and XmlResolver = null "
                        "on XmlReaderSettings."))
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
    "cs": [r"\bResponse\.Redirect\s*\(",
           r"(?<![\w.])Redirect(?:Permanent)?\s*\("],
}


def rule_REDIR001(ctx):
    """Redirect target taken from user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang in ("rb", "cs"):
            line = _code_line(line, ctx.lang)  # a sink named in a comment is silent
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
                                    r"|%\s*\(|f['\"]|\.\s*\$|(?:\$@?|@\$)\"",
                                    args))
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
    r"beginPath|canonical|filepath\.Clean|HasPrefix\s*\()")


def _zip001_go(ctx):
    """Go (archive/zip, archive/tar): os.Create / os.OpenFile /
    os.WriteFile whose path is built from a zip/tar member name
    (f.Name, hdr.Name, or a variable assigned from one). A guarded
    extraction (filepath.Clean + destination-prefix check) stays
    silent — the file-level _ZIP_GUARD check covers it."""
    raw = "\n".join(ctx.lines)
    if "archive/zip" not in raw and "archive/tar" not in raw:
        return []
    blanked = _go_blank_multiline(raw)
    code = [_strip_strings(_code_line(line, "go"))
            for line in blanked.split("\n")]
    text = "\n".join(code)
    if _gated_search(_ZIP_GUARD, text):
        return []
    # Member loop variables: zip `for _, f := range zr.File`, tar
    # `hdr, err := tr.Next()`.
    members = set()
    for m in re.finditer(
            r"\bfor\s+(?:\w+\s*,\s*)?(\w+)\s*:?=\s*range\s+[\w.]+\.File\b",
            text):
        members.add(m.group(1))
    for m in re.finditer(
            r"\b(\w+)\s*,\s*\w+\s*:?=\s*\w+\.Next\s*\(", text):
        members.add(m.group(1))
    if not members:
        return []
    member_pat = re.compile(
        r"\b(?:" + "|".join(map(re.escape, sorted(members))) + r")\.Name\b")
    # Variables assigned from a member name, directly or via
    # filepath.Join (e.g. name := f.Name).
    tainted = set()
    for m in re.finditer(r"\b(\w+)\s*:?=\s*([^\n]*)", text):
        if m.group(1) != "_" and member_pat.search(m.group(2)):
            tainted.add(m.group(1))
    sink_pat = re.compile(r"\bos\.(?:Create|OpenFile|WriteFile)\s*\(")
    out = []
    for m in sink_pat.finditer(text):
        args = _jwt_go_call_args(text, m.end() - 1)
        if not args:
            continue
        first = args[0]
        if member_pat.search(first):
            hit = True
        elif tainted and re.search(
                r"\b(?:" + "|".join(map(re.escape, sorted(tainted)))
                + r")\b", first):
            hit = True
        else:
            hit = False
        if hit:
            line = text.count("\n", 0, m.start()) + 1
            out.append(ctx.hit(
                "ZIP001", "high",
                "Archive extraction without path validation (Zip Slip)",
                line,
                "os.Create/os.OpenFile/os.WriteFile writes a zip/tar "
                "member name verbatim — a crafted entry named "
                "'../../evil' escapes the destination folder "
                "(Zip Slip).",
                "Validate each member: resolve its absolute target "
                "path with filepath.Clean and require it to stay "
                "inside the destination directory (strings.HasPrefix "
                "check) before writing."))
    return out


def _rb_zip001_guarded(text):
    """True when the file carries a Ruby destination-containment
    guard: the resolved target path is verified to stay inside the
    destination (expand_path/realpath/cleanpath plus a start_with?
    check), or the entry name itself is rejected when it carries a
    traversal ('..')."""
    if re.search(r"include\?\s*\(?\s*['\"]\.\.", text):
        return True
    return "start_with?" in text and re.search(
        r"expand_path|realpath|cleanpath", text) is not None


def _zip001_rb(ctx):
    """Ruby (rubyzip): entry.extract / zip.extract inside a
    Zip::File.open block whose target path is built from the entry
    name without validation. A guarded extraction (resolved path
    verified to stay inside the destination) stays silent — the
    file-level Ruby guard check covers it."""
    code_lines = [_code_line(line, "rb") for line in ctx.lines]
    text = "\n".join(code_lines)
    if "Zip::File" not in text and not re.search(
            r"require\s+['\"]zip['\"]", text):
        return []
    # String-literal contents are inert: a sink named only inside
    # one ("entry.extract(...)") must not fire, while live #{...}
    # interpolation inside a string is code and is kept.
    stripped = [_rb_strip_literals(line) for line in code_lines]
    stext = "\n".join(stripped)
    # The guard check runs on code text (strings intact): a guard
    # names its literal ('..') inside a string, which stripping
    # would blank.
    if _rb_zip001_guarded(text):
        return []
    # Zip::File objects: block vars of Zip::File.open/new, or vars
    # assigned from one.
    zip_vars = set()
    for m in re.finditer(
            r"Zip::File\.(?:open|new)\b[^\n]*?"
            r"(?:do\s*\|\s*(\w+)\s*\||\{\s*\|\s*(\w+)\s*\|)",
            stext):
        zip_vars.add(m.group(1) or m.group(2))
    for m in re.finditer(
            r"\b(\w+)\s*=\s*Zip::File\.(?:open|new)\b", stext):
        zip_vars.add(m.group(1))
    if not zip_vars:
        return []
    zip_alt = "|".join(map(re.escape, sorted(zip_vars)))
    # Entry loop variables: block params of .each / .each_with_index
    # on a Zip::File object, on a collection pulled out of one
    # (.entries / .glob), or on Zip::File.open(...) directly; plus
    # entries pulled out of one directly (find_entry / .first).
    collections = set()
    entry_vars = set()
    for m in re.finditer(
            r"\b(\w+)\s*=(?![=>~])\s*([^\n;]*)", stext):
        rhs = m.group(2).strip()
        if re.match(r"(?:" + zip_alt + r")\.(?:entries|glob)\b", rhs):  # loophalt: skip=REDOS002
            if re.search(r"\.(?:first|find|detect)\b", rhs):
                entry_vars.add(m.group(1))
            else:
                collections.add(m.group(1))
        elif re.match(
                r"(?:" + zip_alt + r")\.(?:find_entry|get_entry)\b",
                rhs):
            entry_vars.add(m.group(1))
    for m in re.finditer(
            r"([\w.]+(?:\([^)]*\))?)\s*\.\s*(?:each|each_with_index)\s*"
            r"(?:do\s*\|\s*([^|]+?)\s*\||\{\s*\|\s*([^|]+?)\s*\|)",
            stext):
        recv = m.group(1)
        root = re.split(r"[.(]", recv, 1)[0]
        if root in zip_vars or root in collections \
                or "Zip::File" in recv:
            params = m.group(2) or m.group(3)
            entry_vars.add(params.split(",")[0].strip())
    if not entry_vars:
        return []
    entry_alt = "|".join(map(re.escape, sorted(entry_vars)))
    name_pat = re.compile(
        r"\b(?:" + entry_alt + r")\.name\b")
    # Variables assigned from an entry name, directly or through a
    # variable already built from one (e.g. name = entry.name;
    # target = File.join(dest, name)).
    tainted = set()
    assign_pat = re.compile(
        r"(?<![=!<>])\b(\w+)\s*=(?![=>~])\s*([^\n;]*)")
    for _ in range(3):
        grew = False
        for m in assign_pat.finditer(stext):
            name, rhs = m.group(1), m.group(2)
            if name in tainted:
                continue
            if name_pat.search(rhs) or (tainted and re.search(
                    r"\b(?:" + "|".join(map(re.escape, sorted(tainted)))
                    + r")\b", rhs)):
                tainted.add(name)
                grew = True
        if not grew:
            break
    var_pat = None
    if tainted:
        var_pat = re.compile(
            r"\b(?:" + "|".join(map(re.escape, sorted(tainted))) + r")\b")

    def _uses_entry_name(args):
        return bool(name_pat.search(args)
                    or (var_pat and var_pat.search(args)))

    why = ("entry.extract() writes the archive member name verbatim "
           "— a crafted entry named '../../evil' escapes the "
           "destination folder (Zip Slip).")
    fix = ("Validate each entry: resolve its absolute target path "
           "and require it to stay inside the destination directory "
           "(File.expand_path + start_with? check) before extracting.")
    out = []
    entry_pat = (r"(?<![\w.@$])(?:" + entry_alt
                 + r")\s*\.\s*extract")
    zip_pat = (r"(?<![\w.@$])(?:" + zip_alt
               + r")\s*\.\s*extract")
    bare_pat = re.compile(
        entry_pat + r"(?:\s*(?:;|if\b|unless\b|$))")
    for i, _line in enumerate(stripped, 1):
        for _m, args in _rb_call_args(ctx, i, entry_pat, stripped):
            args = args.strip()
            if not args or args.startswith(("do", "{")):
                # Bare entry.extract: the destination defaults to
                # the entry name.
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i, why, fix))
            elif _uses_entry_name(args):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i, why, fix))
        if bare_pat.search(stripped[i - 1]):
            out.append(ctx.hit(
                "ZIP001", "high",
                "Archive extraction without path validation (Zip Slip)",
                i, why, fix))
        for _m, args in _rb_call_args(ctx, i, zip_pat, stripped):
            if _uses_entry_name(args.strip()):
                out.append(ctx.hit(
                    "ZIP001", "high",
                    "Archive extraction without path validation (Zip Slip)",
                    i, why, fix))
    return out


def rule_ZIP001(ctx):
    """Archive extraction without validating member paths."""
    text = "\n".join(ctx.lines)
    guarded = _gated_search(_ZIP_GUARD, text) is not None
    out = []
    if ctx.lang == "go":
        return _zip001_go(ctx)
    if ctx.lang == "rb":
        return _zip001_rb(ctx)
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

# App-config heuristics (HDR001/CSRF001) assess a whole served
# application, so they only run on files that look like an app
# entrypoint: the app is actually started (.listen() / app.run()), or
# the file carries a conventional entrypoint name (app/server/index/
# main/wsgi). A bare Express/Flask snippet or routes file that only
# creates the app and defines routes is not a served app — firing on
# it is noise (issue #265: the same findings fired identically on
# vulnerable and clean Express samples in the benchmark corpus).
_ENTRYPOINT_STEMS = {"app", "server", "index", "main", "wsgi",
                     "application", "run"}


def _is_app_entrypoint(ctx, start_pat):
    """True when the file looks like a served app entrypoint."""
    text = "\n".join(ctx.lines)
    if _gated_search(start_pat, text):
        return True
    stem = os.path.splitext(os.path.basename(ctx.path or ""))[0].lower()
    return stem in _ENTRYPOINT_STEMS


_CSRF_MARKERS = re.compile(
    r"(?i)(csurf|csrf|xsrf|flask_wtf|validate_on_submit|FlaskForm|"
    r"csrf_exempt_check|authenticity_token|SameSiteStrictMode|"
    r"SameSite\s*=\s*Strict)")


def _go_state_changing_registration(code):
    """True when a comment-stripped Go line registers a handler that can
    accept a state-changing request.

    Counts gin/chi method registrations (.POST/.Post/…), chi
    .Method("POST", …), and bare registrations with no method
    restriction (http.HandleFunc, mux .HandleFunc/.Handle) — a bare
    registration accepts POST as well as GET. A registration that is
    explicitly restricted to a safe method stays silent: a Go 1.22
    method pattern ("GET /ok") or a mux .Methods("GET") chain.
    """
    if re.search(r"\.(POST|PUT|PATCH|DELETE|Post|Put|Patch|Delete)\s*\(",
                 code):
        return True
    m = re.search(
        r"\.Method(?:Func)?\s*\(\s*\"(POST|PUT|PATCH|DELETE|GET|HEAD|"
        r"OPTIONS)\"", code)
    if m:
        return m.group(1) in ("POST", "PUT", "PATCH", "DELETE")
    if not re.search(r"\.(?:HandleFunc|Handle)\s*\(", code):
        return False
    m = re.search(r"\.Methods\s*\(([^)]*)\)", code)
    if m:
        return bool(re.search(r"\"(?:POST|PUT|PATCH|DELETE)\"", m.group(1)))
    m = re.search(
        r"\.(?:HandleFunc|Handle)\s*\(\s*\"(GET|POST|PUT|PATCH|DELETE|"
        r"HEAD|OPTIONS)\b", code)
    if m:
        return m.group(1) in ("POST", "PUT", "PATCH", "DELETE")
    return True


def rule_CSRF001(ctx):
    """State-changing routes with no CSRF defence anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _gated_search(_CSRF_MARKERS, text):
        return []
    out = []
    if ctx.lang == "js":
        if not _gated_search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        if not _is_app_entrypoint(ctx, r"\.\s*listen\s*\("):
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
                    "ride a logged-in victim's session. (Heuristic; "
                    "only reported for app entrypoints.)",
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
        if not _is_app_entrypoint(ctx, r"(?<!subprocess)\.\s*run\s*\("):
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
                    "(Heuristic; only reported for app entrypoints.)",
                    "Enable Flask-WTF's CSRFProtect(app) or validate a "
                    "per-session CSRF token on every mutating route."))
                break
    elif ctx.lang == "go":
        if not _is_app_entrypoint(
                ctx, r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|"
                r"http\.Server\s*\{"):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if _go_state_changing_registration(_code_line(line, "go")):
                out.append(ctx.hit(
                    "CSRF001", "medium",
                    "State-changing routes, no CSRF protection (Go)",
                    i,
                    "This Go service registers state-changing handlers "
                    "(POST/PUT/DELETE routes, or handlers with no "
                    "method restriction) but no CSRF defence "
                    "(gorilla/csrf, a CSRF token check, or "
                    "SameSite=Strict session cookies) appears anywhere "
                    "in the file — a malicious page can ride a "
                    "logged-in victim's session. net/http has no "
                    "built-in CSRF defence. (Heuristic; only reported "
                    "for app entrypoints.)",
                    "Add CSRF token middleware (e.g. gorilla/csrf's "
                    "csrf.Protect) for cookie-authenticated routes, or "
                    "use SameSite=Lax/Strict cookies plus origin "
                    "checks."))
                break
    elif ctx.lang == "php":
        # First $_POST use is the handler line; fall back to the
        # REQUEST_METHOD POST check when the file never touches $_POST.
        target = None
        method_line = None
        for i, line in enumerate(ctx.lines, 1):
            if target is None and re.search(r"\$_POST\b", line):
                target = i
            if method_line is None and re.search(
                    r"REQUEST_METHOD", line) and re.search(
                        r"['\"]POST['\"]", line):
                method_line = i
            if target is not None and method_line is not None:
                break
        if target is None:
            target = method_line
        if target is not None:
            out.append(ctx.hit(
                "CSRF001", "medium",
                "State-changing POST handling, no CSRF protection (PHP)",
                target,
                "This PHP file handles POST data but no CSRF token "
                "check (csrf_token, hash_equals with a session token, "
                "VerifyCsrfToken, @csrf, …) appears anywhere in the "
                "file — a malicious page can ride a logged-in "
                "victim's session. (Heuristic.)",
                "Validate a per-session CSRF token (e.g. "
                "hash_equals($_SESSION['csrf_token'], "
                "$_POST['csrf_token'])) on every state-changing "
                "request."))
    return out


# ---------------------------------------------------------------------------
# CSRF002 — Rails CSRF protection disabled
# ---------------------------------------------------------------------------

# Rails ships CSRF protection on by default (protect_from_forgery), and
# apps lose it only by an explicit opt-out in a controller (issue #309):
# skipping authenticity-token verification, or asking for a null
# session. The null-session opt-out is legitimate for API-only
# controllers, so it only fires in a controller that renders HTML.
_CSRF002_SKIP_TOKEN = re.compile(
    r"skip_before_action\s+[^#\n]*:verify_authenticity_token\b")
_CSRF002_SKIP_FORGERY = re.compile(r"\bskip_forgery_protection\b")
_CSRF002_NULL_SESSION = re.compile(
    r"protect_from_forgery\b[^#\n]*\bwith\s*(?::|=>)\s*:null_session\b")
# A controller renders HTML when its class body renders a template
# (`render :new`, `render "users/show"`, `render html:` / `inline:` …)
# or a form helper — `render json:` / `render plain:` / `head …` are
# API responses, not HTML.
_CSRF002_HTML_RENDER = re.compile(
    r"\brender\s+(?:\(\s*)?(?::\w+|['\"][^'\"]+['\"]|html\s*:|inline\s*:|"
    r"template\s*:|file\s*:|action\s*:|partial\s*:|layout\s*:)|"
    r"\brender\s*(?:$|\))|"
    r"\bform_(?:with|for|tag)\b")
_CSRF002_WHY = ("Rails protects every form POST with an authenticity "
                "token by default — skipping that check (or answering "
                "with a null session in a controller that renders HTML "
                "forms) lets a malicious page ride a logged-in victim's "
                "session for any state-changing action.")
_CSRF002_FIX = ("Restore the default: remove the skip / "
                "skip_forgery_protection call, or switch the controller "
                "back to `protect_from_forgery with: :exception`. Keep "
                "`:null_session` only for API-only controllers that "
                "never render HTML forms.")


def _rb_class_body(lines, lineno):
    """0-based (start, end) slice of the `class` body enclosing a 1-based
    line number, or the whole file when the line sits outside any class.

    The body ends at the first `end` at the same indentation as the
    `class` line — standard Ruby layout, and the shape every Rails
    controller file uses.
    """
    start = None
    indent = None
    for i in range(lineno - 1, -1, -1):
        code = _code_line(lines[i], "rb")
        if re.match(r"\s*class\s+[\w:]+", code):
            start = i
            indent = len(code) - len(code.lstrip())
            break
    if start is None:
        return 0, len(lines)
    for j in range(start + 1, len(lines)):
        code = _code_line(lines[j], "rb")
        m = re.match(r"(\s*)end\b", code)
        if m and len(m.group(1)) == indent:
            return start + 1, j
    return start + 1, len(lines)


def rule_CSRF002(ctx):
    """Rails controller with CSRF protection explicitly disabled (Ruby)."""
    if ctx.lang != "rb":
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        if _CSRF002_SKIP_TOKEN.search(code):
            out.append(ctx.hit(
                "CSRF002", "medium",
                "Rails CSRF protection disabled "
                "(skip_before_action :verify_authenticity_token)", i,
                _CSRF002_WHY, _CSRF002_FIX))
            continue
        if _CSRF002_SKIP_FORGERY.search(code):
            out.append(ctx.hit(
                "CSRF002", "medium",
                "Rails CSRF protection disabled "
                "(skip_forgery_protection)", i,
                _CSRF002_WHY, _CSRF002_FIX))
            continue
        if _CSRF002_NULL_SESSION.search(code):
            # :null_session is the legitimate posture for an API-only
            # controller — only flag it when this controller renders
            # HTML forms (issue #309).
            lo, hi = _rb_class_body(ctx.lines, i)
            body = "\n".join(
                _code_line(l, "rb") for l in ctx.lines[lo:hi])
            if _CSRF002_HTML_RENDER.search(body):
                out.append(ctx.hit(
                    "CSRF002", "medium",
                    "Rails CSRF protection disabled "
                    "(protect_from_forgery with: :null_session)", i,
                    _CSRF002_WHY, _CSRF002_FIX))
    return out


# ---------------------------------------------------------------------------
# UPL — file upload without type validation
# ---------------------------------------------------------------------------

_UPL_MARKERS = re.compile(
    r"(?i)(allowed_file|ALLOWED_EXTENSIONS|fileFilter|mimetype|"
    r"content_type|ContentType|Path\.GetExtension\s*\(|"
    r"magic|finfo|getimagesize|pathinfo\s*\([^)]*PATHINFO_EXTENSION"
    r"|extension\s+in|allowedExtensions|DetectContentType|mime\.|Marcel|File\.extname)")


def rule_UPL001(ctx):
    """Uploads accepted/saved with no file-type validation in the file."""
    text = "\n".join(ctx.lines)
    if _gated_search(_UPL_MARKERS, text):
        return []
    out = []
    if ctx.lang == "js":
        for i, line in enumerate(ctx.lines, 1):
            if _gated_search(r"\bmulter\s*\(", line) \
                    or _gated_search(r"\.single\s*\(|\.array\s*\(", line):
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
    elif ctx.lang == "rb":
        # Uploads arrive as params[:file] (or another file-ish key) and
        # are saved with File.binwrite / File.open("w") / File.write, or
        # attached via ActiveStorage. Locals assigned from an upload
        # param count too, so the save can happen on a later line.
        # Comment-stripped lines: a commented-out upload stays silent.
        if ctx._rb_code_lines is None:
            ctx._rb_code_lines = [_code_line(l, "rb") for l in ctx.lines]
        code_lines = ctx._rb_code_lines
        upload_key = (r"(?:file|avatar|upload|document|attachment|"
                      r"image|photo)")
        upload_src = re.compile(
            r"(?:params|request\.params)\s*\[\s*(?::" + upload_key +
            r"|['\"]" + upload_key + r"['\"])\s*\]")
        upload_vars = set()
        for line in code_lines:
            m = re.search(r"(\w+)\s*=\s*" + upload_src.pattern, line)
            if m:
                upload_vars.add(m.group(1))
        sink = re.compile(
            r"(?<![A-Za-z0-9_.:])File\.binwrite\s*\(|"
            r"(?<![A-Za-z0-9_.:])File\.open\s*\([^)]*[\"'][wa]b?[\"']|"
            r"(?<![A-Za-z0-9_.:])File\.write\s*\(|"
            r"(?<![A-Za-z0-9_.:])IO\.(?:bin)?write\s*\(|"
            r"(?<![A-Za-z0-9_.:])FileUtils\.(?:cp|mv)\s*\(")
        for i, line in enumerate(code_lines, 1):
            has_upload = (upload_src.search(line) is not None
                          or any(re.search(r"\b" + re.escape(v) + r"\b",
                                          line)
                                 for v in upload_vars))
            if has_upload and (sink.search(line)
                               or re.search(r"\.\s*attach\s*\(", line)):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload saved without type validation", i,
                    "params[:file] is saved with no extension/MIME "
                    "allowlist anywhere in the file — a visitor can "
                    "upload a script or malicious payload.",
                    "Validate the extension against an allowlist and "
                    "check content_type (or sniff it with "
                    "Marcel::MimeType), cap size, and save with a "
                    "generated name outside the web root."))
                break
    elif ctx.lang == "cs":
        code_lines = [_code_line(l, "cs") for l in ctx.lines]
        cs_text = "\n".join(code_lines)
        if not re.search(
                r"\bIFormFile\b|(?:HttpContext\.)?Request\.Form\.Files\b",
                cs_text):
            return out
        sink = re.compile(
            r"\bFile\.Create\s*\(|\.(?:CopyTo|CopyToAsync)\s*\("
            r"|\bnew\s+FileStream\s*\(")
        for i, line in enumerate(code_lines, 1):
            if sink.search(line):
                out.append(ctx.hit(
                    "UPL001", "high",
                    "File upload (IFormFile) without type validation", i,
                    "IFormFile / Request.Form.Files upload is saved with no "
                    "extension allowlist or content-type validation anywhere "
                    "in the file — attackers can upload executable files.",
                    "Check Path.GetExtension against an allowlist and sniff "
                    "content type, store uploads outside the served tree, "
                    "and randomise stored names."))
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
    "rb": re.compile(r"Regexp\s*\.\s*(?:new|compile)\s*\(|%r\s*[\{\(\[]|"
                     r"(?:=~|!~|===?|\bwhen\b|\breturn\b|[=(:,;{]|\.\s*"
                     r"(?:match\??|gsub!?|sub!?|scan|split)\b)\s*\(?\s*/"),
    "rs": re.compile(r"(?:Regex|RegexBuilder)::new\s*\("),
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


def _rb_regex_candidates(line):
    """Pattern text of the Ruby regex literals on a line: /.../ in a
    position where a regex can start (mirroring the prefix test in
    _rb_mask_regex_literals), plus the %r{...} / %r(...) / %r[...]
    and %r<delim> forms. Regexp.new("...") arguments are already
    covered by _string_literals."""
    cands = []
    pairs = {"{": "}", "(": ")", "[": "]", "<": ">"}
    for m in re.finditer(r"%r\s*(\S)", line):
        open_ch = m.group(1)
        start = m.end()
        if open_ch in pairs:
            close_ch = pairs[open_ch]
            depth = 1
            j = start
            while j < len(line) and depth:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == open_ch:
                    depth += 1
                elif line[j] == close_ch:
                    depth -= 1
                j += 1
            if not depth:
                cands.append(line[start:j - 1])
        elif not open_ch.isalnum():
            j = start
            while j < len(line):
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == open_ch:
                    cands.append(line[start:j])
                    break
                j += 1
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
            i += 1
            continue
        if ch in "\"'`":
            in_str = ch
            i += 1
            continue
        if ch != "/":
            i += 1
            continue
        prefix = line[:i].rstrip()
        can_start = (
            not prefix
            or re.search(r"(?:=~|!~|=>|[=(:,;!&|?{\[])\s*$", prefix)
            or re.search(r"\b(?:if|unless|while|until|when|return|yield|"
                         r"then|not|and|or)\s*$", prefix)
            or re.search(r"(?:^|\s)(?:match\??|gsub!?|sub!?|scan|split)"
                         r"\s*$", prefix))
        if not can_start:
            i += 1
            continue
        j = i + 1
        in_class = False
        while j < len(line):
            c = line[j]
            if c == "\\":
                j += 2
                continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                break
            j += 1
        if j < len(line):
            cands.append(line[i + 1:j])
            i = j + 1
        else:
            i += 1
    return cands


def rule_REDOS001(ctx):
    """Regex with nested quantifiers (ReDoS)."""
    out = []
    pat = _REDOS_CONTEXT[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "rb":
            line = _rb_code_line(line)
        if not pat.search(line):
            continue
        candidates = _string_literals(line)
        m = re.search(r"=+\s*/(.+?)/[gimsuy]*", line)
        if m:
            candidates.append(m.group(1))
        if ctx.lang == "rb":
            candidates.extend(_rb_regex_candidates(line))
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
    """new RegExp() constructed from user input (JS/TS); re.compile() etc. (Python); regexp.Compile/MustCompile (Go); preg_*() (PHP); Regexp.new/compile (Ruby)."""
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
    if ctx.lang == "go":
        # regexp.Compile / regexp.MustCompile built from user input
        # (issue #299): mirror the Python branch — a literal pattern is
        # clean, and regexp.QuoteMeta() is the safe idiom (the Go
        # analogue of re.escape()).
        for i, line in enumerate(ctx.lines, 1):
            m = re.search(r"\bregexp\.(Compile|MustCompile)\s*\(", line)
            if not m:
                continue
            args = call_args(line, r"regexp\." + m.group(1))
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            if is_single_string_literal(f):
                continue
            if re.search(r"\bregexp\.QuoteMeta\s*\(", f):
                continue  # QuoteMeta-wrapped: the safe idiom
            taint_var, taint_src = ctx.flow(f)
            dynamic = (
                taint_var is not None or taint_src is not None
                or re.search(r"\+\s*['\"`]|['\"`]\s*\+|fmt\.Sprintf\s*\(",
                             f) is not None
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
                "regexp.QuoteMeta() before passing it to regexp.Compile() / "
                "regexp.MustCompile().",
                taint=_taint_note(taint_var, taint_src,
                                 f"regexp.{m.group(1)}()")))
        return out
    if ctx.lang == "php":
        # preg_match / preg_replace / preg_split / preg_grep with a
        # user-built pattern (issue #301): mirror the Python branch —
        # a literal pattern is clean, and preg_quote() is the safe
        # idiom (the PHP analogue of re.escape()).
        for i, line in enumerate(ctx.lines, 1):
            m = re.search(r"\bpreg_(match|replace|split|grep)\s*\(", line)
            if not m:
                continue
            args = call_args(line, r"preg_" + m.group(1))
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            if re.search(r"\bpreg_quote\s*\(", f):
                continue  # preg_quote-wrapped: the safe idiom
            # PHP double-quoted strings interpolate $vars, so a
            # "...$user..." literal is dynamic even though the literal
            # checks say otherwise (same idiom as rule_XPATH001).
            php_interp = (f.startswith('"')
                          and re.search(r"\$[A-Za-z_{]", f) is not None)
            if not php_interp and is_single_string_literal(f):
                continue
            taint_var, taint_src = ctx.flow(f)
            dynamic = (
                taint_var is not None or taint_src is not None
                or php_interp
                or _PHP_CONCAT_RE.search(f) is not None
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
                "preg_quote() before passing it to preg_match() / "
                "preg_replace() and friends.",
                taint=_taint_note(taint_var, taint_src,
                                 f"preg_{m.group(1)}()")))
        return out
    if ctx.lang == "rb":
        # Regexp.new / Regexp.compile built from user input (issue
        # #294): mirror the Go/PHP branches — a literal pattern is
        # clean, and Regexp.escape() is the safe idiom (the Ruby
        # analogue of re.escape()).
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "rb")
            m = re.search(r"\bRegexp\.(new|compile)\s*\(", code)
            if not m:
                continue
            args = call_args(code, r"Regexp\." + m.group(1))
            if args is None:
                continue
            first = _first_arg(args)
            if first is None:
                continue
            f = first.strip()
            if not f:
                continue
            if re.search(r"\bRegexp\.escape\s*\(", f):
                continue  # Regexp.escape-wrapped: the safe idiom
            # Ruby double-quoted strings interpolate #{...}, so a
            # "...#{user}..." literal is dynamic even though the
            # literal checks say otherwise (same idiom as
            # rule_XPATH001).
            rb_interp = _rb_interp_present(f)
            if not rb_interp and is_single_string_literal(f):
                continue
            if rb_interp:
                taint_var, taint_src = _rb_interp_flow(ctx, f, i)
            else:
                taint_var, taint_src = ctx.flow(f)
            dynamic = (
                taint_var is not None or taint_src is not None
                or rb_interp
                or re.search(r"\+\s*['\"`]|['\"`]\s*\+", f) is not None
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
                "Regexp.escape() before passing it to Regexp.new() / "
                "Regexp.compile().",
                taint=_taint_note(taint_var, taint_src,
                                 f"Regexp.{m.group(1)}()")))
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
    # Rust (jsonwebtoken): Validation with expiry/nbf/aud checks disabled,
    # required_spec_claims cleared, or signature validation disabled.
    rs_validation_off_pat = re.compile(
        r"\b(?:validate_exp|validate_nbf|validate_aud)\s*(?:=|:)\s*false\b"
        r"|\.required_spec_claims\s*(?:\.\s*clear\s*\("
        r"|=\s*(?:HashSet::new|Default::default)\s*\()"
        r"|\.set_required_spec_claims\s*(?:::<[^>]*>)?\s*\(\s*&\s*\[\s*\]"
        r"|\.insecure_disable_signature_validation\s*\("
        r"|\bdangerous_insecure_decode(?:_with_validation)?\s*(?:::<[^>]*>)?\s*\(")
    cs_validation_off_pat = re.compile(
        r"\bValidateIssuerSigningKey\s*=\s*(?i:false)\b"
        r"|\bValidAlgorithms\s*=\s*(?:new\s*(?:[\w.<>]+\s*)?\[\s*\]\s*\{[^;\n]*"
        r"|new\s+List<\s*string\s*>\s*\{[^;\n]*|\[)"
        r"[^\n;]*(?:\bSecurityAlgorithms\.None\b|(?i:['\"]none['\"]))"
        r"|\bSignatureValidator\s*=\s*[^;\n]*=>\s*new\s+JwtSecurityToken\b"
        r"|\bnew\s+SymmetricSecurityKey\s*\([^\n;]*['\"]"
        r"(?i:secret|changeme|password|123456|key)['\"]")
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
    in_cs_valid_algs = False
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, ctx.lang) if ctx.lang in ("rs", "cs") else line
        cs_hit = False
        if ctx.lang == "cs":
            cs_hit = bool(cs_validation_off_pat.search(code))
            if not cs_hit and in_cs_valid_algs:
                cs_hit = bool(
                    re.search(r"\bSecurityAlgorithms\.None\b|(?i:['\"]none['\"])",
                              code))
            if re.search(r"\bValidAlgorithms\s*=", code):
                in_cs_valid_algs = ";" not in code.split("ValidAlgorithms", 1)[1]
            elif in_cs_valid_algs and (";" in code or "}" in code or "]" in code):
                in_cs_valid_algs = False
        if none_pat.search(code) or weak_pat.search(code) \
                or verify_off.search(code) \
                or (ctx.lang == "go" and (
                    go_none_pat.search(code)
                    or go_no_validation_pat.search(code))) \
                or (ctx.lang == "rs" and rs_validation_off_pat.search(code)) \
                or cs_hit:
            fix = (
                "Keep ValidateIssuerSigningKey = true on "
                "TokenValidationParameters, pin ValidAlgorithms to e.g. "
                "SecurityAlgorithms.HmacSha256 (never SecurityAlgorithms.None), "
                "and load a strong signing key from configuration / a KMS."
                if ctx.lang == "cs" else
                "Pin algorithms to ['HS256'] (or your RS256), remove "
                "'none', keep verification on, and use a long random "
                "secret from the environment / a KMS."
            )
            out.append(ctx.hit(
                "JWT002", "high",
                "JWT 'none' algorithm or weak secret accepted", i,
                "Allowing the 'none' algorithm, disabling signature "
                "verification, or signing with a guessable secret "
                "('secret', 'changeme') lets anyone forge tokens for any "
                "user — full authentication bypass.",
                fix))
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
        "rb": [r"ssl_version\s*[:=]\s*:?(?:TLSv1_1|TLSv1|SSLv3|SSLv23)\b",
               r"ssl_version\s*[:=]\s*['\"](?:TLSv1_1|TLSv1|SSLv3|SSLv23)['\"]"],
        # C# (issue #701): SslProtocols.Tls is TLS 1.0; Tls10/Tls11 are
        # the explicit old versions. The trailing \b keeps Tls12/Tls13
        # silent (a digit is a word char, so no boundary follows Tls).
        "cs": [r"SslProtocols\.Tls(?:10|11)?\b",
               r"SecurityProtocolType\.Tls(?:11)?\b"],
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
        # .NET: CipherMode.ECB is explicit; `new byte[n]` as an IV is an
        # all-zero IV, which defeats CBC the same way a hardcoded one does.
        # AES-GCM (AesGcm) and CBC with a random IV match none of these.
        "cs": [r"CipherMode\.ECB\b",
               r"(?i)\.IV\s*=\s*new\s+byte\s*\[\s*\d*\s*\]",
               r"(?i)\.IV\s*=\s*new\s+byte\s*\[\s*\]\s*\{"],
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
    # Ruby: Rails.logger / bare logger calls (parens optional in Ruby),
    # STDOUT puts, and plain puts (Kernel#puts writes to $stdout).
    "rb": re.compile(r"\bRails\.logger\.(info|debug|warn|error|fatal)\b|"
                     r"(?<![\w.])logger\.(info|debug|warn|error|fatal)\b|"
                     r"\b(?:STDOUT|\$stdout)\.puts\b|"
                     r"(?<![\w.])puts\b"),
    # C#: ILogger extension methods on any receiver (_logger, logger,
    # this.Logger, ...) plus the static Serilog Log.* shape.
    "cs": re.compile(
        r"\.(LogTrace|LogDebug|LogInformation|LogWarning|LogError"
        r"|LogCritical)\s*\(|"
        r"\bLog\.(Verbose|Debug|Information|Warning|Error|Fatal)\s*\("),
}
_LOG_SENSITIVE = re.compile(
    r"(?i)(?<![\w])(password|passwd|pwd|token|secret|api[_-]?key|"
    r"apikey|authorization|credential|private[_-]?key)(?![\w])")  # loophalt: skip=SEC005


# Complete and unterminated string literals, for _strip_strings.
# `\\[\s\S]` lets an escape swallow any character (including a
# newline, as in a Go line continuation); `[^"\\]` matches newlines
# too, so a literal spanning lines is one match, like the old
# character walk. The unterminated arm ends at \Z (end of text) with
# an optional trailing backslash, which the old walk skipped past.
_STRIP_STR_RE = re.compile(
    r"""(?P<complete>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`)|(?P<unterminated>"(?:\\[\s\S]|[^"\\])*(?:\\)?\Z|'(?:\\[\s\S]|[^'\\])*(?:\\)?\Z|`(?:\\[\s\S]|[^`\\])*(?:\\)?\Z)""")


def _strip_strings(line):
    """Line with quoted-literal contents removed (code left behind).

    One regex pass instead of a per-character walk (issue #141: a
    minified line costs O(length) either way, but the regex runs in C
    with one Python call per literal instead of one per character).
    A complete literal keeps only its quotes; an unterminated one
    keeps only its opening quote and drops the rest of the text.
    """
    def repl(m):
        quote = m.group(0)[0]
        return quote * 2 if m.group("complete") is not None else quote

    return _STRIP_STR_RE.sub(repl, line)


def _interpolated(line):
    """Names interpolated into template/f-strings on the line."""
    names = re.findall(r"\$\{\s*([A-Za-z_$][\w$.]*)", line)
    names += re.findall(r"\{\s*([A-Za-z_][\w.]*)\s*\}", line)
    # Ruby #{...} interpolation: capture the expression head so a
    # sensitive name inside it (params[:password], token) is visible
    # even though _strip_strings blanks the string literal. The
    # shorthand #@var / #$var forms interpolate a single name.
    names += re.findall(r"#\{\s*([A-Za-z_][\w.\[\]:]*)", line)
    names += re.findall(r"#[@$]([A-Za-z_]\w*)", line)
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


_LOG002_WHY = ("A newline (or carriage return) inside user input written "
               "verbatim into a log line lets an attacker forge fake log "
               "entries — classic log injection (CWE-117). Forged lines "
               "can hide real attacks, frame other users, or corrupt "
               "log-based alerting.")
_LOG002_FIX = ("Strip CR/LF from user input before logging it (e.g. "
               "value.replace('\\n', '')), or pass it as a structured "
               "field (logger.info('login', extra={'user': value})) "
               "instead of concatenating it into the message.")

# Calls that make a value safe to log: the newline is gone (a
# newline-stripping replace/gsub, a newline-pattern re.sub /
# preg_replace) or the value is encoded so a newline cannot reach
# the log line (quoting, JSON encoding, repr, HTML escaping).
_LOG002_WRAP_SANITIZERS = (
    r"(?:urllib\.parse\.)?quote", r"json\.dumps", r"repr",
    r"html\.escape", r"escape", r"encodeURIComponent", r"encodeURI",
    r"QueryEscape", r"strconv\.Quote", r"CGI\.escape",
    r"encode_www_form_component",
    r"(?:Uri|HttpUtility|WebUtility)\.(?:EscapeDataString|UrlEncode|HtmlEncode)",
)

# Function-name pattern for _iter_call_args, per language (the sink
# regexes already carry the trailing paren, which _iter_call_args
# adds itself). The alternation is grouped: an ungrouped `a|b` would
# take the appended `\s*\(` on the last branch only, and the call
# arguments would start at the `(` and swallow the rest of the file.
# Ruby uses _rb_call_args with the sink regex, which also covers
# paren-less `puts "..."` calls.
_LOG002_CALL = {
    "py": r"(?:\bprint|\blogging\.\w+|\blogger\.\w+)",
    "js": r"(?:console\.(?:log|info|debug|warn|error)|\blogger\.\w+)",
    "go": r"(?:\blog\.(?:Print|Printf|Println|Fatal|Fatalf)|"
          r"\bfmt\.(?:Print|Printf|Println))",
    "php": r"(?:\berror_log|\bvar_dump|\bprint_r)",
    "rb": r"(?:\bRails\.logger\.(?:info|debug|warn|error|fatal)\b|"
          r"(?<![\w.])logger\.(?:info|debug|warn|error|fatal)\b|"
          r"\b(?:STDOUT|\$stdout)\.puts\b|(?<![\w.])puts\b)",
    # C# (issue #703): same ILogger / Serilog shapes as _LOG_SINKS.
    "cs": r"(?:\.(?:LogTrace|LogDebug|LogInformation|LogWarning"
          r"|LogError|LogCritical)"
          r"|\bLog\.(?:Verbose|Debug|Information|Warning|Error|Fatal))",
}


def _log002_name_pat(name):
    """Regex matching `name` as a value reference (issue #572).

    `name` is a variable or a source expression, regex-escaped by the
    caller. The lookbehind keeps `myusername` and `obj.username` from
    matching `username`; `$`-prefixed PHP names skip the `.` in it
    (`. $var` is the concatenation operator there, not a property).
    """
    if name.startswith("$"):
        return r"(?<![\w])" + re.escape(name) + r"(?![\w])"
    return r"(?<![\w$.@])" + re.escape(name) + r"(?![\w])"


def _log002_sanitised_text(text, name):
    """True when `name` is sanitised inside `text`: a newline-stripping
    replace/gsub on it, a newline-pattern re.sub/preg_replace with it
    as the subject, or a quoting/encoding call wrapping it."""
    pat = _log002_name_pat(name)
    if re.search(pat + r"\s*\.\s*(?:replace|Replace|gsub)\s*\([^)]*\\[nr]",
                 text):
        return True
    if re.search(r"(?:re\.sub|preg_replace)\s*\([^)]*\\[nr][^)]*"
                 + pat, text):
        return True
    wrap = "|".join(_LOG002_WRAP_SANITIZERS)
    return re.search(r"(?:%s)\s*\([^)]*%s" % (wrap, pat), text) \
        is not None


def _log002_sanitised(ctx, var, lineno):
    """True when `var` was sanitised on a line before `lineno` and not
    re-tainted since (issue #572): a newline-stripping reassignment,
    or an allowlist/validation guard naming the variable. The walk is
    in file order, so a later assignment from a tainted source clears
    an earlier sanitisation. A reassignment counts as sanitising
    only when every tainted input of its right-hand side is
    sanitised inside that right-hand side (clean =
    username.replace("\\n", "") sanitises username, not clean)."""
    pat = _log002_name_pat(var)
    sanitised = False
    assign = re.compile(pat + r"\s*(?::=|=(?!=))")
    guard = re.compile(
        r"(?:in_array|array_key_exists)\s*\([^)]*" + pat
        + r"|\.(?:includes|include\?|contains|has)\s*\(\s*" + pat
        + r"|" + pat + r"\s+(?:not\s+)?in\b"
        + r"|(?:slices\.)?Contains\s*\([^)]*" + pat
        + r"|(?:re\.fullmatch|re\.match|preg_match)\s*\([^)]*" + pat)
    for j, line in enumerate(ctx.lines[:lineno - 1], 1):
        stripped = line.strip()
        m = assign.search(line)
        if m:
            rhs = line[m.end():]
            inputs = [v for v in ctx.taint_asof(j)
                      if _var_ref(rhs, v)]
            for src_pat in TAINT_SOURCES[ctx.lang]:
                src = re.search(src_pat, rhs)
                if src:
                    inputs.append(_source_call_text(rhs, src))
            if inputs:
                if all(_log002_sanitised_text(rhs, n) for n in inputs):
                    sanitised = True
                else:
                    sanitised = False
        elif stripped.startswith(("if ", "elif ", "assert ", "unless ",
                                  "when ")) and guard.search(line):
            sanitised = True
    return sanitised


def _log002_built(first, lang, name):
    """True when the tainted value `name` (a variable or a source
    expression) is concatenated or interpolated into the message
    argument `first` (issue #572): a string literal joined to it with
    + (py/js/go/rb) or . (php), an f-string / template / #{} /
    double-quoted interpolation naming it, a %-format or .format()
    build, or a Sprintf() build (go). A bare variable, a %-args call
    (logging.info("...%s", value)) and a structured extra={...}
    argument have no such shape and stay silent."""
    pat = _log002_name_pat(name)
    joiner = r"\." if lang == "php" else r"\+"
    if re.search(r"""['"`]\s*""" + joiner + r"""\s*""" + pat, first) or \
            re.search(pat + r"\s*" + joiner + r"""\s*['"`]""", first):
        return True
    if lang == "py":
        if re.search(r"""f['"][^'"]*\{\s*""" + pat, first):
            return True
        if re.search(r"\.format\s*\([^)]*" + pat, first):
            return True
        if re.search(r"""['"]\s*%\s*\(?\s*""" + pat, first):
            return True
    elif lang == "js":
        if re.search(r"`[^`]*\$\{\s*" + pat, first):
            return True
    elif lang == "go":
        if "Sprintf(" in first:
            return True
    elif lang == "php":
        if re.search(r'"[^"]*' + pat, first):
            return True
    elif lang == "rb":
        if re.search(r"#\{\s*" + pat, first) or \
                re.search(r"#@" + re.escape(name) + r"(?![\w])", first):
            return True
    elif lang == "cs":
        # $"...{name}..." / $@"...{name}..." / @$"...{name}..."
        # interpolation, or a string.Format build naming it. A
        # structured template ("... {Username}", username) has no
        # $ prefix and the value is a later argument, so it stays
        # silent.
        if re.search(r'\$@?"[^"]*\{\s*' + pat, first) or \
                re.search(r'@\$"[^"]*\{\s*' + pat, first):
            return True
        if re.search(r"\bstring\.Format\s*\([^)]*" + pat, first):
            return True
    return False


def _log002_from_args(ctx, args, i):
    """(taint_var, taint_src) for a log call's argument text that
    fires LOG002, or None (issue #572).

    Only the message argument (the first) is examined, so a tainted
    value passed as a %-args value or a structured extra={...} field
    stays silent, as does a bare tainted variable with no string
    building at the sink. A message built before the call
    (msg = "x" + tainted; log(msg)) still counts: formatted_at()
    names exactly those variables. The finding itself is built by
    rule_LOG002, so the rule catalogue can read it (the metadata
    reader only sees ctx.hit() calls in the rule function)."""
    first = _first_arg(args).strip()
    if not first:
        return None
    taint_var, taint_src = ctx.flow(first, i)
    if taint_var is None and taint_src is None:
        return None
    if taint_var is not None:
        if _log002_sanitised_text(first, taint_var) or \
                _log002_sanitised(ctx, taint_var, i):
            return None
        name = taint_var
    else:
        if _log002_sanitised_text(first, taint_src):
            return None
        name = taint_src
    if not _log002_built(first, ctx.lang, name):
        # No string building at the sink itself: only a message built
        # before the call (msg = "x" + tainted; log(msg)) still counts
        # — formatted_at() names exactly those variables, so a bare
        # tainted variable on its own stays silent.
        if taint_var is None or taint_var not in ctx.formatted_at(i):
            return None
    return taint_var, taint_src


def rule_LOG002(ctx):
    """User input concatenated or interpolated into a log message —
    log injection (CWE-117).

    Flags only when the tainted value is built into the message
    string (concatenation, f-string/template/#{} interpolation,
    %-format, .format(), Sprintf); a bare tainted variable, a %-args
    call and a structured extra={...} field stay silent, as does a
    value sanitised on a nearby line (.replace("\\n", ...), re.sub,
    allowlist validation) or inline. Precision rules are documented
    in _log002_built / _log002_sanitised.
    """
    out = []
    sink = _LOG_SINKS[ctx.lang]
    if ctx.lang == "rb":
        for i, line in enumerate(ctx.lines, 1):
            for _m, args in _rb_call_args(ctx, i, _LOG002_CALL["rb"]):
                found = _log002_from_args(ctx, args, i)
                if found is not None:
                    taint_var, taint_src = found
                    out.append(ctx.hit(
                        "LOG002", "medium",
                        "Log injection via unsanitised user input", i,
                        _LOG002_WHY, _LOG002_FIX,
                        taint=_taint_note(taint_var, taint_src,
                                          "log message")))
        return out
    call_pat = _LOG002_CALL[ctx.lang]
    for i, line in enumerate(ctx.lines, 1):
        # A sink named only in a string or a comment does not run
        # (issue #386): only lines with a real code occurrence pay
        # for the multi-line argument collection. _in_string covers
        # // comments (js/go/php) but not Python # comments.
        comment_at = _py_comment_at(line) if ctx.lang == "py" else None
        if not any((comment_at is None or m.start() < comment_at)
                   and not _in_string(line, m.start(), ctx.lang)
                   for m in sink.finditer(line)):
            continue
        for args in _iter_call_args(ctx.lines, i, call_pat):
            found = _log002_from_args(ctx, args, i)
            if found is not None:
                taint_var, taint_src = found
                out.append(ctx.hit(
                    "LOG002", "medium",
                    "Log injection via unsanitised user input", i,
                    _LOG002_WHY, _LOG002_FIX,
                    taint=_taint_note(taint_var, taint_src,
                                      "log message")))
    return out


# ---------------------------------------------------------------------------
# LDAP — LDAP injection
# ---------------------------------------------------------------------------

_LDAP_SINKS = {
    "js": r"\.search\s*\(",
    "py": r"\.(search_s|search_ext_s|search|search_ext)\s*\(",
    "php": r"\bldap_search\s*\(|\bldap_list\s*\(|\bldap_read\s*\(",
    "rb": r"\.search\s*\(",
}

# A bare ".search(" only counts as an LDAP sink when the file actually
# uses an LDAP library (otherwise it matches re.search() and friends).
_LDAP_GATE = re.compile(
    r"(^\s*import\s+ldap|^\s*from\s+ldap|ldap\.initialize|import\s+ldap3|"
    r"require\s*\(\s*['\"][^'\"]*ldap|from\s+['\"][^'\"]*ldap|"
    r"require\s+['\"]net/ldap['\"])",
    re.MULTILINE)


def _ldap_rb_filter(args):
    """Value of the `filter:` keyword argument in a Ruby call's args."""
    for part in _split_top_level_args(args):
        m = re.match(r"\s*filter\s*:\s*(.+)$", part, re.S)
        if m:
            return m.group(1).strip()
    return None


def _ldap001_rb(ctx, gated):
    """Ruby branch: Net::LDAP#search with a tainted `filter:` argument."""
    out = []
    if not gated:
        return out
    for i, line in enumerate(ctx.lines, 1):
        for _m, args in _rb_call_args(ctx, i, r"\.search\b"):
            fval = _ldap_rb_filter(args)
            if fval is None:
                continue  # no filter: kwarg — not an LDAP filter sink
            if re.search(r"\bNet::LDAP::Filter\.", fval):
                continue  # library-escaped filter construction: safe
            taint_var, taint_src = ctx.flow(fval, i)
            dynamic = (taint_var or taint_src
                       or _rb_interp_present(fval)
                       or re.search(r"['\"]\s*\+|\+\s*['\"]", fval))
            if not dynamic:
                continue  # fully static filter string: safe
            out.append(ctx.hit(
                "LDAP001", "high", "LDAP injection via unescaped input",
                i,
                "Building LDAP filters from raw input lets attackers "
                "inject wildcards and boolean clauses ((|(uid=*))) to "
                "enumerate the directory or bypass authentication.",
                "Escape filter values with Net::LDAP::Filter.eq "
                "(RFC 4515 escaping); never concat raw input into "
                "a filter.",
                taint=_taint_note(taint_var, taint_src, "ldap_search")))
    return out


# C# (System.DirectoryServices): a `.Filter =` assignment only counts
# when the file actually uses DirectoryServices — .Filter exists on
# other types too (same gate shape as the js/py _LDAP_GATE).
_LDAP_CS_GATE = re.compile(
    r"System\.DirectoryServices|DirectorySearcher|DirectoryEntry")


def _ldap001_cs_dynamic(ctx, value, i):
    """(taint_var, taint_src) when a C# filter value is built from input,
    else None.

    A tainted variable, a `$"..."` interpolation, a concatenation or
    a String.Format / string.Format call counts as dynamic; a static
    literal or an untainted variable / constant stays silent.
    """
    if is_single_string_literal(value):
        return None  # static filter: safe
    taint_var, taint_src = ctx.flow(value, i)
    dynamic = (taint_var or taint_src
               or _cs_interp_present(value)
               or re.search(r'"\s*\+\s*|\+\\s*"', value)
               or "String.Format(" in value
               or "string.Format(" in value
               or value in ctx.formatted_at(i))
    if not dynamic:
        return None  # untainted variable / constant: not provably input
    return taint_var, taint_src


def _ldap001_cs(ctx):
    """C# branch: DirectorySearcher.Filter built from user input."""
    out = []
    if not _gated_search(_LDAP_CS_GATE, "\n".join(ctx.lines)):
        return out
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        m = _assign_match(code, r"\.Filter\s*=\s*(.+?);?\s*$", "cs")
        if m:
            value = m.group(1).strip()
            flow = _ldap001_cs_dynamic(ctx, value, i)
            if flow is not None:
                taint_var, taint_src = flow
                out.append(ctx.hit(
                    "LDAP001", "high",
                    "LDAP injection via unescaped input",
                    i,
                    "Building LDAP filters from raw input lets "
                    "attackers inject wildcards and boolean clauses "
                    "((|(uid=*))) to enumerate the directory or bypass "
                    "authentication.",
                    "Escape filter values per RFC 4515 (* ( ) \\ NUL -> "
                    "\\2a \\28 \\29 \\5c \\00); .NET ships no built-in "
                    "LDAP filter escaper, so escape by hand or use a "
                    "library helper — never concat raw input into a "
                    "filter.",
                    taint=_taint_note(taint_var, taint_src,
                                     "DirectorySearcher")))
                continue
        # System.DirectoryServices.Protocols: the filter is the 2nd
        # argument of new SearchRequest(dn, filter, scope, attrs).
        # The gate already covers this namespace (it contains
        # "System.DirectoryServices"), so no second gate is needed.
        args = call_args(code, r"new\s+SearchRequest")
        if args is None:
            continue
        parts = _split_top_level_args(args)
        if len(parts) < 2:
            continue
        value = parts[1].strip()
        flow = _ldap001_cs_dynamic(ctx, value, i)
        if flow is not None:
            taint_var, taint_src = flow
            out.append(ctx.hit(
                "LDAP001", "high",
                "LDAP injection via unescaped input",
                i,
                "Building LDAP filters from raw input lets attackers "
                "inject wildcards and boolean clauses ((|(uid=*))) to "
                "enumerate the directory or bypass authentication.",
                "Escape filter values per RFC 4515 (* ( ) \\ NUL -> "
                "\\2a \\28 \\29 \\5c \\00); .NET ships no built-in "
                "LDAP filter escaper, so escape by hand or use a "
                "library helper — never concat raw input into a "
                "filter.",
                taint=_taint_note(taint_var, taint_src,
                                 "SearchRequest")))
    return out


# Rust (ldap3 crate): a `.search(` / `.search_ext(` call only counts
# when the file actually uses ldap3 — .search exists on other types
# too (same gate shape as the js/py _LDAP_GATE).
_LDAP_RS_GATE = re.compile(r"ldap3::|use\s+ldap3\b|LdapConn")
_LDAP_RS_SINK = r"\.search(?:_ext)?"


def _ldap001_rs_dynamic(ctx, value, i):
    """(taint_var, taint_src) when a Rust filter value is built from
    input, else None.

    A tainted variable, a format! interpolation, a concatenation or a
    filter held in a variable whose `let` binding is built that way
    counts as dynamic; a static literal or an untainted variable /
    constant stays silent.
    """
    value = value.strip()
    if value.startswith("&"):
        value = value[1:].strip()
    if is_single_string_literal(value):
        return None  # static filter: safe
    taint_var, taint_src = ctx.flow(value, i)
    dynamic = (taint_var or taint_src
               or re.search(r"format!\s*\(\s*\"[^\"]*\{[^}]*\}", value)
               or re.search(r"\"\s*\+\s*|\+\s*\"", value))
    if dynamic:
        return taint_var, taint_src
    # A filter held in a variable: resolve its `let` binding (same shape
    # as the NOSQL001 Rust branch) and judge the binding instead.
    for name in re.findall(r"\b([A-Za-z_]\w*)\b", _strip_strings(value)):
        pat_let = re.compile(
            r"^\s*let\s+(?:mut\s+)?" + re.escape(name)
            + r"\b(?:\s*:[^=]+)?\s*=\s*(.+)")
        for j in range(i - 1, 0, -1):
            lm = pat_let.match(_code_line(ctx.lines[j - 1], "rs"))
            if lm:
                rhs = lm.group(1).strip()
                if rhs.startswith("&"):
                    rhs = rhs[1:].strip()
                if is_single_string_literal(rhs):
                    return None
                t2, s2 = ctx.flow(rhs, j)
                if (t2 or s2
                        or re.search(r"format!\s*\(\s*\"[^\"]*\{[^}]*\}",
                                    rhs)
                        or re.search(r"\"\s*\+\s*|\+\s*\"", rhs)):
                    return t2, s2
                break
    return None


def _ldap001_rs(ctx):
    """Rust branch: ldap3 .search / .search_ext with a dynamic filter.

    The filter is the 3rd argument of search(base, scope, filter,
    attrs); a call may span lines, so arguments are collected with
    _iter_call_args like LOG002 does.
    """
    out = []
    if not _gated_search(_LDAP_RS_GATE, "\n".join(ctx.lines)):
        return out
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rs")
        if not re.search(_LDAP_RS_SINK + r"\s*\(", code):
            continue  # no sink on this line, or only inside a comment
        # _iter_call_args yields one arg string per `.search(` on the
        # raw line, in order — keep only the ones outside a string
        # literal, so a sink named in a string stays silent.
        keep = {k for k, m in enumerate(
            re.finditer(_LDAP_RS_SINK + r"\s*\(", line))
            if not _in_string(line, m.start(), "rs")}
        for k, args in enumerate(
                _iter_call_args(ctx.lines, i, _LDAP_RS_SINK)):
            if k not in keep:
                continue
            parts = _split_top_level_args(args)
            if len(parts) < 3:
                continue
            flow = _ldap001_rs_dynamic(ctx, parts[2], i)
            if flow is not None:
                taint_var, taint_src = flow
                out.append(ctx.hit(
                    "LDAP001", "high",
                    "LDAP injection via unescaped input", i,
                    "Building LDAP filters from raw input lets attackers "
                    "inject wildcards and boolean clauses ((|(uid=*))) to "
                    "enumerate the directory or bypass authentication.",
                    "Escape filter values per RFC 4515 (* ( ) \\ NUL -> "
                    "\\2a \\28 \\29 \\5c \\00) — ldap3 takes the filter as a "
                    "plain string, so escape by hand or build it with an "
                    "escaping helper; never concat raw input into a "
                    "filter.",
                    taint=_taint_note(taint_var, taint_src, "ldap_search")))
    return out


def rule_LDAP001(ctx):
    """LDAP filter/DN built from unescaped user input."""
    out = []
    if ctx.lang == "cs":
        return _ldap001_cs(ctx)
    if ctx.lang == "rs":
        return _ldap001_rs(ctx)
    sink = _LDAP_SINKS.get(ctx.lang)
    if not sink:
        return out
    gated = _gated_search(_LDAP_GATE, "\n".join(ctx.lines)) is not None
    if ctx.lang == "rb":
        return _ldap001_rb(ctx, gated)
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
# XPATH — XPath injection
# ---------------------------------------------------------------------------

# A Python .xpath( call only counts when the file imports lxml — other
# libraries (e.g. a test helper) can have an xpath method too.
_LXML_IMPORT_RE = re.compile(
    r"^\s*(from\s+lxml\b|import\s+lxml\b)")

# A Ruby .xpath( call only counts when the file uses Nokogiri — other
# libraries can have xpath/search methods too (same gate shape as lxml).
_NOKOGIRI_RE = re.compile(
    r"""require\s+['"]nokogiri['"]|Nokogiri::""")


def _php_domxpath_vars(lines):
    """Variables assigned `new DOMXPath(...)`.

    Their ->query() is XPath, not SQL — _sqli_php must not claim it,
    and rule_XPATH001 owns it.
    """
    out = set()
    for line in lines:
        m = re.search(r"(\$\w+)\s*=\s*new\s+\\?DOMXPath\s*\(", line)
        if m:
            out.add(m.group(1))
    return out


def _rb_nokogiri_vars(lines):
    """Variables holding a Nokogiri document or node set.

    Assigned from `Nokogiri::XML` / `Nokogiri::HTML` / `Nokogiri.parse`
    (or from another Nokogiri query, which returns a node set). Used
    by rule_XPATH001 to tell a Nokogiri `.search(` / `.at(` apart from
    the same-named methods on other objects (notably Net::LDAP#search).
    """
    out = set()
    for line in lines:
        code = _code_line(line, "rb")
        m = re.search(r"(\w+)\s*=\s*Nokogiri(?:::|\.)", code)
        if m:
            out.add(m.group(1))
            continue
        m = re.search(
            r"(\w+)\s*=\s*([\w\]]+)\s*\.\s*"
            r"(?:xpath|search|at_xpath|at)\s*\(", code)
        if m and m.group(2) in out:
            out.add(m.group(1))
    return out


def _rb_nokogiri_receiver(prefix, nokogiri_vars):
    """True when a call at the end of prefix is on a Nokogiri receiver.

    The direct receiver (`doc.search(`), a `Nokogiri::...` chain, or a
    chain rooted at a Nokogiri variable (`doc.xpath(...).at(`).
    """
    if "Nokogiri::" in prefix:
        return True
    # The match starts at the `.`, so the prefix ends with the bare
    # receiver name (`results = doc`).
    m = re.search(r"([A-Za-z_]\w*)\s*$", prefix)
    if m:
        return m.group(1) in nokogiri_vars
    m = re.search(
        r"([A-Za-z_]\w*)\s*\.\s*(?:xpath|search|at_xpath|at)\s*\(", prefix)
    if m:
        return m.group(1) in nokogiri_vars
    return False


def _php_query_sink_args(line, domxpath, domxpath_only):
    """Argument texts of the ->query( calls on a line, split by receiver.

    domxpath_only=True keeps DOMXPath receivers (XPATH001's sinks);
    False keeps every other receiver (SQLI004's sinks). Filtering per
    sink call — never per line — keeps a database query that shares a
    line with a DOMXPath query visible to SQLI004, and vice versa.
    """
    out = []
    for m in re.finditer(r"(\$\w+)\s*->\s*query\s*\(", line):
        if (m.group(1) in domxpath) is not domxpath_only:
            continue
        args = call_args(line[m.start():], r"->\s*query")
        if args is not None:
            out.append(args)
    return out


# `$var . "..."` / `"..." . $var` — PHP string concatenation of a variable
# into an expression. The static pattern trips REDOS002's concatenation
# heuristic (the `\w+` before the closing quotes), hence the suppression —
# same as _sqli_php's identical pattern.
_PHP_CONCAT_RE = re.compile(r"""\$\w+\s*\.\s*['"]|['"]\s*\.\s*\$\w+""")  # loophalt: skip=REDOS002


_CS_XPATH_RE = re.compile(
    r"\b(?:System\.Xml(?:\.XPath)?|XmlDocument|XmlNode|"
    r"XPathNavigator|XPathExpression|CreateNavigator)\b")
_CS_XPATH_NAV_VAR = re.compile(
    r"\b(?:XPathNavigator|var)\s+([A-Za-z_]\w*)\s*=\s*[^\n;]*"
    r"(?:CreateNavigator\s*\(|XPathNavigator)")
_CS_XPATH_CALL_RE = re.compile(
    r"(\b[A-Za-z_]\w*(?:\s*\(\s*\))?)\s*\.\s*"
    r"(SelectSingleNode|SelectNodes|Select|Evaluate)\s*\(")


def rule_XPATH001(ctx):
    """XPath expression built from user input (fixes #161)."""
    out = []
    xpath_nav_vars = set()
    if ctx.lang == "py":
        if not any(_LXML_IMPORT_RE.search(l) for l in ctx.lines):
            return out
        sink_pat = r"\.xpath"
    elif ctx.lang == "js":
        sink_pat = r"document\.evaluate"
    elif ctx.lang == "php":
        domxpath = _php_domxpath_vars(ctx.lines)
        if not domxpath:
            return out
        sink_pat = None
    elif ctx.lang == "rb":
        if not any(_NOKOGIRI_RE.search(l) for l in ctx.lines):
            return out
        sink_pat = r"\.(xpath|search|at_xpath|at)\b"
    elif ctx.lang == "cs":
        cs_code = [_code_line(l, "cs") for l in ctx.lines]
        if not any(_CS_XPATH_RE.search(l) for l in cs_code):
            return out
        for cl in cs_code:
            for m in _CS_XPATH_NAV_VAR.finditer(cl):
                xpath_nav_vars.add(m.group(1))
        sink_pat = None
    else:
        return out
    for i, line in enumerate(ctx.lines, 1):
        if ctx.lang == "php":
            # Per-sink, like _sqli_php: a database ->query() earlier on
            # the line must not hide a DOMXPath ->query() after it.
            sink_args = _php_query_sink_args(line, domxpath, True)
            sink = "query"
        elif ctx.lang == "rb":
            # Nokogiri sinks: .xpath( / .search( / .at_xpath( / .at( —
            # _rb_call_args collects parenthesised calls across lines
            # (and command-style calls) on comment-stripped lines, so
            # a commented-out call never yields. .xpath / .at_xpath are
            # Nokogiri-specific, but .search / .at are generic names
            # (Net::LDAP#search takes them too) — those only count on
            # a known Nokogiri receiver.
            nokogiri_vars = _rb_nokogiri_vars(ctx.lines)
            sink_args = []
            for m, args in _rb_call_args(ctx, i, sink_pat):
                if m.group(1) in ("search", "at") and not \
                        _rb_nokogiri_receiver(
                            _code_line(line, "rb")[:m.start()],
                            nokogiri_vars):
                    continue
                sink_args.append(args)
            sink = "xpath"
        elif ctx.lang == "cs":
            code = cs_code[i - 1]
            sink_args = []
            sink = "SelectSingleNode"
            for m in _CS_XPATH_CALL_RE.finditer(code):
                recv, method = m.group(1), m.group(2)
                if method in ("Select", "Evaluate"):
                    recv_name = recv.split("(")[0].strip()
                    if not (recv_name == "CreateNavigator"
                            or recv_name in xpath_nav_vars
                            or re.match(r"(?i)^(?:nav|navigator|xpath)",
                                        recv_name)):
                        continue
                extracted = call_args(
                    code[m.start():], r"\.\s*" + method, lang="cs")
                if extracted is not None:
                    if method in ("Select", "Evaluate") and "=>" in extracted:
                        continue
                    sink_args.append(extracted)
                    sink = method
        else:
            args = call_args(line, sink_pat)
            sink_args = [args] if args is not None else []
            sink = "xpath" if ctx.lang == "py" else "evaluate"
        for args in sink_args:
            first = _first_arg(args).strip()
            # PHP double-quoted strings interpolate $vars, so a
            # "...$user..." literal is dynamic even though the literal
            # checks say otherwise. Ruby "#{...}" interpolation is the
            # same shape — _rb_interp_present knows single-quoted
            # '#{...}' is plain text, not interpolation.
            php_interp = (ctx.lang == "php" and first.startswith('"')
                          and re.search(r"\$[A-Za-z_{]", first) is not None)
            rb_interp = (ctx.lang == "rb"
                         and _rb_interp_present(first))
            cs_interp = (ctx.lang == "cs" and _cs_interp_present(first))
            cs_verbatim = (ctx.lang == "cs"
                           and not cs_interp
                           and re.fullmatch(r'@"([^"]|"")*"', first) is not None)
            # is_string_literal alone is fooled by concatenation ('"a" + x'
            # starts and ends with a quote) and is_single_string_literal
            # alone is fooled by JS template interpolation, so both must
            # agree.
            if cs_verbatim or (
                    not php_interp and not rb_interp and not cs_interp
                    and is_string_literal(first)
                    and is_single_string_literal(first)):
                continue  # static expression; also the lxml $var binding
            if rb_interp:
                # Check each interpolated expression on its own, so a
                # tainted name inside #{...} flows but a literal word
                # does not (same as rule_CMD005).
                taint_var, taint_src = _rb_interp_flow(ctx, first, i)
            else:
                taint_var, taint_src = ctx.flow(first, i)
            dynamic = (taint_var or taint_src or php_interp or rb_interp
                       or cs_interp
                       or re.match(r"""f['"]""", first) is not None
                       or re.search(r"""['"`]\s*%\s*(\(|\w)""", first)
                       is not None
                       or ".format(" in first
                       or re.search(r"""['"`]\s*\+\s*|\+\s*['"`]""", first)
                       is not None
                       or _PHP_CONCAT_RE.search(first) is not None
                       or "${" in first
                       or first in ctx.formatted_at(i))
            if dynamic:
                if ctx.lang == "rb":
                    fix = ("Bind variables instead of interpolating "
                           "input (Nokogiri xpath() supports bound "
                           "variables) and validate values against an "
                           "allowlist; never concat raw input into the "
                           "expression.")
                elif ctx.lang == "cs":
                    fix = ("Compile XPath expressions with "
                           "XPathExpression.Compile and pass parameters "
                           "via XsltArgumentList / CustomContext instead "
                           "of concatenating or interpolating user input.")
                else:
                    fix = ("Bind variables instead of interpolating input "
                           "(lxml xpath() with $variables, or a "
                           "parameterised query) and validate values "
                           "against an allowlist; never concat raw input "
                           "into the expression.")
                out.append(ctx.hit(
                    "XPATH001", "high",
                    "XPath injection via user input", i,
                    "Building an XPath expression from raw input lets "
                    "attackers break out of a string literal (' or "
                    "'1'='1) and read arbitrary nodes — the same "
                    "injection shape as SQLi, against an XML document.",
                    fix,
                    taint=_taint_note(taint_var, taint_src, sink)))
                break
    return out


# ---------------------------------------------------------------------------
# HDR — missing security headers (app-level heuristic)
# ---------------------------------------------------------------------------

_HDR_MARKERS = re.compile(
    r"(?i)(helmet|Content-Security-Policy|X-Frame-Options|"
    r"X-Content-Type-Options|Strict-Transport-Security|talisman|"
    r"(?<![A-Za-z0-9_])secure\.New\s*\()")


# A Rust server being started: axum (axum::serve, 0.6 axum::Server,
# axum-server) or actix-web (HttpServer::new). A Router with routes but
# no server start is a routes module, not a served app.
_HDR_RS_AXUM = re.compile(
    r"\baxum\s*::\s*serve\s*\(|"
    r"\baxum\s*::\s*Server\s*::\s*(?:bind|from_tcp)\s*\(|"
    r"\baxum_server\s*::\s*(?:bind\w*|from_tcp\w*)\s*\(")
_HDR_RS_ACTIX = re.compile(r"\bHttpServer\s*::\s*new\s*\(")
# Header protection the shared marker regex cannot see: the middleware
# types, and the http crate's constants (underscores, not hyphens).
_HDR_RS_MARKERS = re.compile(
    r"SetResponseHeader|\bDefaultHeaders\b|(?i:security_?headers)|"
    r"\b(?:CONTENT_SECURITY_POLICY|X_FRAME_OPTIONS|"
    r"X_CONTENT_TYPE_OPTIONS|STRICT_TRANSPORT_SECURITY)\b")


def _rs_mask_strings_and_comments(text):
    """Replace Rust comments, strings and char literals with spaces,
    preserving offsets. Block comments nest; strings may span lines;
    a lifetime apostrophe is not a literal."""
    masked = list(text)
    i, n = 0, len(text)

    def blank(start, end):
        for pos in range(start, end):
            if text[pos] not in "\r\n":
                masked[pos] = " "

    while i < n:
        start = i
        raw = None
        if text[i] in "rb" and (i == 0 or not (text[i - 1].isalnum()
                                              or text[i - 1] == "_")):
            raw = re.compile(r'b?r(#*)"').match(text, i)
        if text.startswith("//", i):
            newline = text.find("\n", i + 2)
            i = n if newline < 0 else newline
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif raw:
            closer = '"' + raw.group(1)
            close = text.find(closer, raw.end())
            i = n if close < 0 else close + len(closer)
        elif text[i] == '"' or (text[i] == "'" and _rs_char_literal(text, i)):
            quote = text[i]
            i += 1
            while i < n and text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i = min(i + 1, n)
        else:
            i += 1
            continue
        blank(start, i)
    return "".join(masked)


def _rs_blank_test_modules(code):
    """Masked Rust code with #[cfg(test)] module bodies blanked, so a
    throwaway server started by a unit test is not read as the app."""
    out = list(code)
    for m in re.finditer(
            r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*"
            r"(?:pub\s+)?mod\s+\w+\s*\{", code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            if code[i] != "\n":
                out[i] = " "
            i += 1
    return "".join(out)


def rule_HDR001(ctx):
    """Web app with no security-header protection anywhere in the file."""
    text = "\n".join(ctx.lines)
    if _gated_search(_HDR_MARKERS, text):
        return []
    out = []
    if ctx.lang == "js":
        if not _gated_search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return out
        if not _is_app_entrypoint(ctx, r"\.\s*listen\s*\("):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"\bexpress\s*\(\s*\)", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Express)", i,
                    "No helmet and no manual Content-Security-Policy / "
                    "X-Frame-Options / HSTS headers anywhere in the file "
                    "— the app misses the baseline browser protections "
                    "against clickjacking and MIME sniffing. (Heuristic; "
                    "only reported for app entrypoints.)",
                    "Add helmet (app.use(helmet())) or set CSP, "
                    "X-Frame-Options, X-Content-Type-Options and HSTS "
                    "headers in middleware."))
                break
    elif ctx.lang == "py":
        if not re.search(r"Flask\s*\(", text):
            return out
        if not _is_app_entrypoint(ctx, r"(?<!subprocess)\.\s*run\s*\("):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if re.search(r"Flask\s*\(", line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (Flask)", i,
                    "No Content-Security-Policy / X-Frame-Options (or "
                    "flask-talisman) anywhere in the file — the app "
                    "misses the baseline browser protections against "
                    "clickjacking and MIME sniffing. (Heuristic; only "
                    "reported for app entrypoints.)",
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
    elif ctx.lang == "php":
        # PHP sets none of the baseline headers by default either: a
        # file that handles requests (superglobal use, a redirect, or
        # output) with no header-setting call anywhere in the file is
        # missing the same protections. Report once, at the first
        # request-handling line (issue #300).
        req_re = re.compile(
            r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|SESSION)\b|"
            r"header\s*\(\s*['\"]Location:|"
            r"(?<![A-Za-z0-9_])(echo|print)\b")
        if not req_re.search(text):
            return out
        for i, line in enumerate(ctx.lines, 1):
            if req_re.search(line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (PHP)", i,
                    "No Content-Security-Policy / X-Frame-Options / "
                    "X-Content-Type-Options / HSTS headers (or a headers "
                    "middleware) anywhere in the file — the PHP app "
                    "misses the baseline browser protections against "
                    "clickjacking and MIME sniffing. PHP sets none of "
                    "these by default. (Heuristic.)",
                    "Send the baseline headers on every response — e.g. "
                    "a shared bootstrap that calls header() with "
                    "Content-Security-Policy, X-Frame-Options, "
                    "X-Content-Type-Options and Strict-Transport-Security "
                    "before any output."))
                break
    elif ctx.lang == "cs":
        # ASP.NET Core sets none of the baseline headers by default
        # either: a minimal-API Program.cs that builds the app
        # (WebApplication.CreateBuilder / Create / new
        # WebApplicationBuilder) and starts it (app.Run / RunAsync)
        # with no header protection anywhere fires once, at the builder
        # line (issue #467). app.UseHsts(), NWebsec's
        # UseSecurityHeaders, or middleware setting a baseline header
        # name counts as protection — the shared marker regex already
        # sees the header names, while UseHsts / UseSecurityHeaders
        # carry no header name, so they are checked here.
        if not re.search(
                r"WebApplication\s*\.\s*Create(?:Builder)?\s*\(|"
                r"new\s+WebApplicationBuilder\b", text):
            return out
        if not _is_app_entrypoint(ctx, r"\.\s*Run(?:Async)?\s*\("):
            return out
        if _gated_search(
                r"(?i)(UseHsts\s*\(|UseSecurityHeaders\s*\(|NWebsec)",
                text):
            return out
        builder_re = re.compile(
            r"WebApplication\s*\.\s*Create(?:Builder)?\s*\(|"
            r"new\s+WebApplicationBuilder\b")
        for i, line in enumerate(ctx.lines, 1):
            if builder_re.search(line):
                out.append(ctx.hit(
                    "HDR001", "medium",
                    "No security headers configured (ASP.NET Core)", i,
                    "No app.UseHsts(), NWebsec UseSecurityHeaders, or "
                    "middleware setting Content-Security-Policy / "
                    "X-Frame-Options / X-Content-Type-Options / HSTS "
                    "anywhere in the file — the ASP.NET Core app misses "
                    "the baseline browser protections against "
                    "clickjacking and MIME sniffing. ASP.NET Core sets "
                    "none of these by default. (Heuristic; only "
                    "reported for app entrypoints.)",
                    "Add app.UseHsts() plus middleware setting CSP, "
                    "X-Frame-Options and X-Content-Type-Options — or "
                    "use the NWebsec.AspNetCore.Middleware package."))
                break
    elif ctx.lang == "rs":
        # axum and actix-web set none of the baseline headers by
        # default either: a file that starts a server with no header
        # protection anywhere fires once, at the server setup line
        # (issue #598). SetResponseHeader(Layer), actix DefaultHeaders,
        # or the http crate's baseline header constants count as
        # protection on top of the shared marker regex. Server starts
        # are matched in code only, outside #[cfg(test)] modules.
        if not (_HDR_RS_AXUM.search(text) or _HDR_RS_ACTIX.search(text)):
            return out
        code = _rs_mask_strings_and_comments(text)
        if _HDR_RS_MARKERS.search(code):
            return out
        served = _rs_blank_test_modules(code)
        hit = _HDR_RS_AXUM.search(served)
        framework = "axum"
        if hit is None and re.search(r"\bactix_web\b", code):
            hit = _HDR_RS_ACTIX.search(served)
            framework = "actix-web"
        if hit is not None:
            out.append(ctx.hit(
                "HDR001", "medium",
                "No security headers configured (%s)" % framework,
                served.count("\n", 0, hit.start()) + 1,
                "No Content-Security-Policy / X-Frame-Options / "
                "X-Content-Type-Options / HSTS headers (or a headers "
                "middleware) anywhere in the file — the Rust service "
                "misses the baseline browser protections against "
                "clickjacking and MIME sniffing. axum and actix-web "
                "set none of these by default. (Heuristic.)",
                "Add middleware setting CSP, X-Frame-Options, "
                "X-Content-Type-Options and HSTS — tower-http's "
                "SetResponseHeaderLayer for axum, or "
                "middleware::DefaultHeaders for actix-web."))
    return out

# ---------------------------------------------------------------------------
# HDR002 — security headers present but with weak values
# ---------------------------------------------------------------------------

# A header-setting call or assignment: setHeader/.set/.append, a
# headers dict/attribute, a Go Header().Set call, or a header() call.
# The header name alone is not enough — a bare mention (a constant,
# a read, a comment) is not setting the header, and a value held in a
# variable cannot be judged from the line, so those stay silent.
_HDR002_SET = re.compile(
    r"(?i)(setHeader\s*\(|Header\s*\(\s*\)\s*\.\s*Set\s*\(|"
    r"\.set\s*\(|\.append\s*\(|headers\s*[\[.(=:]|header\s*\()")
_HDR002_HSTS = re.compile(r"(?i)Strict-Transport-Security")
_HDR002_CSP = re.compile(r"(?i)Content-Security-Policy")
_HDR002_XFO = re.compile(r"(?i)X-Frame-Options")
_HDR002_MAX_AGE = re.compile(r"(?i)max-age\s*=\s*(\d+)")
_HDR002_UNSAFE = re.compile(r"(?i)unsafe-(?:inline|eval)")
_HDR002_XFO_STRONG = re.compile(r"(?i)\b(DENY|SAMEORIGIN)\b")

# One year in seconds: the HSTS max-age floor. RFC 6797 recommends at
# least a year; a short max-age is barely better than no HSTS at all.
_HDR002_HSTS_MIN = 31536000


def _hdr002_value(code, m):
    """Value text for a header named by match `m` on one code line.

    The header name sits in a quoted string; the value is the rest of
    that same string after the name (``header("HSTS: max-age=60")``)
    plus the contents of every quoted string later on the line
    (``headers["HSTS"] = "max-age=60"``). A value held in a variable
    yields "": nothing literal to judge.
    """
    parts = []
    q = code[m.start() - 1] if m.start() > 0 else ""
    if q in ("'", '"'):
        end = code.find(q, m.end())
        if end != -1:
            parts.append(code[m.end():end])
            rest = code[end + 1:]
        else:
            rest = code[m.end():]
    else:
        rest = code[m.end():]
    for dbl, sgl in re.findall("\"([^\"]*)\"|'([^']*)'", rest):
        parts.append(dbl or sgl)
    return " ".join(parts)


def rule_HDR002(ctx):
    """Security header set with a weak value (issue #478).

    HDR001 is presence-only, so a header that is set but
    misconfigured scans clean. This rule checks the values of the
    three headers it can judge from one line: an HSTS max-age below
    one year (or missing entirely), a CSP containing 'unsafe-inline'
    / 'unsafe-eval', and an X-Frame-Options value other than DENY /
    SAMEORIGIN. Same languages and entrypoint gating as HDR001
    (js/py/go); a bare mention in a comment stays silent.
    """
    text = "\n".join(ctx.lines)
    if ctx.lang == "js":
        if not _gated_search(r"express\s*\(|require\s*\(\s*['\"]express", text):
            return []
        if not _is_app_entrypoint(ctx, r"\.\s*listen\s*\("):
            return []
    elif ctx.lang == "py":
        if not re.search(r"Flask\s*\(", text):
            return []
        if not _is_app_entrypoint(ctx, r"(?<!subprocess)\.\s*run\s*\("):
            return []
    elif ctx.lang == "go":
        if not re.search(r"ListenAndServe(TLS)?\s*\(|ServeTLS\s*\(|http\.Server\s*\{|"
                         r"http\.HandleFunc\s*\(|(?:http|mux)\.Handle\s*\(|"
                         r"mux\.NewRouter\s*\(|http\.NewServeMux\s*\(", text):
            return []
    else:
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        # Comments stripped, literals kept: the header values live in
        # string literals, but a weak value named only in a comment
        # must stay silent.
        code = _strip_line_comment(line, ("//", "#"))
        if not _HDR002_SET.search(code):
            continue
        m = _HDR002_HSTS.search(code)
        if m:
            value = _hdr002_value(code, m)
            age = _HDR002_MAX_AGE.search(value)
            if age is not None:
                if int(age.group(1)) < _HDR002_HSTS_MIN:
                    out.append(ctx.hit(
                        "HDR002", "medium",
                        "Weak Strict-Transport-Security max-age", i,
                        "Strict-Transport-Security is set with "
                        f"max-age={age.group(1)}, below one year — "
                        "browsers drop the HSTS policy soon after the "
                        "user's last visit, so a later downgrade attack "
                        "is not blocked.",
                        "Set max-age=31536000 (one year) or more, with "
                        "includeSubDomains — e.g. \"max-age=31536000; "
                        "includeSubDomains\"."))
            elif re.search(r"(?i)max-age", value):
                # max-age is present but dynamic (a variable or an
                # expression): its value cannot be judged from the line.
                pass
            elif value:
                # A literal value with no max-age at all: HSTS without
                # max-age is not honoured by browsers.
                out.append(ctx.hit(
                    "HDR002", "medium",
                    "Strict-Transport-Security without max-age", i,
                    "Strict-Transport-Security is set with no max-age "
                    "directive, so browsers do not honour the policy "
                    "at all — the header is present but protects "
                    "nothing.",
                    "Add max-age=31536000 (one year) or more, with "
                    "includeSubDomains — e.g. \"max-age=31536000; "
                    "includeSubDomains\"."))
            continue
        m = _HDR002_CSP.search(code)
        if m:
            unsafe = _HDR002_UNSAFE.search(_hdr002_value(code, m))
            if unsafe:
                out.append(ctx.hit(
                    "HDR002", "medium",
                    "Content-Security-Policy allows unsafe-inline / "
                    "unsafe-eval", i,
                    "The Content-Security-Policy value contains "
                    f"'{unsafe.group(0)}', which re-allows the inline "
                    "scripts and eval() the policy exists to block — "
                    "an XSS hole survives the header.",
                    "Remove 'unsafe-inline' and 'unsafe-eval' from the "
                    "policy; use nonces or hashes for the inline "
                    "scripts the app needs instead."))
            continue
        m = _HDR002_XFO.search(code)
        if m:
            value = _hdr002_value(code, m)
            if value and not _HDR002_XFO_STRONG.search(value):
                out.append(ctx.hit(
                    "HDR002", "medium",
                    "Weak X-Frame-Options value", i,
                    "X-Frame-Options is set to a value other than "
                    "DENY or SAMEORIGIN, so browsers do not block "
                    "framing — the app stays open to clickjacking.",
                    "Set X-Frame-Options to DENY (or SAMEORIGIN when "
                    "the app must frame itself)."))
            continue
    return out


# ---------------------------------------------------------------------------
# TMO — Go HTTP server started with no timeouts (Slowloris)
# ---------------------------------------------------------------------------

# A timeout field on an http.Server literal: ReadHeaderTimeout is the
# one that stops Slowloris (slow request headers), and ReadTimeout
# bounds the whole request read, headers included. WriteTimeout only
# bounds the response write, so on its own it does NOT stop slow
# request headers — a WriteTimeout-only server still fires. IdleTimeout
# alone does not help either — it only bounds idle keep-alive
# connections. A field set to zero (ReadTimeout: 0) means no timeout
# at all, and a negative value (ReadHeaderTimeout: -1) falls back to
# ReadTimeout in Go, so it only counts when ReadTimeout is set too.
_TMO_TIMEOUT_FIELD = re.compile(r"\b(?:ReadHeaderTimeout|ReadTimeout)\s*:")
_TMO_TIMEOUT_ZERO = re.compile(r"0+(?:\.0+)?(?![0-9.])")
# A net/http import line (plain, aliased, or dot-imported): an
# unqualified ListenAndServe is only http's when one is present.
_TMO_HTTP_IMPORT = re.compile(r'(?m)^\s*(?:import\s+)?(?:[\w.]+\s+)?"net/http"')
_TMO_LISTEN = re.compile(r"(?<![A-Za-z0-9_])ListenAndServe(TLS)?\s*\(")
_TMO_SERVE = re.compile(r"(?<![A-Za-z0-9_])Serve(TLS)?\s*\(")
_TMO_FUNC_DECL = re.compile(
    r"^\s*func\s+(?:\([^)]*\)\s*)?(?:ListenAndServe|Serve)(?:TLS)?\s*\(")
_TMO_ASSIGN_TIMEOUT = re.compile(
    r"(\w+)\.(ReadHeaderTimeout|ReadTimeout)\s*(?<![=!<>])=(?!=)\s*(.*)$")
_TMO_IMPORT_ALIAS = re.compile(
    r"(?m)^\s*(?:import\s+)?(?!import\b)(\w+)\s+\"net/http\"")


def _tmo_value_counts(value):
    """True when a timeout value actually sets a deadline.

    Zero (0, 0 * time.Second) means no timeout at all, and a
    negative value (ReadHeaderTimeout: -1) falls back to ReadTimeout
    in Go — so neither counts on its own. Anything else (a positive
    duration, a variable) is treated as a timeout.
    """
    value = value.strip()
    if not value or value.startswith("-"):
        return False
    return not _TMO_TIMEOUT_ZERO.match(value)


def _tmo_has_timeout(body):
    """True when the Server literal body sets a non-zero timeout field.

    A field set to zero (ReadTimeout: 0, or 0 * time.Second) means no
    timeout at all — the same exposure as no field — so it must not
    silence the rule. A negative field falls back to ReadTimeout,
    so it only counts when another field sets a real timeout.
    """
    for m in _TMO_TIMEOUT_FIELD.finditer(body):
        if _tmo_value_counts(body[m.end():]):
            return True
    return False


def _tmo_top_level(inner):
    """Text of a struct literal with nested { ... } blocks removed.

    A timeout field on a nested struct (e.g. a Handler value) is not
    the Server's timeout — it must not silence the outer server.
    """
    out = []
    depth = 0
    for ch in inner:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def rule_TMO001(ctx):
    """Go HTTP server started with no timeouts (Slowloris)."""
    raw = "\n".join(ctx.lines)
    # Blank multi-line /* */ comments and backtick raw strings first:
    # the per-line // strip and string blanking below cannot see
    # across lines, so a ListenAndServe named only inside one would
    # otherwise false-positive.
    blanked = _go_blank_multiline(raw)  # shared with JWT001 Go
    code = [_strip_strings(_code_line(line, "go"))
            for line in blanked.split("\n")]
    text = "\n".join(code)
    # The net/http import may be aliased (h "net/http"): the package
    # qualifier for Server literals follows the alias.
    alias = "http"
    am = _TMO_IMPORT_ALIAS.search(blanked)
    if am:
        alias = am.group(1)
    pkg_names = {"http", alias}
    server_lit = re.compile(r"\b" + re.escape(alias) + r"\.Server\s*\{")
    server_var = re.compile(
        r"(\w+)\s*(?::=|=)\s*&?\s*" + re.escape(alias) + r"\.Server\s*\{")
    # Per-server, not per-file: each http.Server{...} literal is judged
    # on its own timeout fields, and each ListenAndServe call on its own
    # server — a configured Server silences only itself, never a
    # separate bare server in the same file. Only top-level timeout
    # fields count: one on a nested struct is not the Server's.
    literals = []
    for m in server_lit.finditer(text):
        depth = 0
        end = None
        for j in range(m.end() - 1, len(text)):
            ch = text[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = j
                    break
        inner = text[m.end():end] if end is not None else text[m.end():]
        top = _tmo_top_level(inner)
        lineno = text.count("\n", 0, m.start()) + 1
        # The assignment for THIS literal is the one whose `{` is the
        # literal's own brace: searching from the line start binds a
        # second literal on the same line to the first assignment.
        vm = None
        for cand in server_var.finditer(text[:m.end()]):
            if cand.end() == m.end():
                vm = cand
                break
        var = vm.group(1) if vm else None
        literals.append((lineno, var, _tmo_has_timeout(top)))
    # A zero-value declaration (var srv http.Server) has no literal
    # braces, so it is not in `literals` — record it as a bare
    # server variable so Serve on it (or no start call at all)
    # fires. Skip vars that already have a literal, and skip
    # declarations with an initializer (var srv http.Server = ...),
    # which the literal itself covers.
    lit_vars = {var for _, var, _ in literals if var}
    var_decl = re.compile(
        r"\bvar\s+(\w+)\s+\*?\s*" + re.escape(alias)
        + r"\.Server\b(?!\s*=)")
    for vm in var_decl.finditer(text):
        var = vm.group(1)
        if var in lit_vars:
            continue
        literals.append(
            (text.count("\n", 0, vm.start()) + 1, var, False))
    literals.sort(key=lambda item: item[0])
    # A timeout set after the literal (srv.ReadHeaderTimeout = ...)
    # configures the server too, as long as it precedes the start call
    # and the value is non-zero. Offsets, not line numbers: an
    # assignment and the start call can share one line, and only the
    # assignment's position relative to the call decides.
    line_offsets = []
    _pos = 0
    for _line in code:
        line_offsets.append(_pos)
        _pos += len(_line) + 1
    assign_lines = {}
    for i, line in enumerate(code, 1):
        am = _TMO_ASSIGN_TIMEOUT.search(line)
        if am and _tmo_value_counts(am.group(3)):
            assign_lines.setdefault(
                am.group(1), line_offsets[i - 1] + am.start())
    configured_vars = {var for _, var, ht in literals if ht and var}
    bare_vars = {var for _, var, ht in literals if not ht and var}
    # A bare literal with no start call still fires at the literal —
    # unless its variable got a timeout assignment (it is configured,
    # just not started in this file).
    bare_literal_line = next(
        (lineno for lineno, var, ht in literals
         if not ht and var not in assign_lines),
        None)

    def recv_configured(recv, off):
        if recv in configured_vars:
            return True
        first_assign = assign_lines.get(recv)
        return first_assign is not None and first_assign < off

    def recv_of(line, match):
        """Receiver word before a call match (None when unqualified)."""
        rm = re.search(r"(\w+)\.\s*$", line[:match.start()])
        return rm.group(1) if rm else None

    # An unqualified ListenAndServe is only http's when the file
    # imports net/http without an alias (a dot-import counts); with
    # no import — or an aliased import — it is a local helper.
    plain_http_import = alias == "http" and bool(
        _TMO_HTTP_IMPORT.search(blanked))
    # One finding per file, at the server-start line: prefer a bare
    # ListenAndServe / Serve call, fall back to the bare Server
    # literal. A call on a configured server's variable stays silent;
    # a bare `Serve` on an unknown receiver is too generic to blame
    # (any type can have a Serve method), so only a known bare Server
    # variable or the net/http package call counts there.
    target = bare_literal_line
    for i, line in enumerate(code, 1):
        # Blank a ListenAndServe/Serve declaration on this line, but
        # keep scanning the rest of it: a real call after the
        # declaration (same line, body or semicolon) must still fire.
        line = _TMO_FUNC_DECL.sub("", line)
        found = False
        for lm in _TMO_LISTEN.finditer(line):
            recv = recv_of(line, lm)
            if recv is None:
                if plain_http_import:
                    found = True
                    break
                continue
            if recv in pkg_names or not recv_configured(
                    recv, line_offsets[i - 1] + lm.start()):
                found = True
                break
        if not found:
            for sm in _TMO_SERVE.finditer(line):
                recv = recv_of(line, sm)
                if recv is not None and (recv in pkg_names
                                         or recv in bare_vars):
                    found = True
                    break
        if found:
            target = i
            break
    if target is None:
        return []
    return [ctx.hit(
        "TMO001", "medium",
        "Go HTTP server with no timeouts (Slowloris)", target,
        "http.ListenAndServe runs with zero read/write timeouts, so a "
        "client that dribbles request headers holds a connection "
        "forever (Slowloris): a handful of slow clients exhausts the "
        "server. (Heuristic.)",
        "Serve with an http.Server that sets ReadHeaderTimeout (or "
        "ReadTimeout), e.g. &http.Server{Addr: addr, "
        "Handler: h, ReadHeaderTimeout: 5 * time.Second}.")]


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
    elif ctx.lang == "rb":
        text = "\n".join(ctx.lines)
        if "ERB" not in text and "render" not in text:
            return out
        # _rb_call_args on comment-stripped lines (the EVAL004/SQLI005
        # pattern), so <%= ... %> sinks in .erb templates are seen too.
        # A sink named inside a string literal is skipped via _in_string
        # (the _assign_match pattern), so a quoted example stays silent.
        # Note: literal-stripping is NOT used here — _rb_string_spans
        # misreads an ERB <%= tag as a %-literal and would blank the
        # whole sink.
        for i in range(1, len(ctx.lines) + 1):
            code = _code_line(ctx.lines[i - 1], "rb")
            hit = False
            # ERB.new(<dynamic>).result — the template itself is the
            # first argument; _dynamic_arg judges it. A literal template
            # that merely interpolates a value stays silent: the
            # template is fixed, only the data varies.
            for _m, args in _rb_call_args(ctx, i, r"\bERB\.new"):
                if _in_string(code, _m.start(), "rb"):
                    continue
                if _dynamic_arg(ctx, args, i):
                    hit = True
                    break
            if not hit:
                # render inline: <dynamic> — paren or command style.
                # Only the inline: value is the template; other render
                # forms (:show, "name", json:, plain:) name fixed
                # templates and are not sinks.
                for _m, args in _rb_call_args(ctx, i, r"\brender\b"):
                    if _in_string(code, _m.start(), "rb"):
                        continue
                    m_inline = re.search(r"\binline\s*:\s*(.+)", args)
                    if not m_inline:
                        continue
                    value = _first_arg(m_inline.group(1)).strip()
                    if _dynamic_arg(ctx, value, i):
                        hit = True
                        break
            if hit:
                out.append(ctx.hit(
                    "SSTI001", "high",
                    "Server-side template injection (input used as "
                    "template)", i, _SSTI_WHY, _SSTI_FIX))
        return out
    elif ctx.lang == "rs":
        text = "\n".join(ctx.lines)
        low = text.lower()
        if "tera" not in low and "handlebars" not in low:
            return out
        # Tera::one_off(tpl, ...) / tera.render_str(tpl, ...) /
        # handlebars.render_template(tpl, ...) — the template itself
        # is the first argument. render("name", ...) names a fixed
        # template on disk and is not a sink. The judgement mirrors
        # _sqli_rs: a literal template stays silent; a tainted
        # variable, a format!-built template, a +-concatenated one,
        # or a variable built that way before the sink fires.
        sink = (r"(?:\bTera\s*::\s*one_off|\.\s*render_str"
                r"|\brender_template)")
        for i, line in enumerate(ctx.lines, 1):
            code = _code_line(line, "rs")
            if not any(not _in_string(code, m.start(), "rs")
                       for m in re.finditer(sink, code)):
                continue
            for args in _iter_call_args(ctx.lines, i, sink):
                first = _first_arg(args).strip()
                if is_string_literal(first):
                    continue
                taint_var, taint_src = ctx.flow(first, i)
                first_bare = first.lstrip("&").strip()
                # content-preserving views of a formatted variable:
                # q.as_str()
                m_view = re.match(
                    r"^([A-Za-z_]\w*)\s*\.\s*(?:as_str|as_ref)\s*\(\s*\)$",
                    first_bare)
                if m_view:
                    first_bare = m_view.group(1)
                # A direct format! counts only when it interpolates:
                # format!("...") with no {} is a fixed template.
                fmt_direct = False
                if "format!" in first:
                    m_fmt = re.search(
                        r'format!\s*\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"', first)
                    fmt_direct = (bool(m_fmt and "{" in m_fmt.group(1))
                                  or taint_var is not None
                                  or taint_src is not None)
                dynamic = (fmt_direct
                           or re.search(
                               r'"\s*\+\s*|\+\s*"|'
                               r'\.(?:to_string|to_owned)\s*\(\s*\)\s*\+',
                               first) is not None
                           or first_bare in ctx.formatted_asof(i))
                if dynamic or taint_var or taint_src:
                    out.append(ctx.hit(
                        "SSTI001", "high",
                        "Server-side template injection (input used as "
                        "template)", i, _SSTI_WHY, _SSTI_FIX))
                    break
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
_COOKIE_SAMESITE_WHY = ("Without a SameSite flag the cookie is sent on "
                        "cross-site requests, so a CSRF attack can ride "
                        "the victim's session; SameSite=None additionally "
                        "requires Secure, or the cookie also travels over "
                        "plain HTTP.")


def rule_COOKIE001(ctx):
    """Cookies set without HttpOnly / Secure / SameSite (explicit off,
    or not mentioned)."""
    out = []
    if ctx.lang == "rs":
        rs_code = [_code_line(l, "rs") for l in ctx.lines]
        for i, code in enumerate(rs_code, 1):
            if re.search(r"\.\s*http_only\s*\(\s*false\s*\)", code):
                out.append(ctx.hit(
                    "COOKIE001", "medium", "Cookie HttpOnly explicitly off",
                    i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-1004"))
                continue
            if re.search(r"\.\s*secure\s*\(\s*false\s*\)", code):
                out.append(ctx.hit(
                    "COOKIE001", "medium", "Cookie Secure explicitly off",
                    i, _COOKIE_WHY, _COOKIE_FIX, cwe="CWE-614"))
                continue
            is_cookie_build = bool(
                re.search(r"\bCookie\s*::\s*(?:build|new)\s*\(", code))
            is_set_cookie_hdr = bool(re.search(
                r"\.\s*header\s*\(\s*(?:(?i:['\"]set-cookie['\"])|"
                r"(?:\w+::)*SET_COOKIE\b)", code))
            if not (is_cookie_build or is_set_cookie_hdr):
                continue
            stmt_parts = []
            for j in range(i - 1, min(len(rs_code), i + 7)):
                stmt_parts.append(rs_code[j])
                if (";" in rs_code[j] or ".finish(" in rs_code[j]
                        or ".build(" in rs_code[j]):
                    break
            stmt = "\n".join(stmt_parts)
            if re.search(
                    r"\.\s*(?:http_only|secure)\s*\(\s*false\s*\)", stmt):
                continue  # explicit-off line in chain reports on its own line
            if is_cookie_build:
                has_http_only = bool(
                    re.search(r"\.\s*http_only\s*\(\s*true\s*\)", stmt))
            else:
                has_http_only = "httponly" in stmt.lower()
            if not has_http_only:
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set without HttpOnly flag", i,
                    _COOKIE_WHY + " (Heuristic: flags configured elsewhere "
                    "are not seen by this check.)", _COOKIE_FIX,
                    cwe="CWE-1004"))
        return out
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
        if heuristic:
            # SameSite (issue #477): a cookie with HttpOnly and Secure
            # but no SameSite is still sent on cross-site requests.
            # SameSite=None without Secure is worse still — the cookie
            # then travels over plain HTTP too.
            if re.search(
                    r"(?i)samesite['\"]?\s*(?::|=>|=)\s*['\"]?none\b",
                    line) and not (
                    re.search(
                        r"(?i)secure['\"]?\s*(?::|=>|=)\s*true", line)
                    or re.search(r"(?i);\s*secure\b", line)):
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set with SameSite=None without Secure flag",
                    i, _COOKIE_SAMESITE_WHY, _COOKIE_FIX, cwe="CWE-352"))
            elif "samesite" not in low:
                out.append(ctx.hit(
                    "COOKIE001", "medium",
                    "Cookie set without SameSite flag", i,
                    _COOKIE_SAMESITE_WHY + " (Heuristic: options set on "
                    "a following line are not seen by this check.)",
                    _COOKIE_FIX, cwe="CWE-352"))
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

def _is_lone_ok_expr(body):
    """True when `body` is a single `Ok(...)` expression (issue #702).

    String literals are blanked first so a `;` inside one cannot hide a
    second statement. The paren opened by `Ok(` must close on the last
    character: `Ok(a) + Ok(b)` and `Ok(x); Err(y)` are not a lone `Ok`.
    """
    body = _STR_LIT.sub('""', body).strip()
    if body.endswith(";"):
        body = body[:-1].strip()
    if not body.startswith("Ok(") or ";" in body:
        return False
    depth = 0
    for idx, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx == len(body) - 1
    return False


def _rs_accept_all_verifier_lines(lines):
    """1-based lines of `verify_server_cert` fns whose body is a lone
    `Ok(...)` — a rustls accept-anything verifier (issue #702).

    `_function_spans` is comment-stripped, so a commented-out fn never
    matches, and a verifier that does real work (a check, an `Err`, a
    second statement) stays silent.
    """
    out = []
    for name, start, end, _params in _function_spans(lines, "rs"):
        if name != "verify_server_cert":
            continue
        joined = "\n".join(lines[start:end + 1])
        brace = joined.find("{")
        if brace < 0:
            continue
        body = joined[brace + 1:joined.rfind("}")]
        body = "\n".join(
            _strip_line_comment(ln, ("//",), "rs")
            for ln in body.split("\n"))
        if _is_lone_ok_expr(body):
            out.append(start + 1)
    return out


def rule_TLS003(ctx):
    """Cert validation disabled via CERT_NONE / unverified context /
    VERIFYHOST=0 / NODE_TLS_REJECT_UNAUTHORIZED=0 (TLS001's siblings),
    plus Rust: openssl `set_verify(SslVerifyMode::NONE)` and a rustls
    custom verifier whose `verify_server_cert` body is a lone `Ok(...)`."""
    pats = {
        "js": [r"process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*"
               r"['\"]?0['\"]?",
               r"strictSSL\s*:\s*false"],
        "py": [r"ssl\.CERT_NONE\b", r"_create_unverified_context\s*\(",
               r"check_hostname\s*=\s*False"],
        "php": [r"(?i)CURLOPT_SSL_VERIFYHOST\s*,\s*(0|false)\b",
                r"['\"]verify['\"]\s*=>\s*false"],
        # Ruby (issue #358): HTTParty/RestClient `verify: false`, Faraday
        # `ssl: { verify: false }` / `ssl: { verify_mode: VERIFY_NONE }`
        # and `URI.open` / OpenURI `ssl_verify_mode: VERIFY_NONE`. The
        # `.verify_mode = VERIFY_NONE` assignment stays TLS001's finding.
        "rb": [r"verify\s*:\s*false",
               r"verify_mode\s*:\s*OpenSSL::SSL::VERIFY_NONE\b",
               r"ssl_verify_mode\s*:\s*OpenSSL::SSL::VERIFY_NONE\b"],
        # Rust (issue #702): the openssl crate's explicit "accept
        # anything" switch. The rustls half is a body check below, not a
        # pattern: a `dangerous()` + custom-verifier install stays silent
        # on its own, because a verifier that actually validates is
        # legitimate — only the accept-all body is flagged.
        "rs": [r"set_verify\s*\(\s*SslVerifyMode::NONE\b"],
    }
    why = ("CERT_NONE, unverified SSL contexts, VERIFYHOST=0 and friends "
           "switch off the check that proves you are talking to the real "
           "server — every HTTPS call becomes interceptable (MITM), the "
           "same hole as verify=False.")  # loophalt: skip=TLS001
    fix = ("Validate certificates: use the default SSL context "
           "(CERT_REQUIRED + hostname checking), keep VERIFYPEER on and "
           "VERIFYHOST=2, and never ship NODE_TLS_REJECT_UNAUTHORIZED=0.")
    if ctx.lang == "rb":
        # Like TLS001's Ruby branch: match against comment-stripped code
        # and skip matches inside string literals, so a commented-out or
        # quoted `verify: false` stays silent.
        findings = []
        source = _rb_hash_code(ctx.lines)
        spans = _rb_string_spans(source)
        seen_lines = set()
        for pat in pats["rb"]:
            for match in re.finditer(pat, source):
                if any(start <= match.start() < end
                       for start, end, _interp in spans):
                    continue
                line = source.count("\n", 0, match.start()) + 1
                if line not in seen_lines:
                    findings.append(ctx.hit(
                        "TLS003", "high",
                        "TLS certificate validation disabled (CERT_NONE / unverified)",
                        line, why, fix))
                    seen_lines.add(line)
        return findings
    if ctx.lang == "rs":
        findings = regex_rule(
            ctx, "TLS003", "high",
            "TLS certificate validation disabled (CERT_NONE / unverified)",
            {"rs": pats["rs"]}, why, fix)
        for lineno in _rs_accept_all_verifier_lines(ctx.lines):
            findings.append(ctx.hit(
                "TLS003", "high",
                "TLS certificate validation disabled (CERT_NONE / unverified)",
                lineno, why, fix))
        return findings
    return regex_rule(
        ctx, "TLS003", "high",
        "TLS certificate validation disabled (CERT_NONE / unverified)",
        pats, why, fix)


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


def rule_TLS005(ctx):
    """C# TLS certificate validation disabled."""
    # Comment-stripped lines, so a callback named only in a comment
    # stays silent (issue #42).
    pats = [
        # handler.ServerCertificateCustomValidationCallback = (...) => true;
        # ServicePointManager.ServerCertificateValidationCallback += (...) => true;
        r"ServerCertificateCustomValidationCallback[^;\n]{0,200}=>\s*true\b",
        r"ServerCertificateValidationCallback[^;\n]{0,200}=>\s*true\b",
        # ... = delegate { return true; } — the pre-lambda spelling.
        r"ServerCertificateCustomValidationCallback\s*=\s*delegate\s*\{[^}]{0,200}return\s+true\b",
        # HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        # accepts any certificate by construction.
        r"DangerousAcceptAnyServerCertificateValidator\b",
    ]
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        for pat in pats:
            if re.search(pat, code):
                out.append(ctx.hit(
                    "TLS005", "high",
                    "C# TLS certificate validation disabled", i,
                    "Disabling certificate validation opens every HTTPS "
                    "call to man-in-the-middle interception and credential "
                    "theft.",
                    "Keep verification enabled; pin or properly provision "
                    "CA certs instead of disabling the check."))
                break  # one finding per line per rule
    return out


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
    "rb": r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*[^;\n]*"
          r"(request\.headers\[['\"]Origin['\"]\]|"
          r"(?:request\.)?env\[['\"]HTTP_ORIGIN['\"]\])",
}

_CORS_CRED = {
    "js": r"credentials\s*:\s*true",
    "py": r"(?i)(supports_credentials\s*=\s*True|allow_credentials\s*=\s*"
          r"True|CORS_ALLOW_CREDENTIALS\s*=\s*True)",
    "go": r"AllowCredentials\s*:\s*true",
    "php": r"(?i)Access-Control-Allow-Credentials['\"]?\s*:\s*true",
    "rb": r"(?i)(Access-Control-Allow-Credentials['\"]?\s*\]?\s*=\s*"
          r"['\"]true['\"]|credentials\s*:\s*true)",
}

_CORS_WILD = {
    "js": r"(origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin"
          r"['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"])",
    "py": r"(allow_origins\s*=\s*\[[^\]]*\*|origins\s*=\s*['\"]\*['\"]|"
          r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True)",
    "go": r"(AllowedOrigins\s*:\s*\[\]string\{\s*\"\*\"|"
          r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*)",
    "php": r"Access-Control-Allow-Origin:\s*\*",
    "rb": r"(Access-Control-Allow-Origin['\"]?\s*\]?\s*[,=:]\s*['\"]\*['\"]|"
          r"origins\s+['\"]\*['\"])",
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

_RB_HEREDOC_OPEN = re.compile(
    r"(?<![\w)\]}])<<(?P<indent>[-~]?)(?P<quote>['\"]?)"
    r"(?P<marker>[A-Za-z_]\w*)(?P=quote)")

_RB_SHORTHAND_INTERP = re.compile(
    r"(?<!\\)#(@@?[A-Za-z_]\w*|\$[A-Za-z_]\w*)")


def _rb_has_shorthand_interp(text):
    """True if text holds live Ruby shorthand interpolation (#@var/#$var)."""
    return _RB_SHORTHAND_INTERP.search(text) is not None


def _rb_single_static_string(args):
    """True if args is exactly one Ruby string/percent literal, static.

    A double-quoted (or bare %() / backtick) literal with no live
    #{...} or #@... interpolation is a fixed value, as is any
    single-quoted / %q literal. Concatenation ("a" + x) is not one
    literal, so it is not static — is_string_literal() is fooled by
    it (it starts and ends with a quote).
    """
    a = args.strip().rstrip(";").strip()
    spans = _rb_string_spans(a)
    if len(spans) != 1:
        return False
    s, e, interp = spans[0]
    if s != 0 or e != len(a):
        return False
    if not interp:
        return True
    inner = a[s:e]
    return not _rb_has_live_interp(inner) \
        and not _rb_has_shorthand_interp(inner)


def _rb_static_scalar(expr):
    """True if expr is a fixed Ruby value: static string, number,
    nil/true/false, or a constant-result ternary (possibly parenthesised)."""
    e = expr.strip()
    if not e:
        return False
    if _rb_single_static_string(e):
        return True
    if re.fullmatch(r"[0-9][0-9_]*(\.[0-9_]+)?", e):
        return True
    if e in ("nil", "true", "false"):
        return True
    if e.startswith("(") and e.endswith(")"):
        return _rb_static_scalar(e[1:-1])
    return _rb_constant_result(e)


def _rb_constant_result(args):
    """True if args is a ternary picking between two fixed values.

    `%w[inline attachment].include?(params[:mode]) ? 'inline'
    : 'attachment'` always yields a literal, whatever the user sent,
    so it stays silent — the validation, not the value, is tainted.
    """
    a = args.strip().rstrip(";").strip()
    spans = _rb_string_spans(a)
    in_span = [False] * len(a)
    for s, e, _i in spans:
        for p in range(s, e):
            in_span[p] = True
    depth = 0
    q = None
    for p, ch in enumerate(a):
        if in_span[p]:
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0 and q is None:
            # Method names end in '?' too (include?); a ternary '?'
            # is followed by a value, not '(' or '.' or '::'.
            nxt = a[p + 1:p + 2]
            if nxt and nxt not in "(.:":
                q = p
        elif ch == ":" and depth == 0 and q is not None \
                and a[p + 1:p + 2] != ":" and a[p - 1:p] != ":":
            return _rb_static_scalar(a[q + 1:p]) \
                and _rb_static_scalar(a[p + 1:])
    return False


def _rb_collect_rhs(code_lines, masked_lines, orig_lines, line_idx, col):
    """Collect a Ruby assignment RHS starting at (line_idx, col).

    code_lines/masked_lines are parallel (same line count and lengths):
    code has comments stripped and heredoc bodies masked, masked also
    blanks string contents but keeps live #{...} code. The RHS runs
    across continuation lines and heredoc bodies until the expression
    is complete. Returns (rhs_code, rhs_masked, end_idx).
    """
    parts_code = [code_lines[line_idx][col:]]
    parts_masked = [masked_lines[line_idx][col:]]
    idx = line_idx
    while _rb_rhs_incomplete(parts_code, parts_masked, orig_lines,
                             line_idx):
        idx += 1
        if idx >= len(code_lines):
            break
        parts_code.append(code_lines[idx])
        parts_masked.append(masked_lines[idx])
    return "\n".join(parts_code), "\n".join(parts_masked), idx


def _rb_rhs_incomplete(parts_code, parts_masked, orig_lines, start_idx):
    """True if a collected RHS still runs on (continuation/heredoc).

    parts_code/parts_masked are the RHS lines collected so far, in
    order, starting at start_idx (0-based) in orig_lines.
    """
    text_code = "\n".join(parts_code)
    if not text_code.strip():
        return True  # value starts on the next line
    text_masked = "\n".join(parts_masked)
    # An open heredoc keeps the value running until its terminator
    # line (checked against the original lines: the terminator is
    # blanked in the masked text).
    pending = []
    for off, line in enumerate(text_masked.split("\n")):
        if pending:
            marker, allow_indent = pending[0]
            raw = orig_lines[start_idx + off].rstrip("\r\n")
            term = raw.lstrip(" \t") if allow_indent else raw
            if term == marker:
                pending.pop(0)
            continue
        for m in _RB_HEREDOC_OPEN.finditer(line):
            pending.append((m.group("marker"), bool(m.group("indent"))))
    if pending:
        return True
    # Unbalanced brackets (counted on masked text, where string
    # contents cannot fake one), or a trailing operator/comma, mean
    # the expression continues on the next line.
    depth = 0
    for ch in text_masked:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
    if depth > 0:
        return True
    return text_code.strip()[-1] in ",+-*/%&|^?:.\\="


def _crlf001_rb(ctx, why, fix):
    """Ruby response-header assignments (CRLF001).

    Works on masked text — string contents blanked, live #{...} code
    kept — so a sink named inside a string or a comment is silent and
    literal text can never taint. The RHS is collected across
    continuation lines and heredoc bodies before taint is checked, and
    compound writes (||=, &&=, +=) count as writes.
    """
    out = []
    code = _rb_mask_regex_literals(
        _rb_mask_heredoc_bodies("\n".join(ctx.lines)))
    masked = _rb_mask_string_contents(code)
    code_lines = code.split("\n")
    masked_lines = masked.split("\n")
    sink = re.compile(
        r"(?<![\w.])(?:(?:response|self)\s*\.\s*)?headers\s*\[[^\]]*\]"
        r"\s*(?:\|\|=|&&=|\+=|=(?![=>~]))")
    # NOTE: no trailing \s* — in masked text a blanked string is all
    # spaces, so trailing whitespace would swallow the RHS itself.
    skip_until = 0
    for i, mline in enumerate(masked_lines, 1):
        if i <= skip_until:
            continue
        m = sink.search(mline)
        if not m:
            continue
        rhs_code, rhs_masked, end_i = _rb_collect_rhs(
            code_lines, masked_lines, ctx.lines, i - 1, m.end())
        skip_until = end_i
        if _rb_single_static_string(rhs_code) \
                or _rb_constant_result(rhs_code):
            continue  # fixed value, or a validated pick of fixed values
        taint_var, taint_src = ctx.flow(rhs_masked, i)
        if not (taint_var or taint_src):
            # "#@path": shorthand interpolation is blanked with the
            # string it sits in, so check the raw RHS for it.
            taint_var, taint_src = _rb_interp_flow(ctx, rhs_code, i)
        if taint_var or taint_src:
            out.append(ctx.hit(
                "CRLF001", "medium",
                "HTTP header injection (value from user input)", i,
                why, fix,
                taint=_taint_note(taint_var, taint_src, "header")))
    return out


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
    if ctx.lang == "rb":
        return _crlf001_rb(ctx, why, fix)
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
# CRLF002 — PHP mail() header injection
# ---------------------------------------------------------------------------

_MAIL_SINK = re.compile(r"(?<![\w>:])mail\s*\(")


def _php_mail_dynamic(arg):
    """True when a mail() argument is built from a variable.

    Concatenation with a variable (`"From: " . $from`, `$from . "\r\n"`)
    or interpolation of a variable inside a double-quoted string
    (`"From: $from"` — single-quoted strings never interpolate in PHP).
    A concatenation of two literals (`"a" . "b"`) is not dynamic, and
    neither is a `$` that cannot start a variable (`"Price: $5"`).
    """
    if re.search(r"\.\s*\$[A-Za-z_{]|\$[A-Za-z_]\w*\s*\.", arg):
        return True
    return re.search(r'"[^"\n]*\$[A-Za-z_{]', arg) is not None


def rule_CRLF002(ctx):
    """PHP mail() header injection via a user-controlled argument.

    mail()'s 4th argument ($additional_headers) is written verbatim
    into the SMTP message headers, and CR/LF in $to/$subject splits
    headers too — so a tainted or variable-built headers string, or a
    CR/LF escape concatenated into $to/$subject, lets an attacker
    inject Bcc: / Content-Type: headers (CWE-113). A fixed literal
    headers string stays silent, as do calls with fewer than four
    arguments and no CR/LF in $to/$subject.
    """
    if ctx.lang != "php":
        return []
    out = []
    why = ("mail()'s $additional_headers argument is written verbatim "
           "into the SMTP message headers, and CR/LF in $to or $subject "
           "splits headers too — an attacker who controls any of them "
           "injects whole new headers (Bcc:, Content-Type:) and turns "
           "the application into a spam relay or a phishing sender.")
    fix = ("Never build mail() headers from user input: use a fixed "
           "From:/Reply-To: or an allowlist, and strip or reject CR and "
           "LF in $to, $subject and any header value before calling "
           "mail().")
    for i, line in enumerate(ctx.lines, 1):
        # Comment stripping comes first, so a sink named only in a
        # comment stays silent.
        code = _strip_line_comment(line, ("//", "#"))
        matches = list(_MAIL_SINK.finditer(code))
        if not matches:
            continue
        # _iter_call_args yields one argument string per mail( match on
        # the raw line, in order — including matches inside strings —
        # so only process the yields of matches that are real code.
        real_idx = [j for j, m in enumerate(matches)
                    if not _in_string(code, m.start(), "php")]
        if not real_idx:
            continue
        yields = list(_iter_call_args(ctx.lines, i, r"(?<![\w>:])mail"))
        for j in real_idx:
            if j >= len(yields):
                continue
            args = yields[j]
            parts = _split_top_level_args(args)
            if not parts:
                continue
            hit_taint = None
            # 4th argument: $additional_headers.
            if len(parts) >= 4:
                headers = parts[3].strip()
                # is_string_literal() treats "From: $from" as a
                # literal (it only rejects ${...}), so interpolation
                # must be excluded explicitly.
                if not (is_string_literal(headers)
                        and "$" not in headers):
                    taint_var, taint_src = ctx.flow(headers, i)
                    if (taint_var or taint_src
                            or _php_mail_dynamic(headers)):
                        hit_taint = (taint_var, taint_src)
            # 1st/2nd arguments: $to/$subject — only when a CR/LF
            # escape (inside a double-quoted string; single quotes do
            # not interpret \r\n) is concatenated into them.
            if hit_taint is None:
                for idx in (0, 1):
                    if idx >= len(parts):
                        continue
                    arg = parts[idx]
                    if not re.search(r'"[^"\n]*\\[rn]', arg):
                        continue
                    taint_var, taint_src = ctx.flow(arg, i)
                    if (taint_var or taint_src
                            or _php_mail_dynamic(arg)):
                        hit_taint = (taint_var, taint_src)
                        break
            if hit_taint is not None:
                taint_var, taint_src = hit_taint
                out.append(ctx.hit(
                    "CRLF002", "high",
                    "PHP mail() header injection (user-controlled "
                    "mail argument)", i,
                    why, fix,
                    taint=_taint_note(taint_var, taint_src, "mail()")))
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
        if _gated_search(_CMP_SAFE, line):
            continue
        m = _gated_search(r"(?<![=!<>])={2,3}(?![=])", line)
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
            "subtle.ConstantTimeCompare (Go), "
            "ActiveSupport::SecurityUtils.secure_compare (Ruby)."))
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
    """Ruby Marshal.load / YAML.load / Oj.load on dynamic data."""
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
        # Oj.load / Oj.object_load in :auto / :object mode reconstructs
        # arbitrary Ruby objects from JSON ^# class tags — the same hole
        # as Marshal.load. :strict / :compat modes never instantiate
        # objects, and Oj.strict_load is always safe, so those stay
        # silent; a literal JSON string is inert.
        for m, args in _rb_call_args(
                ctx, i, r"\bOj\.(load|object_load|strict_load)"):
            name = "Oj." + m.group(1)
            if m.group(1) == "strict_load":
                continue
            if re.search(r"\bmode\s*:\s*:(strict|compat)\b", args):
                continue  # JSON-compatible modes never revive objects
            first = _first_arg(args)
            if not _rb_interp_present(first) \
                    and _is_constant_payload(first):
                continue  # Oj.load on a constant string: inert
            taint_var, taint_src = ctx.flow(first, i)
            if taint_var or taint_src:
                out.append(ctx.hit(
                    "DESER003", "high",
                    f"{name} on user-controlled input", i,
                    f"{name} in :auto / :object mode reconstructs "
                    "arbitrary Ruby objects from JSON ^# class tags — "
                    "crafted JSON becomes object instantiation.",
                    "Parse untrusted JSON with Oj.strict_load, or "
                    "Oj.load with mode: :strict / :compat.",
                    taint=_taint_note(taint_var, taint_src, name)))
            else:
                out.append(ctx.hit(
                    "DESER003", "medium",
                    f"{name} on dynamic data", i,
                    f"{name} in :auto / :object mode reconstructs "
                    "arbitrary Ruby objects from JSON ^# class tags — "
                    "code execution if the data is ever attacker-"
                    "controlled.",
                    "Parse untrusted JSON with Oj.strict_load, or "
                    "Oj.load with mode: :strict / :compat."))
    return out


def rule_DESER004(ctx):
    """C# BinaryFormatter.Deserialize on dynamic data."""
    out = []
    # Like DESER001's Java branch: the formatter type must be in the
    # file, then every .Deserialize() call on it is a sink — the
    # receiver variable itself carries no type information here.
    if not any("BinaryFormatter" in l for l in ctx.lines):
        return out
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        args = call_args(code, r"\.Deserialize")
        if args is None:
            continue
        first = _first_arg(args).strip()
        if _is_constant_payload(first):
            continue  # constant stream: inert
        taint_var, taint_src = ctx.flow(first, i)
        if taint_var or taint_src:
            out.append(ctx.hit(
                "DESER004", "high",
                "BinaryFormatter.Deserialize on user-controlled input", i,
                "BinaryFormatter deserialization of attacker-controlled "
                "bytes is arbitrary code execution — a crafted payload "
                "runs code during deserialization, before validation "
                "can happen.",
                "Never deserialize untrusted data with BinaryFormatter. "
                "Use System.Text.Json or another safe format instead.",
                taint=_taint_note(taint_var, taint_src, "Deserialize")))
        else:
            out.append(ctx.hit(
                "DESER004", "medium",
                "BinaryFormatter.Deserialize on dynamic data", i,
                "BinaryFormatter deserialization of data of unknown "
                "origin is arbitrary code execution if the data is ever "
                "attacker-controlled.",
                "Never deserialize untrusted data with BinaryFormatter. "
                "Use System.Text.Json or another safe format instead."))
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


def _py_call_args_guarded(ctx, start_line, func_pat):
    """Yield (callee, args) for func_pat(...) calls starting on
    start_line, skipping matches inside string literals or comments.

    _iter_call_args collects a call across physical lines but scans
    the raw line, so a sink named only in a comment or a string would
    yield too; the comment-stripped line decides which matches are
    real, and the two finditer passes run in the same order, so the
    yielded argument lists zip onto the real matches.
    """
    line = ctx.lines[start_line - 1]
    code = _strip_line_comment(line, ("#",), "py")
    good = {m.start(): m.group(0)
            for m in re.finditer(func_pat + r"\s*\(", code)
            if not _in_string(code, m.start(), "py")}
    if not good:
        return
    raw = list(re.finditer(func_pat + r"\s*\(", line))
    args_list = list(_iter_call_args(ctx.lines, start_line, func_pat))
    for m, args in zip(raw, args_list):
        if m.start() in good:
            yield good[m.start()], args


def _go_call_args_guarded(ctx, start_line, func_pat):
    """Yield (callee, args) for func_pat(...) calls starting on
    start_line, skipping matches inside string literals or comments.

    The Go twin of _py_call_args_guarded: _code_line strips // comments
    (positions before the comment are unchanged, so the two finditer
    passes zip onto the same offsets) and _in_string covers string
    literals (and // comments) for the match start.
    """
    line = ctx.lines[start_line - 1]
    code = _code_line(line, "go")
    good = {m.start(): m.group(0)
            for m in re.finditer(func_pat + r"\s*\(", code)
            if not _in_string(code, m.start(), "go")}
    if not good:
        return
    raw = list(re.finditer(func_pat + r"\s*\(", line))
    args_list = list(_iter_call_args(ctx.lines, start_line, func_pat))
    for m, args in zip(raw, args_list):
        if m.start() in good:
            yield good[m.start()], args


# Go mass assignment (issue #714): a variable or declared type whose name
# marks a dedicated input struct — the DTO only carries the permitted
# fields, so binding into it is the safe shape.
_MASS001_GO_DTO_RE = re.compile(r"(?i)(?:request|dto|input|form|payload)")
# A request body as a json.NewDecoder argument (mirrors the Go taint
# source at TAINT_SOURCES["go"]).
_MASS001_GO_BODY_RE = r"(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)"


def _mass001_go_declared_type(ctx, var, upto):
    """Declared struct type of `var` from a `var x T` / `x := T{...}` /
    `x := new(T)` line before `upto` in the enclosing function, else
    None. A `var xs []T` slice has no single type and returns None."""
    start = 0
    for idx in range(upto - 2, -1, -1):
        if _GO_FUNC_START_RE.match(_code_line(ctx.lines[idx], "go")):
            start = idx + 1
            break
    found = None
    name = re.escape(var)
    for idx in range(start, upto - 1):
        code = _code_line(ctx.lines[idx], "go")
        m = re.search(r"\bvar\s+" + name + r"\s+\*?\s*([A-Za-z_][\w.]*)",  # loophalt: skip=REDOS002
                      code)
        if m:
            found = m.group(1)
            continue
        m = re.search(r"\b" + name + r"\s*:=\s*&?\s*([A-Za-z_][\w.]*)\s*\{",  # loophalt: skip=REDOS002
                      code)
        if m:
            found = m.group(1)
            continue
        m = re.search(r"\b" + name + r"\s*:=\s*new\s*\(\s*([A-Za-z_][\w.]*)",  # loophalt: skip=REDOS002
                      code)
        if m:
            found = m.group(1)
    return found


def _mass001_go_body_bytes(ctx, expr, lineno):
    """True if `expr` is request-body bytes: tainted via ctx.flow, or a
    variable assigned from a request-body read. ctx.flow does not
    resolve multi-value assignments (body, _ := io.ReadAll(r.Body)),
    so the enclosing function is scanned directly for an assignment of
    the variable from a `.Body` read as a fallback."""
    taint_var, taint_src = ctx.flow(expr, lineno)
    if taint_var or taint_src:
        return True
    bare = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", expr)
    if not bare:
        return False
    var = bare.group(1)
    start = 0
    for idx in range(lineno - 2, -1, -1):
        if _GO_FUNC_START_RE.match(_code_line(ctx.lines[idx], "go")):
            start = idx + 1
            break
    for idx in range(start, lineno - 1):
        code = _code_line(ctx.lines[idx], "go")
        if (re.search(r"\b" + re.escape(var) + r"\s*[,=:]", code)
                and ".Body" in code):
            return True
    return False


def rule_MASS001(ctx):
    """Rails mass assignment — model construction/update with raw params."""
    out = []
    if ctx.lang == "py":
        # Python (issue #364): Django / Flask / SQLAlchemy mass
        # assignment — Model(**request.<source>),
        # Model.objects.create(**request.<source>) and
        # model.update(request.<source>). Only a **-spread of raw
        # request data (or a tainted variable holding it) is mass
        # assignment: explicit-field construction
        # (User(name=request.form["name"])) picks the attributes
        # itself, and validated forms (form.save()) never reach a
        # model constructor. A mapping literal with explicit keys is
        # the same safe shape, so **{...} and .update({...}) stay
        # silent, as do a sink-shaped call in a comment or a string.
        for i, line in enumerate(ctx.lines, 1):
            for callee, args in _py_call_args_guarded(
                    ctx, i, r"(?:\b[A-Z][A-Za-z0-9_]*|\.create)"):
                for part in _split_top_level_args(args):
                    part = part.strip()
                    if not part.startswith("**"):
                        continue
                    spread = part[2:].strip()
                    if spread.startswith("{"):
                        continue  # **{...}: explicit keys
                    taint_var, taint_src = ctx.flow(spread, i)
                    if not (taint_var or taint_src):
                        continue
                    out.append(ctx.hit(
                        "MASS001", "high",
                        "Mass assignment with raw request data", i,
                        "Passing raw request data straight to a model "
                        "lets an attacker set any attribute the model "
                        "accepts — including admin flags — by adding it "
                        "to the request. Django and Flask have no "
                        "Strong Parameters equivalent, so the model "
                        "takes every submitted field.",
                        "Build the model from an explicit allowlist of "
                        "fields — User(name=request.POST['name']) — or "
                        "pass a Django form's cleaned_data / a DRF "
                        "serializer's validated_data, never "
                        "request.POST / request.form / request.data / "
                        "request.json wholesale.",
                        taint=_taint_note(
                            taint_var, taint_src,
                            callee.rstrip("(").strip().lstrip("."))))
                    break  # one finding per call
            for _callee, args in _py_call_args_guarded(
                    ctx, i, r"\.update"):
                first = _first_arg(args).strip()
                if first.startswith("{"):
                    continue  # .update({...}): explicit keys
                if first.startswith("**"):
                    spread = first[2:].strip()
                    if spread.startswith("{"):
                        continue
                    taint_var, taint_src = ctx.flow(spread, i)
                else:
                    taint_var, taint_src = ctx.flow(first, i)
                if not (taint_var or taint_src):
                    continue
                out.append(ctx.hit(
                    "MASS001", "high",
                    "Mass assignment with raw request data", i,
                    "Passing raw request data straight to a model "
                    "lets an attacker set any attribute the model "
                    "accepts — including admin flags — by adding it "
                    "to the request. Django and Flask have no "
                    "Strong Parameters equivalent, so the model "
                    "takes every submitted field.",
                    "Build the model from an explicit allowlist of "
                    "fields — User(name=request.POST['name']) — or "
                    "pass a Django form's cleaned_data / a DRF "
                    "serializer's validated_data, never "
                    "request.POST / request.form / request.data / "
                    "request.json wholesale.",
                    taint=_taint_note(taint_var, taint_src, "update")))
        return out
    if ctx.lang == "go":
        # Go (issue #714): gin ShouldBindJSON / Bind / ShouldBind and
        # json.NewDecoder(...).Decode / json.Unmarshal bind the whole
        # request body into a struct — if that struct is the GORM/DB
        # model, an attacker sets any field (e.g. "is_admin": true) by
        # adding it to the JSON. Go has no Strong Parameters equivalent,
        # so the model takes every submitted field. Binding into a
        # dedicated DTO/request struct (CreateUserRequest, ...Input,
        # ...Form, ...Payload — by variable or declared-type name)
        # stays silent: the DTO only carries the permitted fields and
        # the handler copies those onto the model. A decoder held in a
        # variable (dec := json.NewDecoder(r.Body)) counts the same as
        # the inline chain, and a sink named only in a comment or a
        # string stays silent.
        dec_vars = set()
        for line in ctx.lines:
            code = _code_line(line, "go")
            for m in re.finditer(
                    r"(?<![A-Za-z0-9_])(\w+)\s*(?::=|=)\s*json\.NewDecoder\s*\(\s*"
                    + _MASS001_GO_BODY_RE + r"\s*\)", code):
                if not _in_string(code, m.start(), "go"):
                    dec_vars.add(m.group(1))
        call_pat = (
            r"(?<![A-Za-z0-9_])(?:c|ctx)\.(?:ShouldBindJSON|ShouldBind|Bind)"
            r"|json\.NewDecoder\s*\(\s*" + _MASS001_GO_BODY_RE + r"\s*\)\s*\.Decode"
            r"|(?<![A-Za-z0-9_:])json\.Unmarshal")
        if dec_vars:
            call_pat += (r"|(?<![A-Za-z0-9_])(?:"
                         + "|".join(sorted(dec_vars)) + r")\.Decode")
        call_pat = "(?:" + call_pat + ")"
        for i, line in enumerate(ctx.lines, 1):
            for callee, args in _go_call_args_guarded(ctx, i, call_pat):
                is_unmarshal = "Unmarshal" in callee
                parts = _split_top_level_args(args)
                if is_unmarshal and len(parts) < 2:
                    continue
                if not parts:
                    continue
                data_arg = parts[0].strip() if is_unmarshal else None
                target_arg = (parts[1].strip() if is_unmarshal
                              else parts[0].strip())
                m = re.match(r"&\s*([A-Za-z_]\w*)", target_arg)
                if not m:
                    continue  # binding needs a pointer target
                var = m.group(1)
                if _MASS001_GO_DTO_RE.search(var):
                    continue
                dtype = _mass001_go_declared_type(ctx, var, i)
                if dtype and _MASS001_GO_DTO_RE.search(dtype):
                    continue
                if is_unmarshal and not _mass001_go_body_bytes(
                        ctx, data_arg, i):
                    continue
                sink_m = re.search(r"\.(\w+)\s*\($", callee)
                sink = sink_m.group(1) if sink_m else callee
                out.append(ctx.hit(
                    "MASS001", "high",
                    "Request body bound straight into a DB model", i,
                    "ShouldBindJSON / Bind / json.Decode / json.Unmarshal "
                    "decodes every JSON field of the request into the "
                    "struct — if that struct is the GORM/DB model, an "
                    "attacker sets any attribute the model accepts, "
                    "including admin flags, by adding it to the request. "
                    "Go has no Strong Parameters equivalent, so the model "
                    "takes every submitted field.",
                    "Bind into a dedicated input struct carrying only the "
                    "permitted fields — var req CreateUserRequest; "
                    "c.ShouldBindJSON(&req) — then copy those fields onto "
                    "the model, never bind the request body straight into "
                    "the model.",
                    taint=_taint_note(None, "request body", sink)))
        return out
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
    pats = {lang: [pat]
            for lang in ("js", "py", "go", "php", "rb", "cs", "rs",
                         "tf", "yaml", "docker")}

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


# Query-string parameter names that carry a credential. A URL such as
# https://api.example.com/data?api_key=<value> puts the credential in
# server access logs, browser history, Referer headers and shared links
# (CWE-598). The name set is _LOG_SENSITIVE plus the SEC001 key/token
# variants, anchored to a `?`/`&` and a `=` so `?page=` / `?q=` stay
# silent.
_SEC007_PARAM = re.compile(  # loophalt: skip=SEC005
    r"(?i)[?&](password|passwd|pwd|token|secret|api[_-]?key|apikey|"
    r"api[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|"
    r"client[_-]?secret|authorization|credential|private[_-]?key)=")

# Outbound HTTP client calls (the SSRF001 sink shapes, py + js only
# for the first version — go/php/cs/rb/rs are follow-ups, issue #571).
# The legacy `request(` shape is left out: its SSRF001 pattern only
# matches when the URL literal starts with http, which the param
# check below does not need.
_SEC007_SINKS = {
    "py": [r"requests\.(get|post|put|delete|request)\s*\(",
           r"httpx\.(get|post|put|delete|request|stream)\s*\(",
           r"urllib\.request\.urlopen\s*\("],
    "js": [r"(?<![\w.])fetch\s*\(",
           r"axios\.(get|post|request)\s*\(",
           r"(?<![\w.])https?\.(get|request)\s*\("],
}


def _sec007_url_expr(lines, sink_lineno, sink_prefix, url_arg):
    """URL expression behind a client call's first argument.

    A literal / concatenated / interpolated URL is returned as-is. A
    bare variable is resolved to its most recent assignment before the
    sink line (the sink line's own prefix is checked first, so
    `url = "..."; requests.get(url)` on one line works), so a URL
    built in a variable is still caught. Returns None when the
    argument is not a resolvable URL expression. The backward search
    is capped at 50 lines: the URL is virtually always built just
    above the call, and an unbounded scan would be quadratic on
    files full of client calls.
    """
    expr = url_arg.strip()
    if not expr:
        return None
    if _SEC007_PARAM.search(expr):
        return expr
    m = re.fullmatch(r"[A-Za-z_$][\w$.]*", expr)
    if not m:
        return None
    var = m.group(0)
    assign = re.compile(
        r"(?:^|[;{])\s*(?:const\s+|let\s+|var\s+)?"
        + re.escape(var) + r"\s*\+?=(?!=)\s*(.+)$")
    candidates = [sink_prefix]
    candidates.extend(reversed(lines[max(0, sink_lineno - 51):
                                     sink_lineno - 1]))
    for line in candidates:
        am = assign.search(line)
        if am:
            return am.group(1)
    return None


def rule_SEC007(ctx):
    """Credential sent in a URL query string (fixes #571)."""
    if ctx.lang not in _SEC007_SINKS:
        return []
    out = []
    for i, line in enumerate(ctx.lines, 1):
        for pat in _SEC007_SINKS[ctx.lang]:
            m = re.search(pat, line)
            if not m:
                continue
            fname = re.sub(r"\s*\($", "", m.group(0))
            args = call_args(line, re.escape(fname), lang=ctx.lang)
            if args is None:
                continue
            parts = _split_top_level_args(args)
            if not parts:
                continue
            url_expr = _sec007_url_expr(
                ctx.lines, i, line[:m.start()], parts[0])
            if url_expr is None:
                continue
            pm = _SEC007_PARAM.search(url_expr)
            if not pm:
                continue
            taint_var, taint_src = ctx.flow(args, i)
            out.append(ctx.hit(
                "SEC007", "medium",
                f"Credential in URL query string (?{pm.group(1)}=)", i,
                "URLs are copied into server access logs, browser "
                "history, Referer headers and shared links — a "
                "credential in the query string is exposed to anyone "
                "who can read those.",
                "Move the credential out of the URL: send it in an "
                "Authorization header (or a POST body) instead.",
                taint=_taint_note(taint_var, taint_src, fname + "()")))
            break
    return out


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
        "rs": [r"\bset_mode\s*\(\s*0o?(?:777|666)\b"],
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
        "rb": [r"""(?i)(?<![\w:]):Host\s*=>\s*['"]0\.0\.0\.0['"]""",
               r"""(?i)\bhost:\s*['"]0\.0\.0\.0['"]"""],
        "rs": [r"""(?i)(?:\.|::)bind\s*\(\s*["']0\.0\.0\.0:"""],
        "cs": [r"""(?i)["']https?://0\.0\.0\.0""",
               r"""(?i)\b(?:UseUrls|Urls\.Add)\s*\(\s*["']https?://\*""",
               r"""\bListenAnyIP\s*\(""",
               r"""\bListen\s*\(\s*(?:IPAddress\.(?:Any|IPv6Any)\b|IPAddress\.Parse\s*\(\s*"(?:0\.0\.0\.0|::)"\s*\))""",
               r"""\bnew\s+TcpListener\s*\(\s*(?:IPAddress\.(?:Any|IPv6Any)\b|IPAddress\.Parse\s*\(\s*"(?:0\.0\.0\.0|::)"\s*\))""",
               r"""\bnew\s+IPEndPoint\s*\(\s*(?:IPAddress\.(?:Any|IPv6Any)\b|IPAddress\.Parse\s*\(\s*"(?:0\.0\.0\.0|::)"\s*\))"""],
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
    if ctx.lang == "rs":
        # Rust (issue #784): the ssh2 crate performs no host-key
        # verification by default — Session::handshake succeeds
        # against any server unless the caller checks the key. Flag a
        # file that handshakes with no verification in the same file:
        # no known-hosts check (session.knownhosts() + check /
        # check_port) and no explicit fingerprint comparison of
        # session.host_key(). Mirrors the Go InsecureIgnoreHostKey
        # heuristic: the absence of verification is the finding. The
        # ssh2 gate keeps another crate's handshake() method out.
        out = []
        code_lines = [_code_line(line, "rs") for line in ctx.lines]
        if not any("ssh2" in line or "Session" in line
                   for line in code_lines):
            return out
        known_hosts = (
            any(re.search(r"\.knownhosts\s*\(", line)
                for line in code_lines)
            and any(re.search(r"\.check(?:_port)?\s*\(", line)
                    for line in code_lines)
        )
        fingerprint = (
            any(re.search(r"\.host_key\s*\(\s*\)", line)
                for line in code_lines)
            and any(re.search(r"host_key|fingerprint|\bkey\b", line)
                    and re.search(r"==|!=|assert", line)
                    for line in code_lines)
        )
        if known_hosts or fingerprint:
            return out
        for i, line in enumerate(code_lines, 1):
            if re.search(r"\.handshake\s*\(", line):
                out.append(ctx.hit(
                    "SSH001", "high",
                    "ssh2 Session::handshake with no host-key verification",
                    i,
                    "The ssh2 crate performs no host-key verification by "
                    "default — handshake succeeds against any server, so "
                    "a man-in-the-middle can impersonate it and harvest "
                    "credentials or session content.",
                    "Verify the server's host key before proceeding: check "
                    "it against a known_hosts file (session.knownhosts() "
                    "plus check/check_port) or compare session.host_key() "
                    "against a pinned fingerprint."))
        return out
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


def _rs_statement_text(code_lines, start):
    """Text of the Rust statement starting on 1-based line `start`:
    that line plus continuation lines until the first ';' outside a
    string literal (cap 12 lines, so a pathological file cannot blow
    up the scan). Used to see a `.timeout(...)` chained on a later
    line than the call that opens the statement."""
    parts = []
    for j in range(start - 1, min(len(code_lines), start + 11)):
        parts.append(code_lines[j])
        # A ';' inside a string literal does not end the statement.
        stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code_lines[j])
        if ";" in stripped:
            break
    return "\n".join(parts)


def rule_TIMEOUT001(ctx):
    """HTTP client call with no timeout (Python requests / Ruby HTTParty / Rust reqwest / C# HttpClient)."""
    out = []
    if ctx.lang == "cs":
        # .NET's HttpClient defaults to 100s (not infinite), so firing at
        # medium only when HttpClient is created and no .Timeout = ...
        # assignment appears anywhere in the file mirrors our heuristic.
        # HttpClientFactory clients needing cross-file analysis are out of scope.
        code_lines = [_code_line(line, "cs") for line in ctx.lines]
        if any(re.search(r"(?:\.|[{,]\s*)Timeout\s*=", l)
               for l in code_lines):
            return out
        for i, line in enumerate(code_lines, 1):
            if re.search(r"\bnew\s+HttpClient\s*\(", line):
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "HttpClient created without an explicit timeout", i,
                    "new HttpClient() relies on the 100s default with no "
                    "explicit Timeout assignment anywhere in the file, so "
                    "slow or stalled upstreams can exhaust thread-pool or "
                    "socket capacity.",
                    "Set client.Timeout = TimeSpan.FromSeconds(30) (or pass "
                    "a CancellationToken with a timeout) sized to the "
                    "slowest legitimate response."))
                break
        return out
    if ctx.lang == "rs":
        # Rust (issue #692): reqwest sets no default timeout either, so
        # a stalled server hangs the calling task forever, piling up
        # tasks/threads until the service stops responding. Sinks are
        # the reqwest::get/post/... free functions (no timeout can be
        # attached to the global client at all), .get/post/... calls on
        # a variable bound from Client::new() or from a
        # Client::builder() chain, and inline
        # Client::new().<verb>(...) chains. A builder chain with
        # .timeout(...) anywhere on it is the safe idiom and silences
        # both the builder and requests on that client, as does a
        # per-request .timeout(...) on the request chain. A builder
        # chain with no .timeout(...) is flagged at the builder line
        # itself, so a timeout-less client is reported even when it
        # never makes a request. The whole branch is gated on the file
        # mentioning reqwest, so another crate's Client::new() with a
        # .get() method cannot false-positive.
        if not any("reqwest" in line for line in ctx.lines):
            return out
        code_lines = [_code_line(line, "rs") for line in ctx.lines]
        verbs = r"(get|post|put|delete|head|patch)"
        # Client variables: bound from Client::new() (never has a
        # timeout) or from a Client::builder() chain (safe iff the
        # chain calls .timeout(...)). Mirrors the SSRF001 receiver
        # collection, including the `let c: Client = ...` annotation
        # form; the (?<![\w:]) guard keeps another crate's
        # `foo::Client::new()` out.
        safe_clients, unsafe_clients = set(), set()
        for i, line in enumerate(code_lines, 1):
            m = re.search(
                r"(?<![A-Za-z0-9_:])([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
                r"(?<![\w:])(?:reqwest::)?Client::new\s*\(", line)
            if m:
                # An inline chain (Client::new().get(...)) binds a
                # response, not a client — the chain itself is the
                # sink, handled below.
                if not re.search(
                        r"Client::new\s*\(\s*\)\s*\.\s*" + verbs,
                        _rs_statement_text(code_lines, i)):
                    unsafe_clients.add(m.group(1))
                continue
            m = re.search(
                r"(?<![A-Za-z0-9_:])([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
                r"(?<![\w:])(?:reqwest::)?Client::builder\s*\(", line)
            if m:
                stmt = _rs_statement_text(code_lines, i)
                if re.search(r"\.timeout\s*\(", stmt):
                    safe_clients.add(m.group(1))
                else:
                    unsafe_clients.add(m.group(1))
        for i, line in enumerate(code_lines, 1):
            # A builder chain with no .timeout(...) anywhere on it.
            m = re.search(
                r"(?<![\w:])(?:reqwest::)?Client::builder\s*\(", line)
            if m and not _in_string(line, m.start(), "rs"):
                if not re.search(
                        r"\.timeout\s*\(",
                        _rs_statement_text(code_lines, i)):
                    out.append(ctx.hit(
                        "TIMEOUT001", "medium",
                        "reqwest Client builder without a timeout", i,
                        "A reqwest client built with no timeout hangs "
                        "forever on a stalled connection, piling up "
                        "tasks/threads until the service stops "
                        "responding. reqwest sets no default timeout.",
                        "Configure a timeout on the builder, e.g. "
                        ".timeout(Duration::from_secs(10)), sized to "
                        "the slowest legitimate response."))
            # A reqwest::get/post/... free function: no timeout can be
            # attached to the global client, so every call is a sink.
            for m in re.finditer(r"reqwest::" + verbs + r"\s*\(", line):
                if _in_string(line, m.start(), "rs"):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest call without a timeout", i,
                    "A reqwest call with no timeout can hang forever "
                    "on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "The reqwest free functions use a client with no "
                    "default timeout.",
                    "Build a client with a timeout instead, e.g. "
                    "Client::builder().timeout(Duration::from_secs(10))"
                    ".build(), and call .get(...) on it."))
            # An inline Client::new().<verb>(...) chain, and a verb
            # call on a client variable — both silent when the request
            # chain itself carries a .timeout(...).
            for m in re.finditer(
                    r"(?<![\w:])(?:reqwest::)?Client::new\s*\(\s*\)"
                    r"\s*\.\s*" + verbs + r"\s*\(", line):
                if _in_string(line, m.start(), "rs"):
                    continue
                if re.search(r"\.timeout\s*\(",
                             _rs_statement_text(code_lines, i)):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest client call without a timeout", i,
                    "A reqwest client call with no timeout can hang "
                    "forever on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "reqwest sets no default timeout.",
                    "Pass a per-request timeout, e.g. "
                    ".timeout(Duration::from_secs(5)), or build the "
                    "client with one."))
            for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\." + verbs + r"\s*\(", line):
                recv = m.group(1)
                if recv not in unsafe_clients:
                    continue
                if _in_string(line, m.start(), "rs"):
                    continue
                if re.search(r"\.timeout\s*\(",
                             _rs_statement_text(code_lines, i)):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest client call without a timeout", i,
                    "A reqwest client call with no timeout can hang "
                    "forever on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "reqwest sets no default timeout.",
                    "Pass a per-request timeout, e.g. "
                    ".timeout(Duration::from_secs(5)), or build the "
                    "client with one."))
            # A verb on its own continuation line (rustfmt style):
            # `.get(url)` with the receiver on the previous line.
            m = re.search(r"\.\s*" + verbs + r"\s*\(", line)
            if m and line[:m.start()].strip() == "":
                if _in_string(line, m.start(), "rs"):
                    continue
                recv, inline_new = None, False
                for j in range(i - 2, max(i - 7, -1), -1):
                    prev = code_lines[j]
                    if not prev.strip():
                        continue
                    if re.search(r"[;{}]\s*$", prev):
                        break
                    if re.search(
                            r"(?<![\w:])(?:reqwest::)?Client::new"
                            r"\s*\(\s*\)\s*$", prev):
                        inline_new = True
                        break
                    m2 = re.search(r"([A-Za-z_]\w*)\s*$", prev)
                    if m2:
                        recv = m2.group(1)
                    break
                if recv not in unsafe_clients and not inline_new:
                    continue
                if re.search(r"\.timeout\s*\(",
                             _rs_statement_text(code_lines, i)):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "reqwest client call without a timeout", i,
                    "A reqwest client call with no timeout can hang "
                    "forever on a stalled connection, piling up "
                    "tasks/threads until the service stops responding. "
                    "reqwest sets no default timeout.",
                    "Pass a per-request timeout, e.g. "
                    ".timeout(Duration::from_secs(5)), or build the "
                    "client with one."))
        return out
    if ctx.lang == "rb":
        # Ruby (issue #362): HTTParty sets no default timeout either, so
        # a stalled server hangs the calling thread/worker indefinitely.
        # Net::HTTP already defaults open_timeout/read_timeout to 60s,
        # so only HTTParty is in scope. `include HTTParty` + bare
        # get/post calls are left out: bare `get(` is also a Sinatra
        # route definition, so flagging it would false-positive.
        # _rb_call_args collects parenthesised calls across physical
        # lines, so a timeout: on a continuation line still counts.
        code_lines = [_code_line(line, "rb") for line in ctx.lines]
        pat = r"\bHTTParty\.(get|post|put|patch|delete|head|options)"
        for i in range(1, len(ctx.lines) + 1):
            for m, args in _rb_call_args(ctx, i, pat, code_lines):
                if not m.group(0).rstrip().endswith("("):
                    continue  # command-style call; only HTTParty.<verb>( is in scope
                if _in_string(code_lines[i - 1], m.start(), "rb"):
                    continue  # sink-shaped text inside a string literal
                if re.search(r"\btimeout\s*(?::|=>)", args):
                    continue
                out.append(ctx.hit(
                    "TIMEOUT001", "medium",
                    "HTTParty call without a timeout", i,
                    "An HTTParty call with no timeout can hang forever on "
                    "a stalled connection, piling up workers/threads "
                    "until the service stops responding. HTTParty sets "
                    "no default timeout.",
                    "Pass an explicit timeout:, e.g. timeout: 10, sized "
                    "to the slowest legitimate response."))
        return out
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


# DOS001 — unbounded request-body read in Go (issue #368).
#
# Receiver shapes mirror the Go taint-source table above
# (io.ReadAll(r.Body) is already a source); the guard spellings are
# the two safe idioms the issue names. A body reassigned to a bounded
# reader earlier in the file (r.Body = http.MaxBytesReader(...)) counts
# as guarded for that receiver too.
_DOS001_BODY = re.compile(
    r"(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body)\b")
_DOS001_GUARD = re.compile(r"(?:MaxBytesReader|LimitReader)\s*\(")


def rule_DOS001(ctx):
    """Go io.ReadAll on a request body with no size limit."""
    out = []
    if ctx.lang != "go":
        return out
    why = ("io.ReadAll(r.Body) reads the entire request body into "
           "memory with no size limit — one oversized request can "
           "exhaust server memory (CWE-400, uncontrolled resource "
           "consumption).")
    fix = ("Bound the read: wrap the body in "
           "http.MaxBytesReader(w, r.Body, n) or "
           "io.LimitReader(r.Body, n) before reading it.")
    # Receivers reassigned to a bounded reader earlier in the file.
    guarded_receivers = set()
    for line in ctx.lines:
        m = re.search(
            r"(?P<recv>(?:(?:r|req)\.Body|(?:c|ctx)\.Request\.Body))"
            r"\s*=\s*(?:http\.MaxBytesReader|io\.LimitReader)\s*\(",
            line)
        if m:
            guarded_receivers.add(m.group("recv"))
    for i, line in enumerate(ctx.lines, 1):
        if not re.search(r"(?<![A-Za-z0-9_])(?:io|ioutil)\.ReadAll\s*\(",
                         line):
            continue
        args = call_args(line, r"(?:io|ioutil)\.ReadAll")
        if not args:
            continue  # call spans lines; a line scanner cannot judge it
        recv = _DOS001_BODY.search(args)
        if not recv:
            continue  # not a request body (e.g. ReadAll of a file)
        if _gated_search(_DOS001_GUARD, args):
            continue  # bounded inline: MaxBytesReader/LimitReader wrap
        if recv.group(0) in guarded_receivers:
            continue  # body reassigned to a bounded reader above
        out.append(ctx.hit(
            "DOS001", "medium",
            "unbounded request-body read (io.ReadAll on r.Body)", i,
            why, fix))
    return out


def rule_PLG001(ctx):
    """Go plugin.Open on a user-controlled path (issue #722).

    plugin.Open() loads a shared object and runs its init() functions
    immediately, so a plugin path that comes from the request — or is
    built from one — is arbitrary native code execution, the Go
    counterpart of a dynamic dlopen. A literal path, or a name resolved
    against a fixed plugin directory, is a normal deployment detail.
    """
    out = []
    for i, line in enumerate(ctx.lines, 1):
        args = call_args(line, r"plugin\s*\.\s*Open")
        if args is None:
            continue
        first = _first_arg(args)
        if first is None:
            continue
        first = first.strip()
        if not first:
            continue
        if is_string_literal(first) or is_single_string_literal(first):
            continue
        taint_var, taint_src = ctx.flow(first, i)
        dynamic = (
            "fmt.Sprintf(" in first
            or re.search(r'"\s*\+|\+\s*"', first) is not None
            or first in ctx.formatted_at(i)
        )
        if not (taint_var or taint_src or dynamic):
            continue
        out.append(ctx.hit(
            "PLG001", "high",
            "Native plugin loaded from a user-controlled path (Go)", i,
            "plugin.Open() loads a shared object and runs its init() "
            "functions immediately with the process's privileges — a "
            "plugin path the user controls is arbitrary native code "
            "execution (CWE-829).",
            "Load only plugins from a fixed, allowlisted directory: "
            "resolve the requested name against a hardcoded list and "
            "reject anything else.",
            taint=_taint_note(taint_var, taint_src, "plugin.Open")))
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
# C#: `} catch { }`, `} catch (Exception) { }`, `} catch (Exception ex) { }`.
# C# uses `//` and `/* */` comments like JS, so the JS trivia class fits. A
# `when (...)` filter narrows the catch and is left silent on purpose (issue
# #592 recommends it as a fix), which falls out of the pattern: after the
# optional exception list the next token must be the empty block.
_CS_EMPTY_CATCH = re.compile(
    r"\}" + _JS_TRIVIA + r"(?P<clause>catch)" + _JS_TRIVIA
    + r"(?:\([^()]*\)" + _JS_TRIVIA + r")?" + _JS_EMPTY_BLOCK)


# Go: `if err != nil {}` — the error check whose body is empty or
# comment-only. The error variable is `err` or a named variant
# (`err2`, `readErr`, ...); an optional init statement
# (`if err := f(); err != nil {`) is allowed. Comments, strings and
# rune literals are masked before this expression is used, so trivia
# is whitespace only and a pattern named only in a comment or a
# string stays silent.
_GO_EMPTY_ERR_CHECK = re.compile(
    r"\b(?P<clause>if)\s+(?:[^;{}]*;\s*)?"
    r"(?P<var>\w*[Ee]rr\w*)\s*!=\s*nil\s*\{\s*\}")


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


def _go_mask_strings_and_comments(text):
    """Replace Go comments, strings and rune literals with spaces,
    preserving offsets, so a pattern named only in a comment or a
    string literal is not mistaken for code. Raw strings span lines
    (no escapes inside); interpreted strings and rune literals end
    at the line, like the language requires."""
    masked = list(text)
    i = 0

    def blank(start, end):
        for pos in range(start, end):
            if text[pos] not in "\r\n":
                masked[pos] = " "

    while i < len(text):
        if text.startswith("//", i):
            start = i
            newline = text.find("\n", i + 2)
            i = len(text) if newline < 0 else newline
            blank(start, i)
            continue
        if text.startswith("/*", i):
            start = i
            close = text.find("*/", i + 2)
            i = len(text) if close < 0 else close + 2
            blank(start, i)
            continue
        if text[i] == "`":
            start = i
            close = text.find("`", i + 1)
            i = len(text) if close < 0 else close + 1
            blank(start, i)
            continue
        if text[i] in "\"'":
            start = i
            quote = text[i]
            i += 1
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == quote:
                    i += 1
                    break
                elif text[i] == "\n":
                    break
                else:
                    i += 1
            i = min(i, len(text))
            blank(start, i)
            continue
        i += 1
    return "".join(masked)


def rule_EXC001(ctx):
    """Exception silently swallowed: Python except: pass, JS empty catch,
    Go empty if err != nil."""
    out = []
    lines = ctx.lines
    if ctx.lang == "go":
        # Only an empty body (whitespace or comments) counts, so an
        # error check that logs, returns or handles the error stays
        # silent. The finding goes on the line of the `if`.
        text = _go_mask_strings_and_comments("\n".join(lines))
        line_starts = [0]
        for pos, char in enumerate(text):
            if char == "\n":
                line_starts.append(pos + 1)
        for m in _GO_EMPTY_ERR_CHECK.finditer(text):
            out.append(ctx.hit(
                "EXC001", "medium",
                "Error silently swallowed (empty if err != nil block)",
                bisect.bisect_right(line_starts, m.start("clause")),
                "An empty `if err != nil {}` block discards the error "
                "and lets the program continue as if the operation "
                "succeeded — failed reads, writes and network calls "
                "vanish without a trace.",
                "Handle the error, return it, or at minimum log it "
                "with enough context to debug later."))
        return out
    if ctx.lang in ("js", "php", "cs"):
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
        pat = {"js": _JS_EMPTY_CATCH, "php": _PHP_EMPTY_CATCH,
               "cs": _CS_EMPTY_CATCH}[ctx.lang]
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
    """Assert used as runtime input validation (Python and PHP)."""
    out = []
    if ctx.lang == "php":
        pat = re.compile(
            r"^\s*assert\s*\(.*\b(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|"
            r"\$_SESSION|\$_SERVER|\$user\b|auth|isAdmin|isAuthenticated|"
            r"permission|role\b|token|password|session\b|request\b)",
            re.I)
        for i, line in enumerate(ctx.lines, 1):
            code = _strip_line_comment(line, ("//", "#"))
            m = pat.search(code)
            if not m or _in_string(code, m.start(), "php"):
                continue
            out.append(ctx.hit(
                "ASSERT001", "medium",
                "assert used as runtime validation", i,
                "PHP compiles out assert() calls when zend.assertions "
                "is -1 in the production php.ini, so a check guarding "
                "user input, auth or permissions silently disappears "
                "in production.",
                "Validate with a real if/throw: if (!...) throw ... . "
                "Keep assert for internal invariants that must never "
                "fail."))
        return out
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
        # C# (issue #785): FtpWebRequest is .NET's built-in FTP client
        # and sends credentials and data in cleartext; WebRequest.Create
        # with an ftp:// URL is the same sink without the cast. An
        # https:// URL stays silent (the second pattern requires the
        # ftp:// scheme right after the opening quote).
        "cs": [r"\bFtpWebRequest\s*\.\s*Create\s*\(",
               r"""\bWebRequest\s*\.\s*Create\s*\(\s*["']ftp://"""],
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

_XSS007_WHY = ("html_safe and raw() mark a string as trusted HTML, "
               "disabling Rails' automatic escaping — if any user input "
               "reaches the string, it renders as live markup "
               "(stored/reflected XSS). This is Brakeman's signature "
               "Rails check.")
_XSS007_FIX = ("Let Rails escape output by default; sanitize rich text "
               "with sanitize() and an allowlist instead of marking it "
               "safe.")


def _xss007_static(expr):
    """True if a raw() / html_safe value is a static string: one
    literal, or a concatenation of literals, with no live
    interpolation. Mirrors how XSS006 treats mark_safe() — the
    bypass itself is the hole, so anything else (a variable, a call,
    a concatenation with user input) is flagged."""
    e = expr.strip()
    if not e:
        return True
    if is_single_string_literal(e):
        return not _rb_interp_present(e)
    # Concatenation of literals ("<b>" + "</b>") is still static:
    # blank the literals and require that nothing but operators,
    # whitespace, parens or digits remain. An interpolated literal
    # survives _rb_strip_literals, so its #{...} still counts.
    stripped = _rb_strip_literals(e)
    stripped = stripped.replace('""', "").replace("''", "").replace(
        "``", "")
    return re.search(r"[A-Za-z_$@]", stripped) is None


def _xss007_safe(expr):
    """True if a raw() / html_safe value is provably harmless: a
    static string, or wrapped in escape() — the safe idiom (XSS006).
    A raw() call around a static string is static too."""
    e = expr.strip()
    if not e:
        return True
    if re.search(r"\bescape\s*\(", e):
        return True  # escape()-wrapped: the safe idiom
    inner = call_args(e, r"\braw")
    if inner is not None and _xss007_static(_first_arg(inner).strip()):
        return True  # raw("<b>hi</b>") is a static literal
    return _xss007_static(e)


def _xss007_receiver(before):
    """The expression immediately before a .html_safe call on a code
    line. Walk back from the call site tracking bracket depth and
    string spans, and stop at the first top-level statement boundary
    (assignment, semicolon, comma, opening bracket, ERB tag opener,
    or a binary operator) — so `a + name.html_safe` yields `name`
    while `escape(params[:name]).html_safe` yields the whole call.
    The ERB output tag is stripped first: _rb_string_spans reads
    `<%=` as a %-literal, which would swallow the receiver."""
    before = re.sub(r"^\s*<%[-=]*\s*", "", before)
    spans = {}
    for s, e, _interp in _rb_string_spans(before):
        spans[e - 1] = s
    depth = 0
    i = len(before) - 1
    while i >= 0:
        if i in spans:
            i = spans[i] - 1
            continue
        ch = before[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1
            else:
                break
        elif depth == 0 and ch in ";=,":
            break
        elif depth == 0 and ch in "+-*/%<>!&|?:~^":
            break
        i -= 1
    recv = before[i + 1:].strip()
    recv = re.sub(r"^<%==?\s*", "", recv)
    return recv


def rule_XSS007(ctx):
    """Rails html_safe / raw() on dynamic content (Brakeman's check).

    Issue #216: the old regex fired on any .html_safe, including a
    static literal ("<b>hi</b>".html_safe) and an escape()-wrapped
    value, and the rule never fired on any fixture (issue #372).
    Now it mirrors rule_XSS006: raw(<expr>) / <expr>.html_safe in
    .rb and .erb fire when <expr> is tainted or non-literal, while a
    literal string, an escape()-wrapped value, and plain
    <%= params[:name] %> (default-escaped output) stay silent."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "rb")
        # raw(...): flag when the first argument is not a static
        # literal and not escape()-wrapped.
        for args in call_args_all(code, r"\braw"):
            first = _first_arg(args).strip()
            if not first or _xss007_safe(first):
                continue
            taint_var, taint_src = ctx.flow(first, i)
            out.append(ctx.hit(
                "XSS007", "high",
                "Template escaping bypass via raw()", i,
                _XSS007_WHY, _XSS007_FIX,
                taint=_taint_note(taint_var, taint_src, "raw")))
            break
        else:
            # .html_safe: flag when the receiver is not a static
            # literal and not escape()-wrapped.
            for m in re.finditer(r"\.html_safe\b", code):
                recv = _xss007_receiver(code[:m.start()])
                if not recv or _xss007_safe(recv):
                    continue
                taint_var, taint_src = ctx.flow(recv, i)
                out.append(ctx.hit(
                    "XSS007", "high",
                    "Template escaping bypass via html_safe", i,
                    _XSS007_WHY, _XSS007_FIX,
                    taint=_taint_note(taint_var, taint_src,
                                      "html_safe")))
                break
    return out


def rule_XSS008(ctx):
    """C# Response.Write / WriteAsync of unencoded user input."""
    out = []
    for i, line in enumerate(ctx.lines, 1):
        code = _code_line(line, "cs")
        args = call_args(code, r"Response\.Write(?:Async)?")
        if args is None or is_string_literal(args.strip()):
            continue
        if re.search(r"\b(HtmlEncode|HtmlEncoder)\b", args):
            continue  # encoded: safe (XSS004's htmlspecialchars precedent)
        taint_var, taint_src = ctx.flow(args, i)
        dynamic = (_cs_interp_present(args)
                   or re.search(r'"\s*\+\s*|\+\s*"', args) is not None
                   or _first_arg(args).strip() in ctx.formatted_at(i))
        if taint_var or taint_src or dynamic:
            out.append(ctx.hit(
                "XSS008", "high", "Unencoded user input via Response.Write (C#)",
                i,
                "Response.Write sends the value to the browser without "
                "HTML-encoding it — user input renders as live markup "
                "(reflected XSS: session theft, defacement, malware).",
                "HTML-encode the value (HttpUtility.HtmlEncode / "
                "HtmlEncoder.Default.Encode) or render it through a "
                "Razor view, which encodes by default.",
                taint=_taint_note(taint_var, taint_src, "Response.Write")))
    return out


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
# Rule registry — 120 rules

# ---------------------------------------------------------------------------

RULES = [
    # id,       languages,        check function
    # IaC files carry credentials as often as source code does; the SEC rules
    # cover .tf, Kubernetes YAML and Dockerfiles too (issue #485).
    ("SEC001", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC001),
    ("SEC002", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC002),
    ("SEC003", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC003),
    ("SEC004", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC004),
    ("SEC005", ("js", "py", "go", "php", "cs", "rs", "rb",
                "tf", "yaml", "docker"), rule_SEC005),
    ("SQLI001", ("js",), _sqli_js),
    ("SQLI002", ("py",), _sqli_py),
    ("SQLI003", ("go",), _sqli_go),
    ("SQLI004", ("php",), _sqli_php),
    ("SQLI005", ("rb",), _sqli_rb),
    ("SQLI006", ("cs",), _sqli_cs),
    ("SQLI007", ("rs",), _sqli_rs),
    ("XSS001", ("js",), rule_XSS001),
    ("XSS002", ("js",), rule_XSS002),
    ("XSS003", ("js",), rule_XSS003),
    ("XSS004", ("php",), rule_XSS004),
    ("CMD001", ("js",), rule_CMD001),
    ("CMD002", ("py",), rule_CMD002),
    ("CMD003", ("go",), rule_CMD003),
    ("CMD004", ("php",), rule_CMD004),
    ("CMD005", ("rb",), rule_CMD005),
    ("CMD006", ("cs",), rule_CMD006),
    ("CMD007", ("rs",), rule_CMD007),
    ("CMD008", ("rb",), rule_CMD008),
    ("PATH001", ("js", "py", "go", "php", "rb", "rs"), rule_PATH001),
    ("PATH002", ("js", "py", "go", "php", "rs", "cs"), rule_PATH002),
    ("PATH003", ("py",), rule_PATH003),
    ("RAND001", ("js",), rule_RAND001),
    ("RAND002", ("py",), rule_RAND002),
    ("RAND003", ("go",), rule_RAND003),
    ("CRY001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY001),
    ("CRY002", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY002),
    ("CRY006", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY006),
    ("CRY007", ("js", "py", "cs", "php", "go", "rs"), rule_CRY007),
    ("CRY003", ("js", "py", "go", "php", "cs"), rule_CRY003),
    ("CRY004", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_CRY004),
    ("EVAL001", ("js", "py", "go", "php"), rule_EVAL001),
    ("EVAL002", ("js",), rule_EVAL002),
    ("EVAL003", ("php",), rule_EVAL003),
    ("EVAL004", ("rb",), rule_EVAL004),
    ("EVAL005", ("js",), rule_EVAL005),
    ("EVAL006", ("py",), rule_EVAL006),
    ("EVAL008", ("js",), rule_EVAL008),
    ("LIB001", ("py",), rule_LIB001),
    ("EVAL009", ("php",), rule_EVAL009),
    ("SSRF001", ("js", "py", "go", "php", "rb", "cs", "rs"), rule_SSRF001),
    ("AUTH001", ("js", "py", "go", "php", "rb", "cs"), rule_AUTH001),
    ("CORS001", ("js", "py", "go", "php", "rs"), rule_CORS001),
    ("JWT001", ("js", "py", "php", "go", "rs", "cs"), rule_JWT001),
    ("TLS001", ("js", "py", "php", "rb", "rs"), rule_TLS001),
    ("DBG001", ("js", "py", "go", "php", "rb", "cs"), rule_DBG001),
    ("ERR001", ("js", "py", "go", "php", "rb"), rule_ERR001),
    ("PROTO001", ("js",), rule_PROTO001),
    ("DESER001", ("js", "py", "php"), rule_DESER001),
    ("NOSQL001", ("js", "py", "php", "go", "cs", "rs"), rule_NOSQL001),
    ("XXE001", ("py", "php", "cs"), rule_XXE001),
    ("REDIR001", ("js", "py", "go", "php", "rb", "cs"), rule_REDIR001),
    ("ZIP001", ("js", "py", "php", "go", "rb"), rule_ZIP001),
    ("CSRF001", ("js", "py", "go", "php"), rule_CSRF001),
    ("CSRF002", ("rb",), rule_CSRF002),
    ("UPL001", ("js", "py", "php", "go", "rb", "cs"), rule_UPL001),
    ("REDOS001", ("js", "py", "go", "php", "rb", "rs"), rule_REDOS001),
    ("REDOS002", ("js", "py", "go", "php", "rb"), rule_REDOS002),
    ("JWT002", ("js", "py", "php", "go", "rb", "rs", "cs"), rule_JWT002),
    ("TLS002", ("js", "py", "go", "php", "rb", "cs"), rule_TLS002),
    ("CRY005", ("js", "py", "php", "go", "cs"), rule_CRY005),
    ("LOG001", ("js", "py", "go", "php", "rb", "cs"), rule_LOG001),
    ("LOG002", ("js", "py", "go", "php", "rb", "cs"), rule_LOG002),
    ("LDAP001", ("js", "py", "php", "rb", "cs", "rs"), rule_LDAP001),
    ("HDR001", ("js", "py", "go", "php", "cs", "rs"), rule_HDR001),
    ("HDR002", ("js", "py", "go"), rule_HDR002),
    ("SSTI001", ("js", "py", "go", "php", "rb", "rs"), rule_SSTI001),
    ("COOKIE001", ("js", "py", "php", "rs"), rule_COOKIE001),
    ("RAND004", ("php",), rule_RAND004),
    ("RAND005", ("rb",), rule_RAND005),
    ("TLS003", ("js", "py", "php", "rb", "rs"), rule_TLS003),
    ("TLS004", ("go",), rule_TLS004),
    ("TLS005", ("cs",), rule_TLS005),
    ("CORS002", ("js", "py", "go", "php", "rb"), rule_CORS002),
    ("CRLF001", ("js", "py", "php", "rb"), rule_CRLF001),
    ("CRLF002", ("php",), rule_CRLF002),
    ("CMP001", ("js", "py", "go", "php", "rb"), rule_CMP001),
    ("REDIR002", ("js",), rule_REDIR002),
    ("XXE002", ("js",), rule_XXE002),
    ("XSS005", ("js", "go"), rule_XSS005),
    ("DESER002", ("js", "py"), rule_DESER002),
    ("XSS006", ("py",), rule_XSS006),
    ("DESER003", ("rb",), rule_DESER003),
    ("DESER004", ("cs",), rule_DESER004),
    ("MASS001", ("rb", "py", "go"), rule_MASS001),
    ("DISP001", ("rb", "php", "py"), rule_DISP001),
    ("SEC006", ("js", "py", "go", "php", "rb", "cs", "rs",
                "tf", "yaml", "docker"), rule_SEC006),
    ("SEC007", ("py", "js"), rule_SEC007),
    ("PERM001", ("js", "py", "go", "php", "rb", "rs"), rule_PERM001),
    ("BIND001", ("js", "py", "go", "php", "rb", "rs", "cs"), rule_BIND001),
    ("SSH001", ("js", "py", "go", "php", "rb", "rs"), rule_SSH001),
    ("TIMEOUT001", ("py", "rb", "rs", "cs"), rule_TIMEOUT001),
    ("DOS001", ("go",), rule_DOS001),
    ("PLG001", ("go",), rule_PLG001),
    ("EXC001", ("py", "js", "php", "go", "cs"), rule_EXC001),
    ("ASSERT001", ("py", "php"), rule_ASSERT001),
    ("CLEAR001", ("js", "py", "go", "php", "rb", "cs"), rule_CLEAR001),
    ("DOCK001", ("docker",), rule_DOCK001),
    ("DOCK002", ("docker",), rule_DOCK002),
    ("DOCK003", ("docker",), rule_DOCK003),
    ("DOCK004", ("docker",), rule_DOCK004),
    ("DOCK005", ("docker",), rule_DOCK005),
    ("TMO001", ("go",), rule_TMO001),
    ("XSS007", ("rb",), rule_XSS007),
    ("XSS008", ("cs",), rule_XSS008),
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
    ("XPATH001", ("js", "py", "php", "rb", "cs"), rule_XPATH001),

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
    "SEC007": "CWE-598",
    # World-writable permissions (CWE-732); all-interfaces bind
    # (CWE-200); SSH host-key verification off (CWE-295); HTTP call
    # with no timeout (CWE-400); swallowed exception (CWE-703).
    "PERM001": "CWE-732", "BIND001": "CWE-200", "SSH001": "CWE-295",
    "TIMEOUT001": "CWE-400", "EXC001": "CWE-703",
    # Unbounded request-body read (CWE-400).
    "DOS001": "CWE-400",
    # Native plugin loaded from a user-controlled path (CWE-829).
    "PLG001": "CWE-829",
    # Go HTTP server with no timeouts (CWE-400).
    "TMO001": "CWE-400",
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
    "SQLI004": "CWE-89", "SQLI005": "CWE-89", "SQLI006": "CWE-89", "SQLI007": "CWE-89",
    # Cross-site scripting (CWE-79).
    "XSS001": "CWE-79", "XSS002": "CWE-79", "XSS003": "CWE-79",
    "XSS004": "CWE-79", "XSS005": "CWE-79", "XSS006": "CWE-79",
    "XSS008": "CWE-79",
    # OS command injection (CWE-78).
    "CMD001": "CWE-78", "CMD002": "CWE-78", "CMD003": "CWE-78",
    "CMD004": "CWE-78", "CMD005": "CWE-78", "CMD006": "CWE-78", "CMD007": "CWE-78",
    "CMD008": "CWE-78",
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
    "CRY001": "CWE-916", "CRY002": "CWE-916", "CRY006": "CWE-916", "CRY007": "CWE-916", "CRY003": "CWE-327",
    "CRY004": "CWE-329", "CRY005": "CWE-327",
    # Code / eval injection (CWE-95); PHP external variable
    # modification (CWE-473); template injection (CWE-1336).
    "EVAL001": "CWE-95", "EVAL002": "CWE-95", "EVAL003": "CWE-473", "EVAL004": "CWE-95", "EVAL005": "CWE-95", "EVAL006": "CWE-706", "EVAL008": "CWE-706", "EVAL009": "CWE-94", "SSTI001": "CWE-1336",
    # Native library loaded from a user-controlled path (CWE-829:
    # inclusion of functionality from an untrusted control sphere).
    "LIB001": "CWE-829",
    "SSRF001": "CWE-918",
    "AUTH001": "CWE-306",
    "CORS001": "CWE-942", "CORS002": "CWE-942",
    # JWT signature handling (CWE-347).
    "JWT001": "CWE-347", "JWT002": "CWE-347",
    # TLS: certificate validation (CWE-295), weak protocol (CWE-327).
    "TLS001": "CWE-295", "TLS002": "CWE-327", "TLS003": "CWE-295",
    "TLS004": "CWE-295", "TLS005": "CWE-295",
    "DBG001": "CWE-489",
    "ERR001": "CWE-209",
    "PROTO001": "CWE-1321",
    "DESER001": "CWE-502", "DESER002": "CWE-502", "DESER003": "CWE-502",
    "DESER004": "CWE-502",
    # Mass assignment (CWE-915).
    "MASS001": "CWE-915",
    # Unsafe reflection: externally-controlled input selecting
    # classes or code (CWE-470).
    "DISP001": "CWE-470",
    "NOSQL001": "CWE-943",
    "XXE001": "CWE-611", "XXE002": "CWE-611",
    "REDIR001": "CWE-601", "REDIR002": "CWE-601",
    "CSRF001": "CWE-352", "CSRF002": "CWE-352",
    "UPL001": "CWE-434",
    "REDOS001": "CWE-1333",
    # RegExp built from user input (CWE-1333; merged into main after
    # the PR base, so the map covers it to stay complete on rebase).
    "REDOS002": "CWE-1333",
    "LOG001": "CWE-532",
    "LOG002": "CWE-117",
    "LDAP001": "CWE-90",
    "XPATH001": "CWE-643",
    "HDR001": "CWE-693",
    "HDR002": "CWE-693",
    "COOKIE001": "CWE-614",
    "CRLF001": "CWE-113",
    "CRLF002": "CWE-113",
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
    "CWE-706": "Use of Incorrectly-Resolved Name or Reference",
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
    "CWE-117": "Improper Output Neutralization for Logs",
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
    "CWE-598": "Use of GET Request Method With Sensitive Query Strings",
    "CWE-601": "URL Redirection to Untrusted Site ('Open Redirect')",
    "CWE-611": "Improper Restriction of XML External Entity Reference",
    "CWE-614": "Sensitive Cookie in HTTPS Session Without 'Secure' "
               "Attribute",
    "CWE-643": "Improper Neutralization of Data within XPath Expressions "
               "('XPath Injection')",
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


# Some rules build their finding title (and, for EVAL001/EVAL004/DESER003, the
# why/fix) from the matched sink, e.g. `f"{name}() with dynamic input"`. Real
# findings carry the filled text, but the AST reader below recovers the literal
# with the placeholder still in it, so `--rules --json`, `--explain` and the
# SARIF rule cards showed `{name}()` to users (issue #581). Each such rule gets
# a static catalogue title here; per-finding titles are untouched.
CATALOGUE_TEXT = {
    "CMD004": {"title": "Command injection via a PHP shell function"},
    "CMD006": {"title": "Shell invocation via a C# process API"},
    "CRY007": {"title": "Weak bcrypt/argon2 cost factor"},
    "SEC007": {"title": "Credential in URL query string"},
    "SSH001": {"title": "SSH host-key verification disabled"},
    "EVAL001": {
        "title": "eval()/exec() with dynamic input",
        "why": "Evaluating attacker-controlled strings runs them as code in "
               "the app's context — arbitrary code execution.",
        "fix": "Never eval()/exec() dynamic input. Use JSON.parse, "
               "ast.literal_eval, or a proper parser instead.",
    },
    "EVAL004": {
        "title": "Ruby eval()/instance_eval() with dynamic input",
        "why": "Evaluating attacker-controlled strings runs them as code in "
               "the app's context — arbitrary code execution.",
        "fix": "Never eval()/instance_eval() dynamic input. Parse the data "
               "instead of evaluating it.",
    },
    "DESER003": {
        "title": "Ruby object deserialisation on dynamic data",
        "why": "Deserialising data of unknown origin with Marshal is "
               "arbitrary code execution if the data is ever "
               "attacker-controlled.",
        "fix": "Use JSON for untrusted data; never Marshal.load anything you "
               "did not produce yourself.",
    },
    "DISP001": {
        "title": "Dynamic dispatch on user-controlled input",
        "why": "Dynamic dispatch turns a string into a method call or "
               "attribute access, so a user-controlled name hands the "
               "attacker every method or attribute on the object — "
               "including private and destructive ones.",
        "fix": "Only dispatch names from an allowlist, or map the input "
               "to a fixed set of names.",
    },
}
def _load_all_rule_meta():
    """Metadata variants for every rule in RULES, parsed once.

    Returns {rule_id: [{severity, title, why, fix}, ...]} in source
    order. The rule functions stay the single source of truth — the
    literals are re-read from this file's AST — but the file is parsed
    a single time and the result cached, so emitting SARIF (which needs
    all 120 rules, fired or not) stays fast. Returns {} when the file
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
    for rule_id, static in CATALOGUE_TEXT.items():
        for variant in meta.get(rule_id, ()):
            for key, text in static.items():
                variant[key] = text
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
        escaped = rule_id.encode("unicode_escape").decode("ascii")
        print(f"loophalt: unknown rule '{escaped}'", file=sys.stderr)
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

    The six fields `scan --rules --json` emits, taken from the same
    source `--explain` uses: id, languages, severity, title and cwe (the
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
            "cwe": rule_cwe(info["id"]),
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


# Cache of parsed loophalt skip markers per line (issue #691):
# _suppressed() runs once per finding, and a minified line carries
# thousands of findings, so re-running the skip regex over the whole
# line for each one is quadratic in line length. The marker parse
# depends only on the line, so it is computed once and reused;
# bounded by total retained line text like the string-spans cache.
_SKIP_INFO_CACHE = {}
_SKIP_INFO_BYTES = 0
_SKIP_INFO_BUDGET = 8 * 1024 * 1024
_SKIP_INFO_MISS = object()


def _skip_info(line):
    """(bare, ids, start) for the loophalt skip marker on a line.

    None when the line carries no marker. `bare` is True when the
    marker names no rule list ("loophalt: skip" silences every rule
    on the line); `ids` is the set of rule ids the marker names, or
    None when it names none (a free-text reason only, which also
    silences the line); `start` is the marker's offset, for the
    above-line comment-only check.
    """
    global _SKIP_INFO_BYTES
    info = _SKIP_INFO_CACHE.get(line, _SKIP_INFO_MISS)
    if info is not _SKIP_INFO_MISS:
        return info
    m = _SKIP_RE.search(line)
    if not m:
        info = None
    else:
        rest = m.group(1).strip().lstrip("=").strip()
        if not rest:
            info = (True, None, m.start())
        else:
            ids = {t.upper() for t in _RULE_ID_TOKEN.findall(rest)}
            info = (False, ids or None, m.start())
    _SKIP_INFO_CACHE[line] = info
    _SKIP_INFO_BYTES += len(line)
    while (_SKIP_INFO_BYTES > _SKIP_INFO_BUDGET
           and _SKIP_INFO_CACHE):
        old_line, _old = _SKIP_INFO_CACHE.popitem(last=False)
        _SKIP_INFO_BYTES -= len(old_line)
    return info


def _suppressed(line, rule_id):
    """True when the line carries a loophalt skip/ignore comment that
    covers this rule."""
    info = _skip_info(line)
    if info is None:
        return False
    bare, ids, _start = info
    if bare or ids is None:
        return True  # bare skip/ignore, or a free-text reason only
    return rule_id.upper() in ids


def _above_line_suppressed(line, rule_id):
    """True when the line is a comment-only line carrying a loophalt
    skip/ignore comment that covers this rule (issue #578).

    The above-line (disable-next-line) form only counts on a line
    that holds no code: everything before the marker must be
    whitespace and/or comment syntax (#, //, /*, *, <!--, --). A
    trailing suppression on a code line silences that line only --
    without this check it leaked onto the next line's findings,
    silently hiding real findings on consecutive lines."""
    info = _skip_info(line)
    if info is None:
        return False
    _bare, _ids, start = info
    prefix = line[:start].strip()
    if prefix.strip("#/* \t-<>!"):
        return False
    return _suppressed(line, rule_id)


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


_CONFIG_KEYS = frozenset({"exclude", "disable", "severity", "custom_rules"})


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
        for x in data["exclude"]:
            if isinstance(x, str):
                cfg["exclude"].append(x)
            else:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"non-string entry {x!r} in exclude",
                      file=sys.stderr)
    # Both disable and severity can name custom rules (issue #25).
    cfg["custom_rules"] = _load_custom_rules(data, path)
    known = {r for r, _, _ in RULES} | \
        {r["id"] for r in cfg["custom_rules"]}
    if "disable" in data and not isinstance(data["disable"], list):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"disable {data['disable']!r} (expected a list)",
              file=sys.stderr)
    elif isinstance(data.get("disable"), list):
        for rid in data["disable"]:
            if not isinstance(rid, str):
                print(f"loophalt: warning: config {path}: ignoring "
                      f"non-string entry {rid!r} in disable",
                      file=sys.stderr)
                continue
            rule = rid.upper()
            if rule in known:
                cfg["disable"].add(rule)
            else:
                escaped = rule.encode("unicode_escape").decode("ascii")
                print(f"loophalt: warning: config {path}: ignoring "
                      f"unknown rule {escaped} in disable", file=sys.stderr)
    if "severity" in data and not isinstance(data["severity"], dict):
        print(f"loophalt: warning: config {path}: ignoring invalid "
              f"severity {data['severity']!r} (expected an object)",
              file=sys.stderr)
    elif isinstance(data.get("severity"), dict):
        for rid, level in data["severity"].items():
            rule = str(rid).upper()
            escaped = rule.encode("unicode_escape").decode("ascii")
            norm = str(level).strip().lower()
            if rule not in known:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"unknown rule {escaped}", file=sys.stderr)
            elif norm in SEV_ORDER:
                cfg["severity"][rule] = norm
            else:
                print(f"loophalt: warning: config {path}: ignoring "
                      f"invalid severity {level!r} for rule "
                      f"{escaped} (choose from critical, high, "
                      f"medium)", file=sys.stderr)
    # A typo'd top-level key (issue #492) would otherwise be dropped
    # silently, so the user thinks the setting is active.
    for key in sorted(k for k in data if k not in _CONFIG_KEYS):
        escaped = key.encode("unicode_escape").decode("ascii")
        print(f"loophalt: warning: config {path}: ignoring unknown key "
              f'"{escaped}" (expected exclude, disable, severity, '
              f"custom_rules)", file=sys.stderr)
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


def _dir_identity(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _exclude_path_match(rel, excludes):
    """True if a directory-form --exclude pattern matches `rel`, a
    '/'-separated path relative to the scanned root. Two spellings
    count, and both match the directory and everything under it:

    - 'generated/': a directory with that name, at any depth (the
      same as the bare name 'generated').
    - 'src/generated' or 'src/generated/': that path from the root
      ('src/gen*' works too).

    A bare name or a glob without a '/' is handled by the name checks
    in iter_source_files, so it is skipped here.
    """
    parts = rel.split("/")
    for pat in excludes or []:
        name = pat.rstrip("/")
        if not name:
            continue
        if "/" not in name:
            if pat.endswith("/") and any(
                    fnmatch.fnmatch(p, name) for p in parts):
                return True
            continue
        if any(fnmatch.fnmatch("/".join(parts[:i]), name)
               for i in range(1, len(parts) + 1)):
            return True
    return False


def _is_excluded_dir(name, path, excluded):
    if name in excluded:
        return True
    # A symlink must not smuggle an excluded directory in under a
    # harmless-looking name.
    return os.path.basename(os.path.realpath(path)) in excluded


def _count_scannable(path):
    """Count scannable source files under a directory (for the
    ignored tally when an ignored directory is pruned from the walk)."""
    n = 0
    root_id = _dir_identity(path)
    stack = [(path, (root_id,) if root_id else ())]
    while stack:
        dirpath, ancestors = stack.pop()
        try:
            entries = list(os.scandir(dirpath))
        except OSError:
            continue
        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                is_dir = False
            if is_dir:
                identity = _dir_identity(entry.path)
                if identity is not None and identity in ancestors:
                    continue
                stack.append((entry.path,
                              ancestors + ((identity,) if identity else ())))
            elif detect_lang(entry.path):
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

    A file is skipped when it is not a regular file, when its first
    8 KB contain a NUL byte that is not UTF-16 text (binary), or when
    it is larger than max_size_kb kilobytes. max_size_kb of None means
    the default (1024 KB); 0 disables the size cap. Binary files are
    always skipped. Unreadable files are not skipped here — scan_file()
    already returns no findings for those.

    A FIFO, a socket or a device node is not a regular file, and open()
    on one of them blocks: a tree holding `fifo.py` used to hang the
    scan for ever (issue #491). A symlink is judged by what it points
    at, so a symlink to a regular file is still scanned.
    """
    if max_size_kb is None:
        max_size_kb = DEFAULT_MAX_SIZE_KB
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return None
    if not stat.S_ISREG(mode):
        return "not a regular file"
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
    if _is_sfc(path):
        lines = _sfc_script_lines(lines)
    return scan_lines(path, lang, lines, config)


_SFC_EXTS = frozenset({".vue", ".svelte"})
_SFC_SCRIPT_OPEN = re.compile(r"<script\b[^>]*>", re.IGNORECASE)
_SFC_SCRIPT_CLOSE = re.compile(r"</script\s*>", re.IGNORECASE)


def _is_sfc(path):
    """True for Vue / Svelte single-file components."""
    return os.path.splitext(path)[1].lower() in _SFC_EXTS


def _sfc_script_lines(lines):
    """Keep only the <script> block contents of a .vue/.svelte file.

    Template markup, styles and everything outside a <script> block
    are blanked to spaces, so the returned list has exactly the same
    length and line numbering as the input: findings point at the
    real lines in the component file, snippets come from the original
    lines, and column positions inside kept code stay exact. Several
    <script> blocks (plain and `setup`, `lang="ts"`) are all kept;
    an unclosed block runs to end of file. A `<script>` tag split
    across lines is not recognised — keep such tags on one line.
    """
    out = []
    in_script = False
    for line in lines:
        kept = [" "] * len(line)
        i = 0
        while i < len(line):
            if in_script:
                close = _SFC_SCRIPT_CLOSE.search(line, i)
                if close is None:
                    kept[i:] = line[i:]
                    i = len(line)
                else:
                    kept[i:close.start()] = line[i:close.start()]
                    i = close.end()
                    in_script = False
            else:
                open_m = _SFC_SCRIPT_OPEN.search(line, i)
                if open_m is None:
                    i = len(line)
                else:
                    i = open_m.end()
                    in_script = True
        out.append("".join(kept))
    return out


def scan_lines(path, lang, lines, config=None):
    """Scan already-read `lines` as `lang`, reported under `path`.

    The shared core of scan_file() and the stdin scan (issue #143):
    the same rules, custom rules, config severity overrides and inline
    suppressions run over in-memory lines as over a file's lines, so a
    piped snippet behaves exactly like a file scan.
    """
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
    # The above-line form only counts on a comment-only line (issue
    # #578): a trailing suppression on a code line silences that line
    # alone and must not leak onto the next line's findings.
    findings = [f for f in findings
                if not _suppressed(lines[f.line - 1], f.rule_id)
                and not (f.line > 1
                         and _above_line_suppressed(lines[f.line - 2],
                                                    f.rule_id))]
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
    root_id = _dir_identity(root)
    stack = [(root, (root_id,) if root_id else ())]
    while stack:
        dirpath, ancestors = stack.pop()
        try:
            entries = list(os.scandir(dirpath))
        except OSError:
            continue
        rel_dir = os.path.relpath(dirpath, root)
        child_dirs = []
        filenames = []
        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                is_dir = False
            if is_dir:
                child_dirs.append(entry)
            else:
                filenames.append(entry.name)
        for entry in reversed(child_dirs):
            d = entry.name
            child = entry.path
            rel = d if rel_dir == "." else rel_dir + "/" + d
            if _is_excluded_dir(d, child, excluded):
                continue
            if _exclude_path_match(rel, excludes):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if not _negation_may_match(rel, ignore_patterns):
                    if stats is not None:
                        stats["ignored"] += _count_scannable(child)
                    continue
                # a negated file may live under this directory:
                # walk it and let the per-file check decide
            identity = _dir_identity(child)
            if identity is not None and identity in ancestors:
                continue
            stack.append((child,
                          ancestors + ((identity,) if identity else ())))
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if not detect_lang(p):
                continue
            rel = os.path.relpath(p, root)
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fn, pat)
                   for pat in (excludes or [])):
                continue
            if _exclude_path_match(rel, excludes):
                continue
            if ignore_patterns and ignore_match(rel, ignore_patterns):
                if stats is not None:
                    stats["ignored"] += 1
                continue
            yield p


def _known_rule_ids(plan):
    """Every rule id this run can emit: the built-in catalogue plus the
    custom_rules declared by any config in the plan.

    Replayed cache findings are checked against this set (issue #727):
    a cache must not be able to report a rule the scanner does not
    have, and a custom rule must keep working from cache.
    """
    ids = {rule[0] for rule in RULES}
    for _root, config, _pats in plan:
        if not config:
            continue
        for rule in config.get("custom_rules") or ():
            if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                ids.add(rule["id"])
    return ids


def _finding_from_dict(d, known_ids=None):
    """Rebuild a Finding from its to_dict() form, or None if malformed.

    With `known_ids` (the rules of this run) the finding is also checked
    against the catalogue: a cache entry carrying an unknown rule id is
    rejected instead of replayed (issue #727).
    """
    if not isinstance(d, dict):
        return None
    rule_id = d.get("rule_id")
    if not isinstance(rule_id, str):
        return None
    if known_ids is not None and rule_id not in known_ids:
        return None
    severity = d.get("severity")
    if severity not in SEV_ORDER:
        return None
    if not isinstance(d.get("path"), str):
        return None
    if not isinstance(d.get("line"), int) or d["line"] < 1:
        return None
    for field in ("title", "snippet", "why", "fix"):
        if not isinstance(d.get(field), str):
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
        # Restore the sink-call identity (issue #386) so findings
        # rebuilt from a cache entry dedupe exactly like fresh ones;
        # anything but a string falls back to None, so a tampered
        # cache cannot inject a bogus identity.
        call = d.get("call")
        if not isinstance(call, str):
            call = None
        return Finding(rule_id, severity, d["title"], d["path"],
                       d["line"], d["snippet"], d["why"], d["fix"],
                       d.get("taint_flow"), cwe=cwe, trace=trace, call=call)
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


def _cache_entry_digest(findings):
    """Digest over a cache entry's findings payload (issue #727).

    The cache file is untrusted input: --cache is commonly pointed at a
    file restored from shared storage or committed to the repository, so
    a cache written elsewhere can be edited between two runs. Replaying
    its findings verbatim let such an edit hide a real finding (empty
    the list) or invent one (rewrite the rule id). The digest turns an
    edited payload into a cache miss, i.e. a full rescan.

    Set LOOPHALT_CACHE_KEY to key the digest with a secret the cache
    file does not carry: anyone who can read the cache can then no
    longer recompute a valid digest for a payload they forged.
    """
    secret = os.environ.get("LOOPHALT_CACHE_KEY", "")
    blob = json.dumps(findings, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(
        (secret + "\0" + blob).encode("utf-8")).hexdigest()


def _cache_entry_digest_ok(entry):
    """True when the entry's findings still match its own digest."""
    digest = entry.get("digest")
    findings = entry.get("findings")
    if not isinstance(digest, str) or not isinstance(findings, list):
        return False
    return hmac.compare_digest(digest, _cache_entry_digest(findings))


def save_cache(path, entries, config_hash):
    """Write the cache atomically (temp file + rename in the same
    directory). A cache that cannot be written is a warning, never a
    failed scan.

    Every entry is signed on the way out, so reading it back can tell a
    payload this scanner wrote from one edited afterwards (issue #727).
    """
    signed = {}
    for file_path, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        findings = entry.get("findings")
        if not isinstance(findings, list):
            continue
        entry = dict(entry)
        entry["digest"] = _cache_entry_digest(findings)
        signed[file_path] = entry
    data = {"tool": "loophalt", "version": VERSION,
            "cache_version": CACHE_VERSION,
            "config": config_hash, "entries": signed}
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
    twice. The key is (path, line, rule_id, title, snippet, taint, cwe,
    call): identical findings collapse to one, while two genuinely
    different messages from the same rule on the same line are kept —
    including one rule reporting distinct weaknesses on one line
    (CRY004: a CBC IV is CWE-329, a GCM nonce is CWE-323) and two
    distinct same-line sinks with the same taint note (issue #386:
    ``os.system(a); os.system("echo " + a)`` is two findings, while
    ``os.system(a); os.system(a)`` still collapses to one — the call
    is None for every other rule, so their dedupe is unchanged).
    Baseline keys are (rule_id, path, snippet), so non-duplicate
    findings keep exactly the same keys as before.
    """
    seen = {}
    deduped = []
    for f in findings:
        # Compare resolved paths so "proj/x.py" and "./proj/x.py" match.
        # Compare normalised absolute paths so "proj/x.py", "./proj/x.py"
        # and the absolute path match. Symlinks are not resolved: a file
        # and a symlink to it in one root stay distinct, as before.
        key = (os.path.abspath(f.path), f.line, f.rule_id, f.title,
               f.snippet, f.taint, f.cwe, f.call)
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
    known_ids = _known_rule_ids(plan)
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
                    and isinstance(entry.get("findings"), list)
                    and _cache_entry_digest_ok(entry)):
                restored = [_finding_from_dict(d, known_ids)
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
            fresh = [f for f in (_finding_from_dict(d, known_ids)
                                 for d in dicts) if f is not None]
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
               rule_errors=0, files_scanned=0, baseline_hidden=0):
    """Write findings and scan counters, including summary.files_scanned.

    files_scanned is the scanner's admitted-file count: it excludes
    ignored/excluded, binary and oversized files, but includes cache
    hits. Overlapping roots reuse the existing scanner's counting
    policy; a file reused under the same config is not counted again.
    The CLI passes the same counter its zero-file warning reads.
    """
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
    data["summary"]["files_scanned"] = files_scanned
    data["summary"]["baseline_hidden"] = baseline_hidden
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return out_path


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning"}


def _sarif_uri(path):
    """A SARIF artifactLocation URI for a finding path.

    `<stdin>` is not a valid URI reference (SARIF 2.1.0 §3.14.3), so
    stdin findings are reported under the plain relative reference
    "stdin" (PR #417 review fix); real paths are percent-encoded
    (spaces become %20) so the URI stays valid when a path contains
    spaces — the validator unquotes it before opening the file.
    """
    return "stdin" if path == "<stdin>" else quote(path, safe="/")


def _sarif_fingerprints(findings):
    """One stable partialFingerprint per finding, in findings order.

    The base fingerprint is sha1(rule|path|snippet) — keyed on the
    line's own text, not its number, so unrelated edits above the
    finding do not churn it. Two findings can share that base while
    being distinct weaknesses: one rule reporting different CWEs on
    one line (CRY004: a CBC IV is CWE-329, a GCM nonce is CWE-323)
    survives dedupe as two findings, and code scanning would then
    track them as one. Within a base-fingerprint group that spans
    more than one CWE, the earliest CWE partition (by line, then
    findings order — the same ranking _gitlab_vuln_ids uses) keeps
    the plain fingerprint, and every other partition hashes
    rule|path|snippet|CWE, so no existing fingerprint changes unless
    a CWE collision is actually present."""
    findings = list(findings)
    base = [hashlib.sha1(
        ("%s|%s|%s" % (f.rule_id, f.path, f.snippet.strip()))
        .encode("utf-8", "replace")).hexdigest() for f in findings]
    groups = {}
    for idx, fp in enumerate(base):
        groups.setdefault(fp, []).append(idx)
    fps = list(base)
    for idxs in groups.values():
        by_cwe = {}
        for idx in idxs:
            by_cwe.setdefault(findings[idx].cwe, []).append(idx)
        if len(by_cwe) <= 1:
            continue
        ranked = sorted(
            by_cwe.values(),
            key=lambda part: min((findings[i].line, i) for i in part))
        for part in ranked[1:]:
            for idx in part:
                f = findings[idx]
                suffix = f.cwe if f.cwe else "none"
                fps[idx] = hashlib.sha1(
                    ("%s|%s|%s|%s" % (f.rule_id, f.path,
                                      f.snippet.strip(), suffix))
                    .encode("utf-8", "replace")).hexdigest()
    return fps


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
    # Materialize once: _sarif_fingerprints and cwe_taxa both iterate
    # the findings, so a one-shot iterable (e.g. a generator) would
    # otherwise yield an empty report (see write_gitlab).
    findings = list(findings)
    fps = _sarif_fingerprints(findings)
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
        # Custom rules have no README anchor, so a helpUri would
        # point at a dead fragment (issue #379); SARIF allows a rule
        # object without one, so omit it rather than link nowhere.
        entry = {"id": rule["id"],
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

    def _result(f, fp):
        loc = {"physicalLocation": {
            "artifactLocation": {"uri": _sarif_uri(f.path)},
            "region": {"startLine": f.line,
                       "snippet": {"text": f.snippet}},
        }}
        # partialFingerprints let GitHub code scanning track a finding
        # across runs and line moves (Semgrep/CodeQL both emit them).
        # fp comes from _sarif_fingerprints: the plain
        # rule|path|snippet hash unless CWE-differing findings share
        # it, in which case the later CWE partitions hash with their
        # CWE appended — so code scanning can tell them apart without
        # churning every existing fingerprint.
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
                        "artifactLocation": {"uri": _sarif_uri(f.path)},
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

    results = [_result(f, fp) for f, fp in zip(findings, fps)]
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
    # Same treatment as _junit_text, one writer over: control characters other
    # than tab/LF/CR are parse errors in HTML too, and html.escape leaves them
    # untouched, so a snippet carrying one (e.g. \x01 in a string literal)
    # landed raw in the report (#772). Render them as visible backslash
    # escapes, the way the JUnit writer has since #204.
    clean = lambda text: _junit_text(text)  # noqa: E731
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
            parts.append(f"<pre>{esc(clean(f.snippet))}</pre>")
            if f.taint:
                parts.append(f'<p class="taint">taint: '
                             f"{esc(clean(f.taint))}</p>")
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


def _gitlab_id_path(path, root=None):
    """Path folded into a GitLab vulnerability id (issue #380).

    With a root, a finding under the root is identified by its
    root-relative path — the same normalisation the baseline uses
    (`_baseline_path`) — so the same code keeps the same id whatever
    spelling the scan was invoked with (relative, absolute or
    `./`-prefixed), and GitLab keeps the vulnerability's dismissal
    and tracking history across local and CI runs. A finding outside
    the root has no root-relative spelling, so it keeps its supplied
    spelling (normalised) and its id does not change; without a root
    every finding keeps its supplied spelling.
    """
    if root is not None:
        try:
            abs_path = os.path.abspath(path)
            abs_root = os.path.abspath(root)
            if os.path.commonpath((abs_path, abs_root)) == abs_root:
                return _baseline_path(path, root)
        except ValueError:  # paths on different drives (Windows)
            pass
    return os.path.normpath(path).replace(os.sep, "/")


def _gitlab_vuln_id(f, root=None):
    """Stable vulnerability id: sha256 of the baseline key
    (rule id, path, snippet) — so the same finding keeps the same id
    across scans, and a finding survives small line shifts. The path
    is the GitLab id path (issue #380): root-relative when the
    finding sits under the scan root, the supplied spelling
    otherwise, so the id does not change with the path spelling the
    scan was invoked with."""
    key = "|".join((f.rule_id, _gitlab_id_path(f.path, root), f.snippet))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _gitlab_vuln_ids(findings, root=None):
    """One unique vulnerability id per finding, in findings order.

    The schema requires each vulnerability `id` to be unique within
    the report, but the baseline key (rule id, path, snippet) is not:
    the same construct flagged on two lines — or two messages from
    one rule on one line — shares a baseline key. Occurrences of a
    key are ranked by line (never by their order in `findings`):
    the earliest keeps the plain baseline hash, so existing ids do
    not change, and later occurrences hash the key plus their rank.
    Ids therefore depend neither on report order nor on absolute
    line numbers — shifting every occurrence by the same number of
    lines keeps each id, so GitLab's vulnerability history and
    triage state survive small edits. The path in the key is the
    GitLab id path (issue #380), so ids also do not depend on the
    path spelling the scan was invoked with."""
    findings = list(findings)
    groups = {}
    for idx, f in enumerate(findings):
        key = "|".join((f.rule_id, _gitlab_id_path(f.path, root),
                        f.snippet))
        groups.setdefault(key, []).append(idx)
    ids = [None] * len(findings)
    for key, idxs in groups.items():
        idxs.sort(key=lambda i: (findings[i].line, i))
        for rank, idx in enumerate(idxs, start=1):
            if rank == 1:
                ids[idx] = _gitlab_vuln_id(findings[idx], root)
            else:
                ids[idx] = hashlib.sha256(
                    f"{key}|{rank}".encode("utf-8")).hexdigest()
    return ids


def write_gitlab(findings, out_path, root=None):
    """GitLab SAST report (schema 15.x).

    One vulnerability entry per finding: `id` is the stable hash of
    the baseline key, made unique per finding when two findings share
    a baseline key (see `_gitlab_vuln_ids`), `category` is always
    "sast", `severity` maps
    Loophalt's critical/high/medium onto GitLab's Critical/High/
    Medium, and `identifiers` carries the Loophalt rule id (with a
    link to the rule docs) plus the rule's CWE identifier (with a
    link to the MITRE CWE page). `confidence` is High for
    taint-tracked findings and Medium otherwise. A clean scan emits
    an empty `vulnerabilities` list with the same `scan` block.
    `root` is the directory the scan runs from (issue #380): finding
    paths under it are folded into vulnerability ids root-relative,
    so the same code keeps the same id across path spellings;
    without a root the supplied path spelling is used, as before.
    """
    # Materialize once: _gitlab_vuln_ids iterates the findings and
    # the zip below iterates them again, so a one-shot iterable
    # (e.g. a generator) would otherwise yield an empty report.
    findings = list(findings)
    # Schema 15.x pins start_time/end_time to
    # ^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$ (UTC, no "Z" suffix and
    # no numeric offset), so format the UTC time without either.
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    vuln_ids = _gitlab_vuln_ids(findings, root)
    vulns = [{
        "id": vid,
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
    } for f, vid in zip(findings, vuln_ids)]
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
            "analyzer": {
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


def _baseline_covers(f, known, root=None):
    """True if a baseline entry covers finding f.

    A plain entry (no "cwe", as written by older versions and for
    findings without a CWE) covers any finding with the same
    (rule_id, path, snippet) key. A CWE-qualified entry covers only
    a finding with the same key AND the same CWE, so one rule
    reporting distinct weaknesses on one line (CRY004: CBC is
    CWE-329, GCM is CWE-323) no longer hides the other weakness
    behind a single baseline entry. No format bump: the "cwe" field
    is optional, format-2 baselines without it keep working exactly
    as before, and older versions ignore the extra field."""
    if (_baseline_key(f, root) in known or
            _baseline_key(f) in known):
        return True
    if f.cwe is None:
        return False
    return ((_baseline_key(f, root) + (f.cwe,)) in known or
            (_baseline_key(f) + (f.cwe,)) in known)


def write_baseline(findings, out_path, root=None):
    """Write a baseline, using root-relative keys when root is provided.

    A rootless call normalizes each finding's existing path spelling; the
    scanner also checks that normalized path for compatibility.
    """
    entries = []
    for f in findings:
        entry = {"rule_id": f.rule_id, "path": f.path,
                 "normalized_path": _baseline_path(f.path, root),
                 "line": f.line, "snippet": f.snippet}
        # A CWE-qualified entry covers only its own CWE (see
        # _baseline_covers): one rule reporting distinct weaknesses
        # on one line must not hide the other behind a single entry.
        # The field is optional, so format-2 baselines written
        # without it keep working exactly as before — no format bump.
        if f.cwe:
            entry["cwe"] = f.cwe
        entries.append(entry)
    data = {
        "tool": "loophalt",
        "version": VERSION,
        "format": _BASELINE_FORMAT,
        "entries": entries,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return out_path


def load_baseline(path):
    """Return the set of baseline keys in a baseline.

    Format 2 entries prefer normalized_path. Root-aware entries are
    relative to the scan root; rootless entries retain a normalized form of
    the original finding path. Older baselines lack the format marker and
    are rejected because their paths are not comparable safely.

    A key is (rule_id, path, snippet) for a plain entry, and
    (rule_id, path, snippet, cwe) for a CWE-qualified entry (see
    write_baseline): a qualified entry covers only its own CWE, so
    one rule reporting distinct weaknesses on one line no longer
    hides the other behind a single entry. Entries without "cwe"
    keep the plain 3-tuple, so baselines written before CWE
    qualification keep working exactly as before."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("baseline is not a JSON object")
    baseline_format = data.get("format", 1)
    if baseline_format == 1:
        raise ValueError("baseline format 1 uses legacy paths; regenerate "
                         "it with --write-baseline")
    if baseline_format != _BASELINE_FORMAT:
        raise ValueError("unsupported baseline format %r (this version "
                         "supports format %d)" %
                         (baseline_format, _BASELINE_FORMAT))
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("baseline 'entries' is not a list")
    keys = set()
    for e in entries:
        if not isinstance(e, dict):
            raise ValueError("baseline entry is not a JSON object")
        key = (e["rule_id"], e.get("normalized_path", e["path"]),
               e["snippet"])
        if e.get("cwe"):
            key = key + (e["cwe"],)
        keys.add(key)
    return keys


# ---------------------------------------------------------------------------
# --fix-dry: suggested patches as unified diffs (never modifies files)
# ---------------------------------------------------------------------------

def _one_line_diff(path, lineno, old_line, new_line):
    return "".join(difflib.unified_diff(
        [old_line + "\n"], [new_line + "\n"],
        fromfile=f"{path}:{lineno} (current)",
        tofile=f"{path}:{lineno} (suggested)"))


def _py_hashlib_aliases(lines):
    """Return module names bound to Python's `hashlib`."""
    aliases = ["hashlib"]
    seen = {"hashlib"}
    found = []
    try:
        tree = ast.parse("".join(lines))
    except SyntaxError:
        for ln in lines:
            code = ln.split("#", 1)[0]
            for m in re.finditer(r"\bhashlib\s+as\s+([A-Za-z_]\w*)", code):
                found.append(m.group(1))
    else:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "hashlib" and alias.asname:
                        found.append(alias.asname)
    for name in found:
        if name not in seen:
            seen.add(name)
            aliases.append(name)
    return aliases


def _rewrite_weak_hash_call(raw, alg, aliases, ignore_case=False):
    mods = "|".join(re.escape(a) for a in aliases)
    alg_pat = f"(?i:{alg})" if ignore_case else alg
    pat = (
        rf"(?<![\w.])((?:{mods})\.){alg_pat}\b"
        rf"|(?<![\w.]){alg_pat}(?=\s*[.(])"
        rf"|(?<=['\"]){alg_pat}(?=['\"])"
    )
    return re.sub(pat, lambda m: (m.group(1) or "") + "sha256", raw)


def suggest_fix(finding, lines, lang=None):
    """Return (old_line, new_line, note) or None if no safe suggestion.

    `lang` is the language the finding was scanned as. File scans
    derive it from the path's extension; a stdin finding's path is
    `<stdin>` (or a --stdin-filename whose extension may name another
    language), so the caller passes the resolved stdin language
    instead (PR #417 review fix) — otherwise a Ruby finding piped
    through stdin would get the Python fix value.
    """
    raw = lines[finding.line - 1]
    rid = finding.rule_id
    if lang is None:
        # Extension only — never the on-disk shebang: suggest_fix
        # must not open the finding's path.
        lang = LANG_BY_EXT.get(
            os.path.splitext(finding.path)[1].lower())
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
        # Only the function reference: hashlib (or its alias) + .md5, a
        # package/bare call such as md5.New(), md5(...), or a 'md5' literal.
        # Never identifiers that merely contain md5 or unrelated obj.md5.
        aliases = _py_hashlib_aliases(lines) if lang == "py" else ["hashlib"]
        new = _rewrite_weak_hash_call(raw, "md5", aliases)
        if new != raw:
            return raw, new, ("mechanical rename only — for passwords use "
                              "bcrypt/argon2, not SHA-256")
    if rid == "CRY002" and "sha1" in raw:
        aliases = _py_hashlib_aliases(lines) if lang == "py" else ["hashlib"]
        new = _rewrite_weak_hash_call(raw, "sha1", aliases, ignore_case=True)
        if new != raw:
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
        if lang == "rb":
            # Ruby ssl_version pins (issue #287): a dotted "TLSv1.2" is
            # not a valid Ruby ssl_version value, so suggest the
            # underscore form instead. The _1 form must come before the
            # bare form, or ":TLSv1" would match inside ":TLSv1_1" and
            # corrupt it.
            for a, b in ((":TLSv1_1", ":TLSv1_2"), (":TLSv1", ":TLSv1_2"),
                         (":SSLv3", ":TLSv1_2"), (":SSLv23", ":TLSv1_2"),
                         ('"TLSv1_1"', '"TLSv1_2"'), ('"TLSv1"', '"TLSv1_2"'),
                         ('"SSLv3"', '"TLSv1_2"'), ('"SSLv23"', '"TLSv1_2"'),
                         ("'TLSv1_1'", "'TLSv1_2'"), ("'TLSv1'", "'TLSv1_2'"),
                         ("'SSLv3'", "'TLSv1_2'"), ("'SSLv23'", "'TLSv1_2'")):
                if a in raw:
                    return raw, raw.replace(a, b), None
            return None
        if lang == "cs":
            # C# version pins (issue #701): SslProtocols.Tls is TLS 1.0.
            # The \b keeps a Tls12/Tls13 on the same line intact — a
            # digit is a word char, so "Tls" never matches inside them.
            new = raw
            new = re.sub(r"SslProtocols\.Tls11\b", "SslProtocols.Tls12", new)
            new = re.sub(r"SslProtocols\.Tls10\b", "SslProtocols.Tls12", new)
            new = re.sub(r"SslProtocols\.Tls\b", "SslProtocols.Tls12", new)
            new = re.sub(r"SecurityProtocolType\.Tls11\b",
                         "SecurityProtocolType.Tls12", new)
            new = re.sub(r"SecurityProtocolType\.Tls\b",
                         "SecurityProtocolType.Tls12", new)
            if new != raw:
                return raw, new, None
            return None
        for a, b in (("tls.VersionTLS10", "tls.VersionTLS12"),
                     ("tls.VersionTLS11", "tls.VersionTLS12"),
                     ("'TLSv1.1'", "'TLSv1.2'"), ('"TLSv1.1"', '"TLSv1.2"'),
                     ("'TLSv1'", "'TLSv1.2'"), ('"TLSv1"', '"TLSv1.2"')):
            if a in raw:
                return raw, raw.replace(a, b), None
    if rid == "RAND004":
        # rand()/mt_rand() -> random_int() is a drop-in: same (min, max)
        # arguments, CSPRNG-backed since PHP 7. Only when the call takes
        # arguments — random_int() with none is a fatal error. uniqid() /
        # lcg_value() / array_rand() / str_shuffle() have no drop-in
        # replacement, so they stay suggestion-less.
        new = re.sub(r"(?<![\w.])(?:mt_)?rand\s*\(\s*(?=[^)\s])",
                     "random_int(", raw)
        if new != raw:
            return raw, new, "needs: PHP 7+ (random_int)"
    if rid == "TLS003":
        new = raw
        note = None
        new = re.sub(r"ssl\.CERT_NONE\b", "ssl.CERT_REQUIRED", new)
        new = re.sub(r"_create_unverified_context\s*\(",
                     "create_default_context(", new)
        new = re.sub(r"(check_hostname\s*=\s*)False", r"\1True", new)
        new = re.sub(r"(strictSSL\s*:\s*)false", r"\1true", new)
        new = re.sub(
            r"(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"])0(['\"])",
            r"\g<1>1\g<2>", new)
        new = re.sub(
            r"(NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*)0(?![\d'\"])",
            r"\g<1>1", new)
        before_verifyhost = new
        new = re.sub(r"(CURLOPT_SSL_VERIFYHOST\s*,\s*)(0|false)\b",
                     r"\g<1>2", new)
        if new != before_verifyhost:
            note = ("2 = verify the host name matches the certificate "
                    "(0 = no check at all)")
        new = re.sub(r"(['\"]verify['\"]\s*=>\s*)false", r"\1true", new)
        # Ruby (issue #358): HTTParty `verify: false` and Faraday /
        # OpenURI `verify_mode:` / `ssl_verify_mode: VERIFY_NONE`.
        new = re.sub(r"(verify\s*:\s*)false", r"\1true", new)
        new = re.sub(r"(verify_mode\s*:\s*)OpenSSL::SSL::VERIFY_NONE",
                     r"\1OpenSSL::SSL::VERIFY_PEER", new)
        if new != raw:
            return raw, new, note
    if rid == "COOKIE001":
        new = raw
        new = re.sub(
            r"((?:SESSION|CSRF)_COOKIE_(?:HTTPONLY|SECURE)\s*=\s*)False",
            r"\1True", new)

        def _true_for(m):
            # Preserve the literal's capitalisation: Python True,
            # JS/PHP true.
            return m.group(1) + ("True" if m.group(2)[:1].isupper()
                                  else "true")

        new = re.sub(r"(?i)(httponly['\"]?\s*(?::|=>|=)\s*)(false)",
                     _true_for, new)
        new = re.sub(r"(?i)(secure['\"]?\s*(?::|=>|=)\s*)(false)",
                     _true_for, new)
        if new != raw:
            return raw, new, None
        # Heuristic shape: .set_cookie(...) with no HttpOnly flag at all.
        # Python only: Flask/Django set_cookie() both accept httponly as
        # a keyword argument, so appending it before the closing paren is
        # safe. The JS res.cookie() shape is left out — a third positional
        # argument may already be the options object, so appending a
        # fourth would silently not apply.
        if "httponly" not in raw.lower() and re.search(
                r"\.set_cookie\s*\(.*\)\s*$", raw):
            new = re.sub(r"\)\s*$", ", httponly=True)", raw.rstrip())
            if new != raw:
                return raw, new, None
    if rid == "JWT002":
        new = raw
        notes = []
        # Weak secret literal -> environment lookup, in the scanned
        # language's idiom (a .ts/.mts/.cts file is scanned as js).
        env_expr = {
            "py": 'os.environ["JWT_SECRET"]',
            "js": "process.env.JWT_SECRET",
            "php": "getenv('JWT_SECRET')",
            "rb": 'ENV["JWT_SECRET"]',
        }.get(lang)
        if env_expr:
            m = re.search(
                r"(?i)\bjwt(?:\.|::)(?:verify|decode|sign|encode)\b"
                r"[^\n]*?(['\"])(?:secret|changeme|password|123456|key)\1",
                raw)
            if m:
                new = raw[:m.start(1)] + env_expr + raw[m.end(0):]
                notes.append("set JWT_SECRET in the environment"
                             + ("; needs: import os" if lang == "py"
                                else ""))
        # 'none' in the accepted algorithms -> HS256 (the standard
        # default). Only the token inside the algorithms list is
        # touched, so a stray 'none' string elsewhere on the line is
        # left alone.
        for pat in (r"(?i)algorithms?\s*[:=]\s*\[[^\]]*['\"]none['\"]",
                    r"WithValidMethods\s*\([^)]*['\"]none['\"]"):
            m = re.search(pat, new)
            if m:
                span = m.group(0)
                fixed = re.sub(
                    r"(?i)(['\"])none\1",
                    lambda g: g.group(1) + "HS256" + g.group(1),
                    span, count=1)
                new = new[:m.start()] + fixed + new[m.end():]
                notes.append("HS256 is the standard default — only allow "
                             "algorithms your issuer actually uses")
                break
        fixed_sig = re.sub(r"(['\"]verify_signature['\"]\s*:\s*)False",
                           r"\1True", new)
        if fixed_sig != new:
            new = fixed_sig
            notes.append("signature verification restored")
        if new != raw:
            return raw, new, "; ".join(notes) or None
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


def print_fix_dry(findings, files_lines, lang=None):
    any_fix = False
    for f in findings:
        lines = files_lines.get(f.path)
        if not lines:
            continue
        sug = suggest_fix(f, lines, lang)
        if not sug or sug[0].rstrip("\n") == sug[1].rstrip("\n"):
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
                    "JS/TS, Python, Go, PHP, Ruby, Rust, C# and "
                    "Dockerfiles, plus Terraform and Kubernetes "
                    "manifests." % VERSION)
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
    s.add_argument("--exclude", action="append", default=[],
                   help="dir names or patterns to skip "
                        "(comma-separated or repeated)")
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
                        "secrets that were committed and later removed; "
                        "cannot be combined with --diff (issue #493)")
    s.add_argument("--stdin-lang", default=None, metavar="LANG",
                   choices=["cs", "docker", "go", "js", "php", "py", "rb",
                            "tf", "yaml"],
                   help="language of stdin when scanning '-' (issue "
                        "#143); required unless --stdin-filename has a "
                        "known extension")
    s.add_argument("--stdin-filename", default=None, metavar="FILE",
                   help="filename shown in reports for stdin input "
                        "(issue #143); guesses the language from its "
                        "extension and locates .loophalt.json in its "
                        "directory")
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
    # `git diff REF` lists tracked files only. A file that was never
    # added is new in full, so every line of it counts as changed;
    # --exclude-standard keeps what .gitignore and the git excludes
    # ignore out, the same files `git status` does not show.
    untracked = subprocess.run(
        ["git", "-C", root, "ls-files", "--others", "--exclude-standard",
         "-z"], capture_output=True, text=True)
    if untracked.returncode == 0:
        for rel in untracked.stdout.split("\0"):
            path = os.path.abspath(os.path.join(root, rel))
            if not rel or path in changed or not detect_lang(path):
                continue
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            total = data.count(b"\n") + (1 if data and
                                         not data.endswith(b"\n") else 0)
            changed[path] = set(range(1, total + 1))
    return changed


def _materialize_history(root, cap=2000):
    """Write every unique blob from the repo's history (all refs)
    into a temp tree as <sha12>/<path>, so the normal scanner can run
    over history unchanged. Returns (tmpdir, {tmpfile: (path, sha)},
    total_blobs). A file target selects its containing repository,
    not just that file's history. Raises ValueError outside a git repo."""
    if os.path.isfile(root):
        root = os.path.dirname(os.path.abspath(root))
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


def _parse_excludes(raw):
    """Flatten --exclude values (repeated flags, comma-separated, or str)."""
    items = [raw] if isinstance(raw, str) else (raw or [])
    return [part.strip()
            for item in items
            for part in item.split(",")
            if part.strip()]


def _scan_stdin(args):
    """Scan piped stdin (issue #143). Returns (findings, plan, stats,
    display_path, lines, lang).

    `-` is the only path. --stdin-lang states the language;
    --stdin-filename guesses it from the extension and is the path
    shown in reports (default `<stdin>`); its directory is the config
    root, so a piped snippet honours the same .loophalt.json as the
    file it came from. The --max-size cap applies to the piped bytes
    exactly as to a file: at most one byte past the cap is ever read,
    so an unbounded pipe cannot exhaust memory. A --stdin-filename
    matching --exclude, the config's exclude list or .loophaltignore
    is skipped like an ignored file, and binary piped input is
    skipped like a binary file. Raises ValueError with a user-facing
    message on a usage error; stdin is read once, here.
    """
    lang = args.stdin_lang
    display_path = args.stdin_filename or "<stdin>"
    if lang is None and args.stdin_filename:
        # Filename only — never the on-disk shebang: the file at
        # --stdin-filename may be an unrelated script (PR #417 review
        # fix). Without an extension or known name the caller must
        # state the language with --stdin-lang.
        lang = detect_lang(args.stdin_filename, allow_shebang=False)
    if lang is None:
        raise ValueError(
            "scan - needs --stdin-lang "
            "{cs,docker,go,js,php,py,rb,tf,yaml} or --stdin-filename "
            "with a known extension")
    config_root = (os.path.dirname(os.path.abspath(args.stdin_filename))
                   if args.stdin_filename else ".")
    config = load_config(args.config, config_root)
    plan = [(config_root, config, [])]
    if args.stdin_filename:
        # Same ignore/exclude policy as a file passed directly on the
        # command line (issue #155): match the filename against
        # --exclude, the config's exclude list and .loophaltignore,
        # relative to the config root — before reading any piped
        # bytes, so an excluded pipe is never slurped.
        excludes = _parse_excludes(getattr(args, "exclude", ()))
        excludes += config.get("exclude", [])
        rel = os.path.relpath(os.path.abspath(display_path),
                              os.path.abspath(config_root))
        ignore_patterns = load_ignore_patterns(config_root)
        if (any(fnmatch.fnmatch(rel, pat)
                or fnmatch.fnmatch(os.path.basename(display_path), pat)
                for pat in excludes)
                or (ignore_patterns
                    and ignore_match(rel, ignore_patterns))):
            return [], plan, {"scanned": 0, "ignored": 1}, \
                display_path, [], lang
    # Bounded read: at most one byte past the cap, so the oversize
    # check below can still tell, without ever slurping a pipe of
    # unknown length. max_size 0 means uncapped, as for files.
    limit = args.max_size * 1024 + 1 if args.max_size else None
    if hasattr(sys.stdin, "buffer"):
        raw = (sys.stdin.buffer.read(limit) if limit is not None
               else sys.stdin.buffer.read())
    else:
        raw = (sys.stdin.read(limit) if limit is not None
               else sys.stdin.read()).encode("utf-8")
    if args.max_size and len(raw) > args.max_size * 1024:
        # same cap as a file scan (see skip_reason): oversized input is
        # skipped, not scanned — the shared tail reports the count.
        return [], plan, {"scanned": 0, "skipped": 1}, \
            display_path, [], lang
    if (b"\x00" in raw[:SKIP_SNIFF_BYTES]
            and not utf16_encoding(raw[:SKIP_SNIFF_BYTES])):
        # Binary piped input is skipped like a binary file
        # (see skip_reason); UTF-16 text is scanned, as for files.
        return [], plan, {"scanned": 0, "skipped": 1}, \
            display_path, [], lang
    text = raw.decode(utf16_encoding(raw[:SKIP_SNIFF_BYTES]) or "utf-8",
                      errors="replace")
    lines = text.splitlines()
    scan_input = (_sfc_script_lines(lines) if _is_sfc(display_path)
                  else lines)
    findings = scan_lines(display_path, lang, scan_input, config)
    return findings, plan, {"scanned": 1}, display_path, lines, lang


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

    missing = [p for p in args.paths
               if p != "-" and not os.path.exists(p)]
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

    if getattr(args, "diff", None) and args.write_baseline:
        # A diff-filtered baseline looks complete but leaves every
        # pre-existing finding unsuppressed (issue #496).
        print("loophalt: --write-baseline cannot be combined with --diff",
              file=sys.stderr)
        return 2

    if getattr(args, "history", False) and getattr(args, "diff", None):
        # --history findings live under a temp tree, so the --diff
        # changed-line filter can never match them (issue #493): the
        # combined run reported "No loophalts found" (exit 0) even
        # when the history held findings. The two flags also compare
        # different line-number spaces — blob versions vs the ref's
        # version — so there is no correct combined semantics to
        # implement yet; reject loudly instead of reporting clean.
        print("loophalt: --history cannot be combined with --diff",
              file=sys.stderr)
        return 2

    # stdin scan (issue #143): `-` is the only path, and --history
    # needs a repo on disk, so the two never mix.
    stdin_mode = "-" in args.paths
    if stdin_mode:
        if len(args.paths) != 1:
            print("loophalt: '-' cannot be combined with file paths",
                  file=sys.stderr)
            return 2
        if getattr(args, "history", False):
            print("loophalt: --history cannot scan stdin",
                  file=sys.stderr)
            return 2
        if getattr(args, "diff", None):
            # --diff filters findings to git-changed lines, and there
            # is no git path for piped code: silently dropping every
            # finding (and exiting 0) would be worse than refusing
            # (PR #417 review fix).
            print("loophalt: --diff cannot scan stdin",
                  file=sys.stderr)
            return 2
        if args.write_baseline:
            # The baseline root would be the literal path "-", so the
            # stored keys can never match a later file scan (issue #495).
            print("loophalt: --write-baseline cannot be used with stdin",
                  file=sys.stderr)
            return 2

    use_color = not args.no_color and sys.stdout.isatty()
    color = Color(use_color)

    excludes = _parse_excludes(args.exclude)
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
    if stdin_mode:
        # stdin is read once, scanned in memory, and then flows
        # through the same severity filter, baseline, report writers
        # and exit-code contract as a file scan below. --cache does
        # not apply to a one-shot pipe. Exclude / .loophaltignore and
        # the binary / oversize skips apply inside _scan_stdin, and
        # the config still comes from --stdin-filename's directory
        # (or the working directory) via _scan_stdin.
        try:
            (findings, plan, stats, stdin_path,
             stdin_lines, stdin_lang) = _scan_stdin(args)
        except ValueError as exc:
            print(f"loophalt: {exc}", file=sys.stderr)
            return 2
        ignored = stats.get("ignored", 0)
        cached = 0
        skipped = stats.get("skipped", 0)
    else:
        stdin_path = None
        stdin_lines = None
        stdin_lang = None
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

    # A stdin scan's baseline is keyed on the piped file's own path,
    # not on the "-" placeholder: _baseline_root(["-"]) resolves to
    # the working directory plus "-", so a baseline written from the
    # file never matched the same content piped through stdin
    # (PR #417 review fix). With no --stdin-filename there is no file
    # path to key on, so the working directory stands in.
    if stdin_mode:
        scan_roots = [stdin_path] if stdin_path != "<stdin>" else ["."]
    else:
        scan_roots = getattr(args, "paths", None) or [args.path]
    if args.write_baseline:
        try:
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
    baseline_hidden = 0
    if args.baseline:
        try:
            known = load_baseline(args.baseline)
        except (OSError, ValueError, KeyError) as exc:
            print(f"loophalt: cannot read baseline {args.baseline}: "
                  f"{exc}", file=sys.stderr)
            return 2
        try:
            baseline_root = _baseline_root(scan_roots)
        except ValueError as exc:
            print(f"loophalt: cannot read baseline: {exc}",
                  file=sys.stderr)
            return 2
        before = len(findings)
        findings = [f for f in findings
                    if not _baseline_covers(f, known, baseline_root)]
        baseline_hidden = before - len(findings)

    if args.format == "annotations" or args.annotations:
        print_annotations(findings, args.severity)
    else:
        print_report(findings, color, args.severity)
    if baseline_hidden:
        print(color.dim(f"{baseline_hidden} finding(s) hidden by baseline"))
    if ignored:
        print(color.dim(f"{ignored} file(s) skipped by .loophaltignore"))
    if skipped:
        print(color.dim(f"{skipped} file(s) skipped "
                          "(not a regular file, binary or oversized)"))
    if args.cache:
        print(color.dim(f"{cached} file(s) served from cache "
                        f"({args.cache})"))

    if args.json_out:
        if not _write_report(
                lambda: write_json(findings, args.json_out, ignored,
                                   cached=cached, skipped=skipped,
                                   rule_errors=len(_rule_errors),
                                   files_scanned=stats.get("scanned", 0),
                                   baseline_hidden=baseline_hidden),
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
        # Vulnerability ids are root-relative (issue #380): the scan
        # runs from the working directory, so the same code keeps the
        # same id whether it was scanned by a relative, absolute or
        # `./`-prefixed path.
        gitlab_root = os.getcwd()
        if not _write_report(
                lambda: write_gitlab(findings, args.gitlab_out,
                                     gitlab_root),
                args.gitlab_out, "GitLab SAST report"):
            return 2
    if args.fix_dry:
        print(color.bold("\n── Suggested fixes (dry run — nothing modified) ──\n"))
        files_lines = {}
        if stdin_mode:
            # Suggestions diff against the piped lines, not against
            # whatever file --stdin-filename happens to name on disk:
            # opening it would block on a FIFO and exhaust memory on
            # an unbounded device (PR #417 review fix). The fix
            # language is the resolved stdin language, not the
            # report path's extension.
            files_lines[stdin_path] = stdin_lines
        else:
            for path in {f.path for f in findings}:
                try:
                    files_lines[path] = read_text(path).splitlines()
                except OSError:
                    continue
        print_fix_dry(findings, files_lines, lang=stdin_lang)

    if args.fail_on == "never":
        return 0
    bad = any(SEV_ORDER[f._threshold_severity if args.fail_on_explicit
                         else f.severity] <= SEV_ORDER[args.fail_on]
              for f in findings)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

