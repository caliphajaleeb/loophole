<p align="center"><img src=".github/logo.png" width="160" alt="Loophalt logo"></p>

# 🕳️ Loophalt

[![CI](https://github.com/loophalt/loophalt/actions/workflows/ci.yml/badge.svg)](https://github.com/loophalt/loophalt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/loophalt/loophalt)](https://github.com/loophalt/loophalt/releases)
[![License: MIT](https://img.shields.io/github/license/loophalt/loophalt)](LICENSE)
[![Stars](https://img.shields.io/github/stars/loophalt/loophalt)](https://github.com/loophalt/loophalt/stargazers)

🌐 **Website:** https://frinjo.me/loophalt · 📦 **Latest release:** [v1.4.0](https://github.com/loophalt/loophalt/releases/tag/v1.4.0)

> **Renamed in v1.4.0:** Loophalt was previously called **Loophole**. Old
> commands (`python3 loophole.py ...`), `.loophole.json` configs and
> `.loopholeignore` files keep working — see the changelog.

This project is tested with BrowserStack.

**Loophalt** is a zero-dependency static security scanner that finds the holes
in your code — hardcoded secrets, SQL injection, XSS, command injection, weak
crypto and more — across **JavaScript/TypeScript, Python, Go, PHP, Ruby, Rust, C#
and Dockerfiles, plus Terraform and Kubernetes manifests**. 183 rules, taint tracking, SARIF output — one Python file, no dependencies, no network calls.
It also explains *why* each finding matters, suggests a fix, and can print
mechanical fix suggestions as diffs without ever touching your files.

```bash
python3 loophalt.py scan ./src
# or, with the wrapper on your PATH:
loophalt scan ./src
```

```text
$ loophalt scan ./app.py
Loophalt found 3 issue(s): 1 critical, 2 high

── CRITICAL (1) ──────────────────────────────────────────────────
  CMD002 Command injection via shell (Python)
  app.py:9
  › os.system("ping -c1 " + host)

── HIGH (2) ──────────────────────────────────────────────────────
  SEC002 Hardcoded password
  app.py:3
  › password = "hunter2secret"

  SQLI002 SQL injection via string formatting (Python)
  app.py:6
  › return conn.execute("SELECT * FROM users WHERE name = '" + name + "'")
```

📊 **Measured, not marketed:** on a hand-labelled corpus Loophalt detects
72% of vulnerable files — 100% when the dangerous value is built at the
sink — with the misses published too. Full method and numbers:
[BENCHMARK.md](BENCHMARK.md).

**Also from Loophalt:** [MergeGate](https://github.com/loophalt/mergegate) —
free, open-source PR triage for maintainers: AI-slop scoring and
duplicate/competing-PR detection in one GitHub Action. (This repo runs it
on its own PRs.)

## Why another scanner?

Most scanners are either heavyweight SaaS products or regex grep-scripts with
noisy output. Loophalt sits in the middle:

- **Single file, stdlib only** — no install, no dependencies, runs anywhere
  Python 3.8+ exists. Drop it into CI in seconds.
- **Taint-aware (v1)** — it doesn't just pattern-match sinks; it tracks
  variables assigned from request/user input (`req.query`, `ctx.query`
  (Koa), `request.query` (Fastify), `request.args`,
  `$_GET`, `r.URL.Query()`, …) and flags when they *flow* into dangerous
  sinks, including direct `query($_GET['id'])` usage.
- **Near-zero false positives** — parameterized queries, `textContent`,
  `execFile` with literals, `crypto.randomUUID`, env-var secrets and friends
  are all recognized as safe.
- **Fix suggestions, not just findings** — `--fix-dry` prints unified diffs
  for safe mechanical fixes. It never modifies your files.

## Quick start

```bash
# scan a directory or file
python3 loophalt.py scan ./src

# scan several paths in one invocation — one merged report, one exit code
python3 loophalt.py scan ./src ./tools extra.py

# JSON report for tooling
python3 loophalt.py scan ./src --json report.json

# SARIF for GitHub code scanning
python3 loophalt.py scan ./src --sarif results.sarif

# GitHub workflow-command annotations: one ::error/::warning per finding,
# shown inline on the PR diff with no SARIF upload step
python3 loophalt.py scan ./src --format annotations
# (--annotations is shorthand for --format annotations)

# self-contained HTML report (inline CSS, no external assets)
python3 loophalt.py scan ./src --html report.html

# JUnit XML for CI dashboards (Jenkins, GitLab CI, Azure DevOps, CircleCI)
python3 loophalt.py scan ./src --junit report.xml

# GitLab SAST report for the Security Dashboard / merge request widget
python3 loophalt.py scan ./src --gitlab gl-sast-report.json

# adopt on an existing codebase: record today's findings as a baseline,
# then fail CI only on NEW ones
python3 loophalt.py scan ./src --write-baseline baseline.json
python3 loophalt.py scan ./src --baseline baseline.json

# every finding carries a priority score and band (P1–P4) in the
# terminal, JSON and SARIF reports — severity + taint verification +
# rule class — so the fix-first order is obvious: clear the P1s first

# show suggested fixes as diffs (read-only)
python3 loophalt.py scan ./src --fix-dry

# scan piped code instead of a file (editor / pre-commit / pipeline input)
echo 'eval(x)' | python3 loophalt.py scan - --stdin-lang py

# list all rules
python3 loophalt.py scan --rules .

# show what one rule checks, its severity and how to fix it
python3 loophalt.py scan --explain SEC001

# only critical findings, skip tests
python3 loophalt.py scan ./src --severity critical --exclude 'tests/*'
```

Exit code is **1** when any critical/high finding exists (CI-friendly),
**0** otherwise.

Use `--fail-on {critical,high,medium,never}` to change the threshold
(default: `high`). `--fail-on medium` also fails on medium findings;
`--fail-on never` always exits **0** (report-only). The threshold compares
against post-override severities (`.loophalt.json`), and suppressed findings
are excluded. `--severity` is the minimum severity for the *whole run*:
findings below it appear in no output — console, JSON/SARIF/HTML/JUnit/
GitLab reports, summary counts and baseline records — and never affect the
exit code. `--fail-on` then decides the exit code among the findings that
survive `--severity`, so `--severity critical --fail-on medium` exits 1 only
when a critical finding survives. Usage errors still exit 2.

Colour is switched off automatically when stdout is not a TTY, so piped and
redirected output already carries no ANSI escapes. Use `--no-color` to force
plain text even on a terminal — when you `tee` a run into a log file, or when a
CI runner allocates a pseudo-TTY and you want the captured log to stay readable.
The GitHub Action passes it on every run for the same reason:

```bash
python3 loophalt.py scan ./src --no-color | tee scan.log
```

When several paths are given, each root is scanned with its own
`.loophalt.json` and `.loophaltignore`, and all findings are merged into
the single report pipeline (text / JSON / SARIF / HTML / JUnit / GitLab /
baseline / exit code). A file reachable through two of the paths is
reported once: it is scanned under each path's own config, so the
result is the union of the separate runs regardless of path order, and
ignored-file tallies sum across roots. The shown severity comes from the
first path (in argument order) that reports the finding, so that path's
`.loophalt.json` overrides apply; `--fail-on` uses the most severe copy,
so the exit code does not depend on path order.

## Docker

No local Python needed — scan from the container image instead.
The image is `python:3.12-slim`, contains only `loophalt.py`
(stdlib only, no extra dependencies), and runs as a non-root user.

```bash
docker build -t loophalt .
docker run --rm -v "$PWD:/src" loophalt scan /src
```

### Published image (GHCR)

On every release, the smoke-tested image is published to GitHub
Container Registry as `ghcr.io/loophalt/loophalt:<tag>` and
`:latest` — no local build needed:

```bash
docker pull ghcr.io/loophalt/loophalt:latest
docker run --rm -v "$PWD:/src" ghcr.io/loophalt/loophalt:latest scan /src
```

For a specific release, replace `latest` with the tag, for
example `ghcr.io/loophalt/loophalt:v1.2.0`. The entrypoint is
the same (`python3 loophalt.py`), so all `scan` arguments work
unchanged.

That mounts the current directory at `/src` inside the container
and scans it. The exit code is the same as the local scanner:
**1** when any critical/high finding exists, **0** otherwise.

Scan a single file or a different directory the same way:

```bash
docker run --rm -v "$PWD:/src" loophalt scan /src/tests/fixtures/py_vuln.py
docker run --rm -v "$PWD:/src" loophalt scan /src --json /src/report.json
```

Note: with `--json`, `--sarif`, `--html` or `--junit`, write the report to a
path under `/src` so the file lands in your mounted directory.


## GitHub Action

Run Loophalt on every push and pull request, with findings uploaded to
GitHub code scanning (your repo's **Security** tab):

```yaml
name: Security scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required for the SARIF upload

jobs:
  loophalt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: loophalt/loophalt@v1
```

Options (all optional):

| Input | Default | What it does |
|-------|---------|--------------|
| `path` | `.` | File or directory to scan |
| `severity` | `medium` | Minimum severity to report: `critical`, `high` or `medium` |
| `fail-on` | `high` | Lowest severity that fails the scan: `critical`, `high`, `medium` or `never` (report-only). `severity` still controls which findings are reported |
| `exclude` | — | Comma-separated directory names to skip |
| `config` | — | Config file (default: `.loophalt.json` in the scanned root, if present) |
| `baseline` | — | Baseline file: findings recorded in it are hidden, so a scan passes on known findings but still fails on new ones |
| `jobs` | `1` | Parallel workers for the scan (`--jobs`); `0` means one worker per CPU |
| `max-size` | `1024` | Skip files larger than this many kilobytes (`--max-size`); `0` disables the size cap |
| `cache` | — | Opt-in incremental cache file (`--cache`): repeat scans reuse findings for unchanged files |
| `diff` | — | Only report findings on lines changed vs the given git ref (`--diff`, e.g. `origin/main`) — for PR-scoped scans |
| `history` | `false` | Scan every commit's tree for secrets that were removed later (`--history`), instead of the working tree. Cannot be combined with `diff` |
| `write-baseline` | — | Scan, write all findings to this baseline file and exit 0 (`--write-baseline`) |
| `html` | — | Also write a self-contained HTML report (`--html`) |
| `junit` | — | Also write a JUnit XML report (`--junit`, for CI dashboards) |
| `gitlab` | — | Also write a GitLab SAST report (`--gitlab`, schema 15.x) |
| `upload-sarif` | `true` | Upload the SARIF report to code scanning |
| `fail-on-findings` | `true` | Fail the step when findings at or above the `fail-on` threshold exist |
| `python-version` | `3.12` | Python version used to run the scanner |

Example — scan only `src`, never block the build:

```yaml
      - uses: loophalt/loophalt@v1
        with:
          path: src
          fail-on-findings: "false"
```

Example — adopt Loophalt on a legacy codebase with a baseline:

```yaml
      - uses: loophalt/loophalt@v1
        with:
          baseline: loophalt-baseline.json
```

Generate the baseline first and commit it:

```bash
python3 loophalt.py scan . --write-baseline loophalt-baseline.json
```

Findings already recorded in the baseline are hidden, so the workflow
passes on the known findings — but any new finding still fails the build,
which is how a legacy codebase adopts the scanner without failing every
build on day one. A `config` input works the same way for a
`.loophalt.json` kept in a non-standard location:

```yaml
      - uses: loophalt/loophalt@v1
        with:
          config: config/loophalt.json
```

Example — diff-only scan on a pull request (findings only on changed
lines), with a parallel cached scan:

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # --diff needs the base ref present locally
      - uses: loophalt/loophalt@v1
        with:
          diff: origin/main
          jobs: "4"
          cache: .loophalt-cache.json
```

`diff` compares the working tree against the given ref, so the
checkout must fetch enough history for that ref to exist
(`fetch-depth: 0` above). Unset inputs are never passed to the
scanner, so leaving `jobs`/`max-size` out keeps the CLI defaults
(`--jobs 1`, `--max-size 1024`). Report files from `html`/`junit`/
`gitlab` land in the workspace at the paths you give, so upload them
with `actions/upload-artifact` if you want to keep them:

```yaml
      - uses: loophalt/loophalt@v1
        with:
          junit: loophalt-junit.xml
          html: loophalt-report.html
      - uses: actions/upload-artifact@v4
        with:
          name: loophalt-reports
          path: |
            loophalt-junit.xml
            loophalt-report.html
```

## Pre-commit

Catch findings before they are committed, with the
[pre-commit framework](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/loophalt/loophalt
    rev: v1.4.0
    hooks:
      - id: loophalt
```

The hook scans every staged JavaScript, TypeScript, Python, Go, PHP, Ruby, Rust and C#
file and fails the commit when a file has critical or high findings
(the scanner's default exit behaviour). The hook is a `language: python`
hook whose entry is the installed `loophalt` console script — the package
is pip-installable (see `pyproject.toml`).

## AI agent skill

Loophalt ships as an installable **agent skill** (the open SKILL.md
format used by Claude Code and other coding agents):
[`skills/loophalt-security-scan/`](skills/loophalt-security-scan/SKILL.md)
teaches an agent the full workflow — choosing between a full scan, a
`--diff` PR scan and a `--history` secrets audit, triaging findings
from the JSON report (including taint traces), fixing them with each
finding's own guidance, and proving every fix with a re-scan. Copy the
folder into your agent's skills directory (e.g. `.claude/skills/`) and
the agent will reach for Loophalt whenever a security review, a
pre-commit check or a secrets audit comes up. The folder's
`REFERENCE.md` carries the full command and rule tables.

## MCP server

`loophalt_mcp.py` is a zero-dependency **MCP server** (stdio transport)
that puts the scanner inside MCP clients such as Claude Code and
Cursor. It exposes three tools — `scan` (full, `--diff` or `--history`
scans), `explain_rule` and `list_rules` — and relays the scanner's own
JSON report, so the agent sees rule IDs, severities, locations and
fixes. Point your client at it:

```json
{ "mcpServers": { "loophalt": {
    "command": "python3",
    "args": ["/path/to/loophalt_mcp.py"] } } }
```

## Shell completions

Tab-completion for `bash` and `zsh` lives in `completions/`:

```bash
# bash — copy the script into your completions directory, then start
# a new shell (or `source` it for the current session only)
cp completions/loophalt.bash ~/.local/share/bash-completion/completions/loophalt

# zsh — copy the file to a directory on your fpath, then re-run compinit
mkdir -p ~/.zsh/completions
cp completions/_loophalt ~/.zsh/completions/_loophalt
rm -f ~/.zcompdump; compinit
```

If `~/.zsh/completions` is not already on your `fpath`, add this to
`~/.zshrc` before `compinit`:

```zsh
fpath=(~/.zsh/completions $fpath)
```

Both complete the `scan` subcommand, every `scan` flag, the
`--severity` choices (`critical`, `high`, `medium`), file paths for
the report/config options (`--json`, `--sarif`, `--html`, `--junit`,
`--gitlab`, `--config`, `--baseline`, `--write-baseline`, `--cache`), rule IDs for
`--explain`, and files/directories for the scan target. The selftest
suite checks that every flag in `loophalt scan --help` appears in both
files, so the completions cannot silently drift from the CLI.

## Example output

```
Loophalt found 3 issue(s): 1 critical, 2 high, 0 medium

── CRITICAL (1) ──────────────────────────────────────────────
  CMD001 Command injection via child_process (JS/TS)
  src/app.js:33
  › exec(cmd, (err, out) => res.send(out));
  taint: req.query.cmd -> cmd -> exec
  why: Passing user-influenced strings to a shell lets attackers append
  commands (`; rm -rf /`, `$(...)`) that run with the app's privileges.
  fix: Avoid shells entirely: use execFile/spawn with an argument array
  (no shell). Never concatenate input into a command string.
```

## Rules (140)
The catalogue is also available as JSON — the same fields
`scan --explain` shows — so docs and tooling need not maintain the
list by hand:

```console
python3 loophalt.py scan --rules --json rules.json
```

That writes one object per rule with `id`, `languages`, `severity`,
`title`, `cwe` and `help_uri`.

| ID | Severity | What it catches |
|----|----------|-----------------|
| <a name="rule-sec001"></a>SEC001 | high | Hardcoded API key / token / secret (pattern + length) |
| <a name="rule-sec002"></a>SEC002 | high | Hardcoded password assignment |
| <a name="rule-sec003"></a>SEC003 | critical | Private key material in source |
| <a name="rule-sec004"></a>SEC004 | high | AWS access key ID (`AKIA…`) |
| <a name="rule-sec005"></a>SEC005 | medium | High-entropy secret-like string (Shannon entropy) |
| <a name="rule-sqli001"></a>SQLI001 | high | SQL string building — JS/TS (`"…"+`, template literals) |
| <a name="rule-sqli002"></a>SQLI002 | high | SQL string building — Python (f-strings, `%`, `.format`); also Django `.raw()`/`.extra()` and SQLAlchemy `text()` |
| <a name="rule-sqli003"></a>SQLI003 | high | SQL string building — Go (`fmt.Sprintf`, concat) |
| <a name="rule-sqli004"></a>SQLI004 | high | SQL string building — PHP (`.` concat) |
| <a name="rule-sqli005"></a>SQLI005 | high | SQL string building — Ruby (`where`/`find_by_sql` with `#{…}` interpolation) |
| <a name="rule-sqli006"></a>SQLI006 | high | SQL string building — C# (`SqlCommand` / `CommandText` with `$"…{…}"` interpolation, `+` concat, `string.Format`) |
| <a name="rule-sqli007"></a>SQLI007 | high | SQL string building — Rust (`format!`, `+` concat, tainted query to `.query()`/`.execute()`) |
| <a name="rule-xss001"></a>XSS001 | high | Dynamic `innerHTML` / `outerHTML` assignment |
| <a name="rule-xss002"></a>XSS002 | medium | Dynamic `document.write()` |
| <a name="rule-xss003"></a>XSS003 | high | React `dangerouslySetInnerHTML` with dynamic value |
| <a name="rule-xss004"></a>XSS004 | high | PHP `echo`/`<?=` of `$_GET`/`$_POST`/`$_COOKIE` and `$_SERVER` (`PHP_SELF`, `REQUEST_URI`, `HTTP_REFERER`, `HTTP_USER_AGENT`) |
| <a name="rule-cmd001"></a>CMD001 | critical | JS `child_process.exec/spawn` with dynamic command |
| <a name="rule-cmd002"></a>CMD002 | critical | Python `os.system` / `subprocess.getoutput` / `shell=True` with dynamic command |
| <a name="rule-cmd003"></a>CMD003 | critical | Go `exec.Command("sh","-c", …)` / tainted args |
| <a name="rule-cmd004"></a>CMD004 | critical | PHP `system/exec/shell_exec/passthru`/backtick operator with `$` input |
| <a name="rule-cmd005"></a>CMD005 | critical | Ruby `system`/backticks/`exec`/`Open3` with interpolated or tainted command (critical) or dynamic command of unknown origin (high) |
| <a name="rule-cmd006"></a>CMD006 | critical | C# `Process.Start` / `ProcessStartInfo` with user-controlled input, especially `cmd.exe /c` / `powershell` (critical for a shell, high for a tainted argument) |
| <a name="rule-cmd007"></a>CMD007 | critical | Rust `Command::new("sh").arg("-c", …)` with tainted input (critical) / tainted program or argument (high) |
| <a name="rule-cmd008"></a>CMD008 | critical | Command execution via Ruby open() pipe (CWE-78) |
| <a name="rule-path001"></a>PATH001 | high | File operation on user-influenced path (JS/TS, Python `open()` / Flask `send_file` / `send_from_directory`, Go, PHP, Ruby `File.read`/`File.open`/`IO.read`/`send_file`, Rust `fs::read`/`File::open`, C# `File.*`/`FileStream`) |
| <a name="rule-path002"></a>PATH002 | medium | `..` traversal combined with user input |
| <a name="rule-path003"></a>PATH003 | high | Predictable temp file name via `tempfile.mktemp()` (Python), a `/tmp/` path built from `Math.random()`/`Date.now()`/`process.pid` and written with `fs` (JS), or a temp-dir path built from `math/rand`/`time.Now()`/`os.Getpid()` (or a fixed name) written without `O_EXCL` (Go) |
| <a name="rule-rand001"></a>RAND001 | medium | `Math.random()` for tokens/secrets (JS) |
| <a name="rule-rand002"></a>RAND002 | medium | `random` module for secrets (Python) |
| <a name="rule-rand003"></a>RAND003 | medium | `math/rand` for secrets (Go; `crypto/rand` aware) |
| <a name="rule-cry001"></a>CRY001 | high | MD5 for password hashing |
| <a name="rule-cry002"></a>CRY002 | high | SHA-1 for password hashing |
| <a name="rule-cry006"></a>CRY006 | high | SHA-256/SHA-512 for password hashing |
| <a name="rule-cry007"></a>CRY007 | high | Weak bcrypt/argon2 cost factor (rounds < 10; rounds <= 4 is high) |
| <a name="rule-cry008"></a>CRY008 | medium | RSA is quantum-vulnerable (post-quantum migration to ML-KEM/ML-DSA) |
| <a name="rule-cry009"></a>CRY009 | medium | Elliptic-curve crypto (ECDH/ECDSA) is quantum-vulnerable |
| <a name="rule-cry010"></a>CRY010 | medium | Diffie-Hellman/DSA is quantum-vulnerable |
| <a name="rule-cry011"></a>CRY011 | medium | AES-128 is quantum-weakened (prefer AES-256) |
| <a name="rule-cry003"></a>CRY003 | medium | DES / 3DES cipher use |
| <a name="rule-cry004"></a>CRY004 | medium | Hardcoded IV |
| <a name="rule-eval001"></a>EVAL001 | critical | `eval()` / `exec()` / `compile()` with dynamic input (Python only for `exec()`/`compile()`; Rust: rhai `Engine::eval` / `eval_expression` / `run` / `compile`) |
| <a name="rule-eval002"></a>EVAL002 | high | `new Function()` with dynamic input |
| <a name="rule-eval003"></a>EVAL003 | high | PHP `extract()` / `parse_str()` on request data (variable overwrite) |
| <a name="rule-eval004"></a>EVAL004 | critical | Ruby `eval`/`instance_eval` with dynamic input |
| <a name="rule-eval005"></a>EVAL005 | high | Node `vm` module executes user-controlled code (`vm.runInNewContext` / `runInThisContext` / `runInContext` / `compileFunction`) |
| <a name="rule-eval006"></a>EVAL006 | critical | Python dynamic import (`importlib.import_module` / `__import__`) of a user-controlled module name |
| <a name="rule-eval007"></a>EVAL007 | critical | Ruby `require` / `require_relative` / `load` with a user-controlled path |
| <a name="rule-eval008"></a>EVAL008 | critical | JS dynamic `require()` / `import()` of a user-controlled module name |
| <a name="rule-lib001"></a>LIB001 | high | Python `ctypes.CDLL` / `CDLL.LoadLibrary`, PHP `dl()`, JS `ffi.Library` (ffi-napi) / `koffi.load` / `process.dlopen` and Ruby `Fiddle.dlopen` / `Fiddle::Handle.new` on a user-controlled library path — loading a native library from a path the user controls runs arbitrary code |
| <a name="rule-eval009"></a>EVAL009 | critical | PHP `create_function()` with user-controlled code (eval in disguise) |
| <a name="rule-ssrf001"></a>SSRF001 | high | HTTP request URL built from user input |
| <a name="rule-auth001"></a>AUTH001 | medium | Sensitive route without visible auth — Express, Flask, Go (gin/chi/mux), Laravel `Route::` and Symfony `#[Route]`, Rails controllers, Rust axum / actix-web (heuristic) |
| <a name="rule-cors001"></a>CORS001 | medium | Wildcard CORS (`Access-Control-Allow-Origin: *`) |
| <a name="rule-jwt001"></a>JWT001 | high | JWT decoded without verification (`jwt.decode`; Go `ParseUnverified` / nil key function; Rust `dangerous_insecure_decode` / `Validation::new(Algorithm::None)`; C# `JwtSecurityToken` / `ReadJwtToken`) |
| <a name="rule-tls001"></a>TLS001 | high | Disabled TLS verification (JS, Python, PHP, Ruby `verify_mode = OpenSSL::SSL::VERIFY_NONE`, Rust `danger_accept_invalid_certs(true)`) |
| <a name="rule-dbg001"></a>DBG001 | medium | Debug mode enabled (`debug=True`, `DEBUG = True`, Go `net/http/pprof` / `expvar` debug endpoints, Rails `consider_all_requests_local = true`, Ruby `binding.pry` / `byebug` / `debugger`, ASP.NET Core `UseDeveloperExceptionPage()` without an `IsDevelopment()` gate, Rust `dbg!()` left in code) |
| <a name="rule-err001"></a>ERR001 | medium | Stack traces / exception details sent to client (Rust: actix `.body(err.to_string())` / axum `(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())`, incl. `format!("{:?}", err)` Debug rendering) |
| <a name="rule-proto001"></a>PROTO001 | high | Prototype pollution via deep-merge of user input (JS/TS) |
| <a name="rule-deser001"></a>DESER001 | high | Unsafe deserialization (`pickle`, `shelve`, `unserialize`, `yaml.load`; Go `gob.Decode` / `yaml.Unmarshal` on user-controlled input) — PHP `unserialize()` on dynamic data of unknown origin is medium |
| <a name="rule-nosql001"></a>NOSQL001 | high | NoSQL injection — input flowing into MongoDB-style queries |
| <a name="rule-xxe001"></a>XXE001 | high | XML external entity — XML parsers without hardening |
| <a name="rule-redir001"></a>REDIR001 | medium | Open redirect — target taken from user input (JS/TS, Python, Go, PHP, Ruby `redirect_to`) |
| <a name="rule-zip001"></a>ZIP001 | high | Zip Slip — archive extraction without path validation (Go: `archive/zip` / `archive/tar` member names; Ruby: rubyzip `entry.extract` / `zip.extract` with entry-name paths; C#: `ZipFile.ExtractToDirectory` / `ZipArchiveEntry.ExtractToFile` with entry-name paths) |
| <a name="rule-csrf001"></a>CSRF001 | medium | State-changing routes / PHP POST handling, no CSRF protection (Express, Flask, Go net/http, Rust axum / actix-web; app-level heuristic, entrypoint files only except PHP) |
| <a name="rule-csrf002"></a>CSRF002 | medium | CSRF protection disabled — Rails: `skip_before_action :verify_authenticity_token` / `skip_forgery_protection`, or `protect_from_forgery with: :null_session` in a controller that renders HTML forms; JavaScript: csurf/csrf-csrf `ignoreMethods`/`ignoredMethods` naming POST/PUT/PATCH/DELETE |
| <a name="rule-upl001"></a>UPL001 | high | File upload accepted without type validation |
| <a name="rule-redos001"></a>REDOS001 | medium | ReDoS — regex with nested quantifiers |
| <a name="rule-redos002"></a>REDOS002 | high | ReDoS / pattern injection — `RegExp` built from user input (JS, Python, Go, PHP, Ruby, Rust) |
| <a name="rule-redos003"></a>REDOS003 | medium | ReDoS — C# `Regex.IsMatch` / `Match` / `Matches` / `Replace` / `Split` and `new Regex()` with no `TimeSpan` matchTimeout and no `RegexOptions.NonBacktracking` |
| <a name="rule-jwt002"></a>JWT002 | high | JWT `none` algorithm / weak secret / verification disabled — Go: `WithValidMethods(["none"])`, `WithoutClaimsValidation()` |
| <a name="rule-tls002"></a>TLS002 | medium | Weak/outdated TLS versions (SSLv3, TLS 1.0/1.1; Ruby `ssl_version = :TLSv1`) |
| <a name="rule-cry005"></a>CRY005 | medium | ECB mode or zero/static IV |
| <a name="rule-log001"></a>LOG001 | medium | Sensitive data (passwords/tokens) written to logs — including C# `ILogger` / Serilog calls and Rust `log` / `tracing` macros and `println!` |
| <a name="rule-log002"></a>LOG002 | medium | Log injection — user input concatenated or interpolated into a log message (CWE-117; C# `ILogger` / Serilog included) |
| <a name="rule-ldap001"></a>LDAP001 | high | LDAP injection via unescaped input (JS, Python, PHP, Ruby, C#, Rust) |
| <a name="rule-hdr001"></a>HDR001 | medium | Missing security headers (Express/Flask/Go net/http/PHP request handlers/ASP.NET Core minimal APIs/Rust axum and actix-web/Rails entrypoints; app-level heuristic, entrypoint files only except PHP — PHP fires on any request-handling file, with no entrypoint gate) |
| <a name="rule-hdr002"></a>HDR002 | medium | Security header set with a weak value — HSTS max-age below one year or missing, CSP with 'unsafe-inline'/'unsafe-eval', X-Frame-Options other than DENY/SAMEORIGIN (Express/Flask/Go net/http/PHP header()/Rails response.headers, app-level heuristic) |
| <a name="rule-ssti001"></a>SSTI001 | high | Server-side template injection — input used AS the template (EJS/Pug/Jinja2/Go templates/Twig/Ruby ERB/Rust Tera/Handlebars/C# RazorLight/Scriban) |
| <a name="rule-cookie001"></a>COOKIE001 | medium | Cookie set without HttpOnly, or HttpOnly/Secure explicitly disabled (JS/Python/PHP/Rust, Rails `cookies[...]`, Go `http.Cookie`/`http.SetCookie`, ASP.NET `Response.Cookies.Append`/`CookieOptions`, `new Cookie`/`HttpCookie`, hand-built `Set-Cookie` header) |
| <a name="rule-rand004"></a>RAND004 | medium | `rand()`/`mt_rand()`/`uniqid()` for tokens/secrets (PHP) |
| <a name="rule-rand005"></a>RAND005 | medium | `rand` for tokens/secrets (Ruby; `SecureRandom` aware) |
| <a name="rule-tls003"></a>TLS003 | high | TLS validation off via `CERT_NONE`, unverified contexts, `VERIFYHOST=0`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, Ruby `verify: false` / `ssl_verify_mode: VERIFY_NONE`, Rust `set_verify(SslVerifyMode::NONE)` / accept-all `verify_server_cert` |
| <a name="rule-tls004"></a>TLS004 | high | Go `tls.Config{InsecureSkipVerify: true}` |
| <a name="rule-tls005"></a>TLS005 | high | C# TLS validation disabled (`ServerCertificateCustomValidationCallback => true`, `DangerousAcceptAnyServerCertificateValidator`) |
| <a name="rule-tls006"></a>TLS006 | medium | SMTP without TLS (`smtplib.SMTP` with no `.starttls()` before `.login()`/`.sendmail()`; nodemailer `createTransport` with `secure: false` / port 25 without `secure: true`) |
| <a name="rule-cors002"></a>CORS002 | high | CORS reflects any request Origin, or credentials combined with a wildcard origin |
| <a name="rule-crlf001"></a>CRLF001 | medium | HTTP header injection — user-influenced value written into a response header (`setHeader`, `response.headers`, `header()`, Go `Header().Set`/`Add`) |
| <a name="rule-crlf002"></a>CRLF002 | high | PHP `mail()` header injection — user-controlled `$additional_headers` argument, or CR/LF concatenated into `$to`/`$subject` |
| <a name="rule-cmp001"></a>CMP001 | medium | Secret/token compared with `==`/`===` (C# also `.Equals()`) instead of a constant-time compare |
| <a name="rule-redir002"></a>REDIR002 | medium | DOM open redirect — `location` assigned from user input (JS/TS) |
| <a name="rule-xxe002"></a>XXE002 | high | XXE — libxmljs entity expansion enabled (`noent`/`dtdload`) |
| <a name="rule-xss005"></a>XSS005 | high | Unescaped HTML injection sinks — insertAdjacentHTML / v-html / bypassSecurityTrust (JS), template.HTML (Go), Markup (Python/Ruby), Html.Raw (C#), Blade {!! !!} (PHP) (CWE-79) |
| <a name="rule-deser002"></a>DESER002 | high | `jsonpickle.decode` (Python) / `v8.deserialize` (JS) on dynamic data |
| <a name="rule-xss006"></a>XSS006 | high | Python `mark_safe()` / `Markup()` on dynamic values, Jinja `safe` filter on dynamic expressions, `autoescape=False` |
| <a name="rule-deser003"></a>DESER003 | high | `Marshal.load` / `YAML.load` / `Oj.load` on dynamic data (Ruby) — dynamic data of unknown origin is medium; `mode: :strict` / `:compat` and `Oj.strict_load` stay clean |
| <a name="rule-deser004"></a>DESER004 | high | Unsafe .NET deserializer on user-controlled input (C#): `BinaryFormatter` / `LosFormatter` / `SoapFormatter` `.Deserialize`, `NetDataContractSerializer` `.ReadObject` — dynamic data of unknown origin is medium |
| <a name="rule-mass001"></a>MASS001 | high | Rails mass assignment — `.new` / `.create` / `.update` / `.assign_attributes` / `.update_attributes` with raw `params` (Strong Parameters `.permit(...)` stays silent); Python `Model(**request.form)` / `.objects.create(**request.POST)` / `.update(request.json)` with raw request data (explicit fields and validated forms stay silent); Go gin `ShouldBindJSON` / `Bind` / `ShouldBind` and `json.Decode` / `json.Unmarshal` of the request body straight into a struct (binding into a dedicated DTO/request struct stays silent); Rust axum `Json<Model>` / actix `web::Json<Model>` and `serde_json::from_str` of the body into a model that is then persisted (a `CreateUserRequest` DTO, `#[serde(deny_unknown_fields)]`, and read-only bindings stay silent); C# controller action taking an entity and passing it straight to an EF `Add` / `AddRange` / `Update` / `Attach` (a dedicated DTO/input model, a `[Bind(Include = ...)]` parameter and explicit-field construction stay silent) |
| <a name="rule-disp001"></a>DISP001 | high | Dynamic dispatch on user-controlled input — Ruby `send`/`public_send`/`__send__` with a user-controlled method name, or `.constantize` on a user-controlled class name; PHP `call_user_func()` / `call_user_func_array()` with a tainted callable, variable method calls (`$obj->$method()`), and variable variables (`$$var` / `${$var}`); Python `getattr()` / `setattr()` with a user-controlled attribute name (also `__getattribute__`, `__setattr__`, `operator.attrgetter()`); Go reflect `MethodByName()` with a user-controlled method name; C# `Type.GetMethod()` with a user-controlled method name, and `GetProperty()` / `GetField()` with a user-controlled name used for a set; JavaScript `obj[name]()` / `obj[name].call()` / `.apply()` with a user-controlled index (literal and allowlisted names stay silent) |
| <a name="rule-deser005"></a>DESER005 | high | `bincode::deserialize` / `deserialize_from` / `serde::decode_from_slice`, `serde_yaml::from_str` / `from_slice` / `from_reader` and `ron::from_str` on user-controlled input (Rust) — dynamic data of unknown origin is medium; constant literals, empty input and `serde_json::from_str` stay clean |
| <a name="rule-sec006"></a>SEC006 | critical | Credential in a known provider token format (GitHub `ghp_`/`github_pat_`, GitLab `glpat-`, Stripe `sk_live_`, Slack `xox*`, Google `AIza`, database URIs with embedded passwords) — documentation placeholders stay silent |
| <a name="rule-sec007"></a>SEC007 | medium | Credential in a URL query string (`?api_key=` / `?token=` / `?password=` passed to `requests.*` / `httpx.*` / `fetch` / `axios` / `Net::HTTP.*` / `HTTParty.*` / `RestClient.*` / `Faraday.*` / `URI.open` / Go `http.Get` / `http.NewRequest` / `client.Do` / `HttpClient.*` / `HttpRequestMessage` / PHP `curl_init` / `file_get_contents` / `fopen` on a URL) — header and POST-body credentials stay silent |
| <a name="rule-sec008"></a>SEC008 | high | Express `express.static` with `dotfiles: "allow"` can expose hidden files under the static root |
| <a name="rule-perm001"></a>PERM001 | medium | World-writable file permissions — `chmod` with 0777/0666 (ordinary 0644/0755 stay silent); C# `FileSystemAccessRule` granting Everyone/BUILTIN\Users FullControl/Modify/Write (named account, Read-only and Deny stay silent) |
| <a name="rule-bind001"></a>BIND001 | medium | Service bound to `0.0.0.0` (all network interfaces) instead of `127.0.0.1` |
| <a name="rule-ssh001"></a>SSH001 | high | SSH host-key verification disabled — paramiko `AutoAddPolicy`, Go `InsecureIgnoreHostKey`, `StrictHostKeyChecking=no`, Rails `verify_host_key: false`, SSH.NET `HostKeyReceived` handler setting `CanTrust = true` |
| <a name="rule-timeout001"></a>TIMEOUT001 | medium | Python `requests` / Ruby `HTTParty` / JS `fetch`/`axios` / Rust `reqwest` / C# `HttpClient` call with no `timeout` (can hang forever) |
| <a name="rule-dos001"></a>DOS001 | medium | Go `io.ReadAll` / `ioutil.ReadAll` on a request body with no size limit — `http.MaxBytesReader` / `io.LimitReader` stay silent; Rust `axum::body::to_bytes(body, usize::MAX)` — a finite cap stays silent |
| <a name="rule-plg001"></a>PLG001 | high | Go `plugin.Open` on a user-controlled plugin path — loading a native plugin from a path the user controls runs arbitrary code |
| <a name="rule-lib002"></a>LIB002 | high | Rust `libloading::Library::new` on a user-controlled library path — loading a native library from a path the user controls runs arbitrary code |
| <a name="rule-exc001"></a>EXC001 | medium | Exception silently swallowed: Python `except: pass`, JavaScript empty `catch` blocks and `.catch()` handlers, PHP empty `catch` blocks, Go empty `if err != nil {}` blocks, and C# empty `catch` blocks |
| <a name="rule-assert001"></a>ASSERT001 | medium | `assert` used as runtime validation — Python `assert` (stripped under `-O`), PHP `assert()` (compiled out when `zend.assertions=-1`) and Rust `debug_assert!` / `debug_assert_eq!` / `debug_assert_ne!` (compiled out in release builds) guarding user input, auth or permissions |
| <a name="rule-clear001"></a>CLEAR001 | medium | Cleartext FTP/Telnet protocol use |
| <a name="rule-dock001"></a>DOCK001 | medium | Dockerfile with no `USER` (container runs as root) |
| <a name="rule-dock002"></a>DOCK002 | medium | Base image unpinned or `:latest` (a digest-pinned image stays silent) |
| <a name="rule-dock003"></a>DOCK003 | high | Secret value baked into Dockerfile `ENV`/`ARG` (incl. later assignments on a multi-assignment `ENV` line) |
| <a name="rule-dock004"></a>DOCK004 | high | Remote script piped to shell / remote `ADD` in Dockerfile |
| <a name="rule-dock005"></a>DOCK005 | medium | `sudo` installed in the container image |
| <a name="rule-dock013"></a>DOCK013 | medium | Dockerfile `COPY . .` / `ADD . .` copies the whole build context (incl. `.env` / `.git`) into the image |
| <a name="rule-tmo001"></a>TMO001 | medium | Go `http.ListenAndServe` / `http.Server`, and Node `http.Server`, with no timeouts (Slowloris, app-level heuristic) |
| <a name="rule-dock006"></a>DOCK006 | high | TLS verification disabled in Dockerfile (`curl -k`/`--insecure`, `wget --no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`) |
| <a name="rule-dock007"></a>DOCK007 | medium | World-writable `RUN chmod` (`777`/`0777`/`666`/`0666`) in Dockerfile |
| <a name="rule-dock008"></a>DOCK008 | high | Dockerfile package install with TLS verification disabled (`--trusted-host`, `strict-ssl false`, plain-http index/source) |
| <a name="rule-dock011"></a>DOCK011 | high | Dockerfile fetches code/packages over cleartext `http://` (git clone, pip index, npm registry) |
| <a name="rule-xss007"></a>XSS007 | high | Rails `html_safe` / `raw()` bypassing output escaping |
| <a name="rule-xss008"></a>XSS008 | high | C# `Response.Write` / `WriteAsync` of unencoded user input (`HtmlEncode` stays clean) |
| <a name="rule-ls001"></a>LS001 | medium | Token or secret stored in `localStorage`/`sessionStorage` |
| <a name="rule-msg001"></a>MSG001 | medium | `postMessage` with wildcard (`*`) target origin |
| <a name="rule-ws002"></a>WS002 | high | ws `WebSocketServer` with `verifyClient` that unconditionally accepts every origin (`() => true` / `cb(true)`) — cross-site WebSocket hijacking |
| <a name="rule-pprof001"></a>PPROF001 | medium | Go `net/http/pprof` debug endpoints exposed |
| <a name="rule-extract001"></a>EXTRACT001 | medium | Archive `extractall` without a path-traversal filter |
| <a name="rule-tf001"></a>TF001 | high | Terraform: S3 bucket with a public ACL (`public-read`) |
| <a name="rule-tf002"></a>TF002 | high | Terraform: security-group ingress open to the whole internet (`0.0.0.0/0` / `::/0`, incl. multi-line `cidr_blocks` / `ipv6_cidr_blocks` lists) |
| <a name="rule-tf014"></a>TF014 | high | Terraform: security-group egress open to `0.0.0.0/0` on all protocols |
| <a name="rule-tf003"></a>TF003 | medium | Terraform: RDS `storage_encrypted = false` |
| <a name="rule-tf004"></a>TF004 | medium | Terraform: IAM policy with wildcard actions (`"Action": "*"` or `["*"]`, incl. HCL `Action = ["*"]`) |
| <a name="rule-tf015"></a>TF015 | medium | Terraform: IAM policy with wildcard resources (`Resource = "*"`) |
| <a name="rule-tf007"></a>TF007 | high | Terraform: Lambda function URL with `authorization_type = "NONE"` |
| <a name="rule-tf009"></a>TF009 | high | Terraform: IMDSv1 allowed (`http_tokens = "optional"`) |
| <a name="rule-tf012"></a>TF012 | medium | Terraform: EC2 instance requests a public IP (`associate_public_ip_address = true`) |
| <a name="rule-tf011"></a>TF011 | high | Terraform: S3 public access block guardrail disabled (`block_public_acls`/`block_public_policy`/`ignore_public_acls`/`restrict_public_buckets` set to `false`) |
| <a name="rule-tf016"></a>TF016 | medium | Terraform: DynamoDB `server_side_encryption { enabled = false }` |
| <a name="rule-tf020"></a>TF020 | high | Terraform: Redshift cluster publicly accessible (`publicly_accessible = true`) |
| <a name="rule-tf021"></a>TF021 | medium | Terraform: CloudFront `viewer_protocol_policy = "allow-all"` allows cleartext HTTP |
| <a name="rule-tf022"></a>TF022 | high | Terraform: Azure SQL server allows public network access (`public_network_access_enabled = true` on `azurerm_mssql_server`) |
| <a name="rule-tf024"></a>TF024 | high | Terraform: Cloud SQL `authorized_networks` open to `0.0.0.0/0` |
| <a name="rule-tf029"></a>TF029 | high | Terraform: Cloud SQL instance does not require SSL (`require_ssl = false` / `ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"`) |
| <a name="rule-tf005"></a>TF005 | medium | Terraform: RDS `publicly_accessible = true` |
| <a name="rule-tf006"></a>TF006 | high | Terraform: EKS cluster API endpoint is public (`endpoint_public_access = true`) |
| <a name="rule-tf010"></a>TF010 | medium | Terraform: KMS key rotation disabled (`enable_key_rotation = false`) |
| <a name="rule-tf013"></a>TF013 | medium | Terraform: CloudTrail logging disabled (`enable_logging = false` on `aws_cloudtrail`) |
| <a name="rule-tf019"></a>TF019 | high | Terraform: Azure storage account allows public blob access (`allow_nested_items_to_be_public = true`) |
| <a name="rule-tf017"></a>TF017 | medium | Terraform: ElastiCache encryption disabled (`transit_encryption_enabled`/`at_rest_encryption_enabled` set to `false`) |
| <a name="rule-tf018"></a>TF018 | high | Terraform: GCP `google_compute_firewall` allow rule with `source_ranges` open to `0.0.0.0/0`/`::/0` |
| <a name="rule-tf023"></a>TF023 | medium | Terraform: ElastiCache replication group with at-rest encryption disabled (`at_rest_encryption_enabled = false`) |
| <a name="rule-tf008"></a>TF008 | medium | Terraform: EBS volume / instance block device with `encrypted = false` |
| <a name="rule-kub001"></a>KUB001 | high | Kubernetes: privileged container (`privileged: true`) |
| <a name="rule-kub002"></a>KUB002 | medium | Kubernetes: `allowPrivilegeEscalation: true` |
| <a name="rule-kub003"></a>KUB003 | medium | Kubernetes: pod shares a host namespace (`hostNetwork`/`hostPID`/`hostIPC`) |
| <a name="rule-kub004"></a>KUB004 | medium | Kubernetes: container image unpinned or `:latest` |
| <a name="rule-kub005"></a>KUB005 | medium | Kubernetes: container runs as root (`runAsUser: 0` / `runAsNonRoot: false`) |
| <a name="rule-kub010"></a>KUB010 | medium | Kubernetes: readOnlyRootFilesystem is false (writable container root filesystem) |
| <a name="rule-kub007"></a>KUB007 | high | Kubernetes seccomp profile is Unconfined |
| <a name="rule-kub006"></a>KUB006 | high | Kubernetes container adds broad capabilities |
| <a name="rule-kub016"></a>KUB016 | high | Kubernetes: `runAsGroup: 0` / `fsGroup: 0` runs with the root group |
| <a name="rule-kub018"></a>KUB018 | high | Kubernetes: `windowsOptions.runAsUserName: ContainerAdministrator` runs the container as the local administrator |
| <a name="rule-kub019"></a>KUB019 | high | Kubernetes: `hostUsers: true` disables user-namespace isolation |
| <a name="rule-kub020"></a>KUB020 | high | Kubernetes: volumeMount `mountPropagation: Bidirectional` |
| <a name="rule-xpath001"></a>XPATH001 | high | XPath injection — user input concatenated into an XPath expression (Python lxml, JS `document.evaluate`, PHP `DOMXPath::query`, Ruby Nokogiri `.xpath`/`.search`/`.at_xpath`/`.at`, C# `SelectSingleNode`/`XPathNavigator`, Rust sxd-xpath `evaluate_xpath`/`Factory::build`), Go `xmlquery.Query`/`QueryAll`/`xpath.Compile`) |
| <a name="rule-ses001"></a>SES001 | medium | Session fixation — PHP `session_id()` called with user-controlled input; Python Django login that writes `request.session[...]` after `authenticate()` with no `cycle_key()`/`flush()`; Rails login assigning `session[:user_id]` without `reset_session` first; ASP.NET Core login writing `Session.SetString("user_id", ...)` without `Session.Clear()` first (CWE-384) |
| <a name="rule-gql001"></a>GQL001 | high | GraphQL query built from user input — interpolated `gql` template, `graphql()` / `gql()` call, or `client.execute()` with a dynamic query (JS/Python); literal and parameterised (variables) queries stay silent |
| <a name="rule-kub009"></a>KUB009 | medium | Kubernetes: `automountServiceAccountToken: true` mounts an API token in every pod |
| <a name="rule-kub011"></a>KUB011 | medium | Kubernetes: container exposes a `hostPort` on the node network |
| <a name="rule-kub012"></a>KUB012 | high | Kubernetes procMount is Unmasked |
| <a name="rule-kub015"></a>KUB015 | high | Kubernetes: `windowsOptions.hostProcess: true` runs the container as a host process |
| <a name="rule-kub013"></a>KUB013 | medium | Kubernetes: pod shares its process namespace between containers (`shareProcessNamespace: true`) |
| <a name="rule-kub014"></a>KUB014 | high | Kubernetes AppArmor profile is Unconfined |
| <a name="rule-ws001"></a>WS001 | high | Go gorilla/websocket `CheckOrigin` unconditionally returns `true`, or Rails ActionCable `disable_request_forgery_protection = true` — any website can open an authenticated WebSocket with the victim's cookies (cross-site WebSocket hijacking); an Origin allowlist and the same-origin default stay silent |
| <a name="rule-gha001"></a>GHA001 | high | GitHub Actions: `pull_request_target` workflow checks out the pull request head (`ref: ${{ github.event.pull_request.head.sha }}` / `github.head_ref`), running untrusted PR code with a write token |
| <a name="rule-gha002"></a>GHA002 | high | GitHub Actions: untrusted `${{ github.event.* }}` / `github.head_ref` interpolated directly into a `run:` script (script injection; pass via `env:` instead) |
| <a name="rule-kub017"></a>KUB017 | high | Kubernetes `seLinuxOptions` type `spc_t` / `unconfined_t` disables SELinux confinement |
| <a name="rule-gql002"></a>GQL002 | medium | Python `GraphQLView` / `GraphQLView.as_view(...)` registered with `graphiql=True` ships the GraphiQL IDE and introspection; `graphiql=False`, an omitted flag and debug-gated values (`app.debug` / `settings.DEBUG`) stay silent |
| <a name="rule-kub008"></a>KUB008 | high | Kubernetes: `hostPath` volume mounts a node directory into the pod |
| <a name="rule-proxy002"></a>PROXY002 | high | Django `USE_X_FORWARDED_HOST = True` / `SECURE_PROXY_SSL_HEADER` trusting client-supplied `X-Forwarded-Host` / `X-Forwarded-Proto` headers (host-header poisoning) |

Each finding carries: rule id, severity, `file:line`, code snippet, taint
path (when tracked), *why it matters*, and a *fix suggestion*.

## Taint tracking (v1)

Loophalt performs lightweight intra-file taint analysis:

1. **Sources** — assignments from `req.query` / `req.body` / `req.params`,
   `ctx.query` / `ctx.request.body` (Koa), `request.query` / `request.body`
   (Fastify), `request.args` / `request.form`, `$_GET` / `$_POST` /
   `$_REQUEST` / `$_COOKIE`, `r.URL.Query()`, `os.Args`, Ruby `params` / `cookies` / `request.body`, C# `Request.Query` / `Request.Form` /
   `Request.Headers`, `HttpContext.Request`, `Console.ReadLine()` and `args[0]`, and friends mark a
   variable tainted. Go also covers the frameworks real services use: gin
   (`c.Query()` / `c.Param()` / `c.PostForm()` / `c.GetHeader()`), chi
   (`chi.URLParam()`), gorilla/mux (`mux.Vars()`), plus `r.Header.Get()`,
   `r.Cookie()` and request bodies (`io.ReadAll(r.Body)`).
2. **Direct sources** — `query($_GET['id'])` (no intermediate variable) is
   caught too.
3. **Formatted strings** — variables holding interpolated SQL/HTML
   (f-strings, template literals, `fmt.Sprintf`, `"…$x"`, C# `$"…{…}"` / `string.Format`) are tracked so
   `q = f"…{x}"; cursor.execute(q)` still flags.
4. **Sinks** — SQL calls, `exec`/`system`, `eval`, file functions, HTTP
   clients. When tainted data reaches a sink, the finding shows the path:
   `req.query.cmd -> cmd -> exec`.

Scope is deliberately small (single file, ~2 hops, no inter-procedural
analysis). It catches the common cases with very few false positives;
deeper analysis is on the roadmap.

## CI example (GitHub Actions)

```yaml
name: security-scan
on: [push, pull_request]
jobs:
  loophalt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Run Loophalt
        run: python3 loophalt.py scan ./src --sarif loophalt.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: loophalt.sarif
```

The step fails (exit 1) when critical/high findings exist, and results
appear under your repo's **Security → Code scanning** tab.

### Inline PR annotations (no upload step)

If you only want findings inline on the PR diff, `--format annotations`
prints one GitHub workflow command per finding instead of the human
report — `::error` for critical/high, `::warning` for medium — with
`file`, `line` and `title` (rule id) properties escaped per the
workflow-command spec. No SARIF upload step is needed:

```yaml
      - name: Run Loophalt
        run: python3 loophalt.py scan ./src --format annotations
```

The exit code is unchanged (1 when critical/high findings exist), the
`--severity` filter applies as usual, and `--json`/`--sarif`/`--html`
side outputs still work alongside it.

## Suppressing findings

When a finding is a false positive (or a risk you've accepted), silence it
inline — no config file needed:

```python
token = derive_token(salt)  # loophalt: skip=SEC005
```

```js
// loophalt: skip=CORS001  (bare form silences every rule on the line)
res.setHeader('Access-Control-Allow-Origin', '*');
```

Comma-separated rule ids are supported: `# loophalt: skip=SEC001,SEC005`.
Use suppressions sparingly — each one is a hole you're choosing not to see.

`loophalt:ignore` is an alias with a space-separated form, handy in
languages where `=` looks odd in comments:

```js
res.cookie('session', id, opts);  // loophalt:ignore COOKIE001
```

A suppression comment can also sit on the line immediately **above** the
finding, eslint `disable-next-line` style — useful on long lines (minified
code, long SQL strings, generated code you cannot reformat) where there is
nowhere to put a trailing comment:

```python
# loophalt:ignore EVAL001
eval(user_input)
```

The same id-list semantics apply (`skip=`, `ignore`, bare form), and the
two forms stack: a finding is silenced when either its own line or the
line above carries a covering comment. An above-line comment reaches only
the next line — a suppression above a non-finding line never leaks onto
findings two lines down. Note the above-line form needs a comment-only
line: a trailing suppression on a code line silences that line alone and
does not carry over to the next line.

## Configuration

Drop a `.loophalt.json` in the directory you scan (or point `--config`
at any file) to tune the scan per project:

```json
{
  "exclude": ["generated", "fixtures"],
  "disable": ["HDR001"],
  "severity": { "SEC001": "medium", "LOG001": "critical" },
  "custom_rules": [
    {
      "id": "ACME001",
      "severity": "high",
      "languages": ["py", "js"],
      "pattern": "acme_(exec|eval)\\s*\\(",
      "title": "Banned acme exec helper",
      "why": "acme_exec runs its argument as code.",
      "fix": "Use the safe acme.run() helper instead."
    }
  ]
}
```

- `exclude` — path names or glob patterns to skip (merged with the
  built-in excludes and any `--exclude` flags).
- `disable` — rule ids that never run for this project. Unknown ids warn
  on stderr and are ignored, including typos; custom rule ids are accepted.
- `severity` — per-rule severity overrides (`critical`, `high`,
  `medium`); they affect the report order and the exit code.
- `custom_rules` — your own regex rules: each entry needs an `id`
  (uppercase letters/digits, e.g. `ACME001`), a `pattern` (regex),
  and a `severity`; `languages` (default: all), `title`, `why` and
  `fix` are optional. Custom findings flow through every output
  (text, JSON, SARIF, HTML, baseline) like built-in ones, and
  `--rules` lists them marked `(custom)`. An invalid entry prints a
  warning naming the problem and is skipped — the scan continues.

A broken config file prints a warning and is ignored — a scan never
dies because of its config.

## Ignoring files (`.loophaltignore`)

Commit a `.loophaltignore` in the directory you scan to skip files
and directories, gitignore-style — one pattern per line:

```
# generated output and vendored files

generated/
*.min.js
legacy.py
```

- A bare `name` matches a file or directory name at any depth.
- A `path/` pattern matches everything under that directory.
- `*` and `?` globs match a path component (`*.min.js`) or, when the
  pattern contains a `/`, the path relative to the scanned root
  (`generated/*`).
- `!pattern` negates: a file matching a `!` pattern is scanned again
  unless a later pattern ignores it — the last matching pattern wins.
  So `generated/` plus `!generated/keep.py` skips the directory
  except for `keep.py`.
- Blank lines and `#` comments are ignored.

JSON reports include `summary.files_scanned`, the number of files
admitted to scanning after excludes, ignores, and binary/oversize
checks. Cache hits count toward this total; files reused across roots
with the same config are not counted again. Standard input counts as
one file when accepted for scanning. An empty or fully excluded scan
reports `0`, using the same counter as the terminal's zero-file warning.

Ignored files are skipped during the walk exactly like excluded
directories, and the count appears as `ignored` in the JSON summary
(`summary.ignored`) and on the terminal. A file passed directly on
the command line follows the ignore file too — it no longer bypasses
it — so re-include such a file with `!pattern`. `--exclude` and the
config `exclude` keep working and combine with the ignore file.
Removing `.loophaltignore` restores the skipped findings. When a
scan finds no scannable files because they were all ignored or
excluded, the warning says so instead of claiming nothing scannable
was found.

## Binary and oversized files

Files are skipped before any rule runs when they are binary (a NUL
byte in the first 8 KB) or larger than `--max-size` kilobytes
(default 1024 KB; `0` disables the size cap):

```bash
python3 loophalt.py scan ./src --max-size 512
```

Skipped files are counted separately from `.loophaltignore` skips:
the count appears as `skipped` in the JSON summary
(`summary.skipped`) and on the terminal. Skipping happens before
the cache lookup, so a skipped file is never hashed or cached.

## Scanning standard input

Code that is not a file on disk — an editor buffer, a pre-commit
framework's filtered content, a shell pipeline — can be scanned with
`-` as the scan target:

```bash
echo 'eval(x)' | python3 loophalt.py scan - --stdin-lang py
git show HEAD:file.py | python3 loophalt.py scan - --stdin-filename file.py
```

`--stdin-lang` states the language (`cs`, `docker`, `go`, `js`, `php`, `py`,
`rb`, `tf`, `yaml`); `--stdin-filename` guesses it from the extension
instead and is also the path shown in reports. Without
`--stdin-filename` the report path is `<stdin>`. The full rule set,
inline suppressions (`loophalt:ignore`), `.loophalt.json` config from
the filename's directory (or the working directory), `--severity`,
`--fail-on`, and the `--json`/`--sarif`/`--html`/`--junit`/`--gitlab`
writers all behave exactly as for a file scan, and the exit-code
contract is the same. `-` cannot be combined with file paths, and the
`--max-size` cap applies to the piped bytes as it does to a file.
`--write-baseline` is rejected: a baseline written from stdin is keyed
against a path that no later file scan can match.

`--stdin-filename` also decides the baseline key, the `--exclude` and
`.loophaltignore` match, and the app-entrypoint filename heuristic
(HDR001/CSRF001 fire on `app.py`/`server.js` and friends): give the
piped code its real filename whenever those matter. `--diff` and
`--history` cannot scan stdin and exit 2, and binary or oversized
piped input is skipped like a binary or oversized file. In SARIF the
report path is the valid URI `stdin` when no `--stdin-filename` is
given.

## Baseline

Adopting a scanner on an existing codebase usually means a wall of
findings you can't fix today. Record them once:

```bash
python3 loophalt.py scan ./src --write-baseline baseline.json
```

Commit `baseline.json`, and later scans hide everything in it:

```bash
python3 loophalt.py scan ./src --baseline baseline.json
```

CI then fails only on **new** findings. Entries are keyed by rule,
file and code snippet, so small line shifts don't resurrect them.

## Incremental cache (`--cache`)

Repeat scans of a large tree re-analyse every file. Opt in to a cache
to skip unchanged files:

```bash
python3 loophalt.py scan ./src --cache .loophalt-cache.json
```

- The first run is a cold cache (everything scanned); the second
  reuses stored findings for files that did not change.
- Entries are keyed by file path plus size, mtime and a SHA-256 of the
  contents, so editing a file invalidates only that file's entry.
- The cache also records the Loophalt version and the scan config: a
  Loophalt upgrade or a config change (disabled rules, severity
  overrides) invalidates the whole cache automatically.
- Baseline and severity filtering still apply after cache retrieval,
  so a cached run produces exactly the same findings as an uncached
  run. The JSON summary reports `summary.cached` — how many files were
  served from cache — and the terminal prints the same count.
- The cache is always opt-in: without `--cache` nothing is read or
  written and every scan is a full scan. There is no daemon or watch
  mode; a corrupt or unreadable cache file is ignored and the scan
  falls back to a full scan of the affected files.

## Parallel scanning (`--jobs`)

Scanning is single-threaded by default, which dominates CI time on
multi-thousand-file repos. Spread the work over a process pool:

```bash
python3 loophalt.py scan ./src --jobs 4
python3 loophalt.py scan ./src --jobs 0   # one worker per CPU
```

- `--jobs 1` (the default) is the current sequential behaviour;
  `--jobs 0` means one worker per CPU.
- Results are identical at any job count: the same findings, in the
  same order, with the same summary counts and the same exit code.
  Each file's taint analysis is file-local by design, and the pool
  returns results in file order, so report, baseline and JSON/SARIF
  assembly — which stay in the main process — see exactly what a
  sequential scan produces. `--cache` works the same way: cache
  lookups stay in the main process and only fresh scans go to the
  pool.
- If no worker pool can be started (a platform without `fork`, a
  restricted sandbox), the scan falls back to sequential with a
  warning on stderr instead of failing.

## HTML report

```bash
python3 loophalt.py scan ./src --html report.html
```

Produces a single self-contained HTML file — inline CSS, no external
assets, works offline — with findings grouped by severity, each with
file/line, the code snippet, why it matters and the fix.

## JUnit report

```bash
python3 loophalt.py scan ./src --junit report.xml
```

Produces a JUnit XML report for CI systems that ingest test-style
results (Jenkins, GitLab CI, Azure DevOps, CircleCI): one
`<testsuite>` for the scan, one `<testcase>` per finding with
`classname` set to the rule ID and `name` set to `path:line`, and a
`<failure>` whose message includes the severity, rule ID and finding
title. A clean scan emits an empty suite (`tests="0" failures="0"`).

XML 1.0-invalid characters in these attributes and failure details are
shown as visible backslash escapes, such as `\x01` for a control byte
or `\ud800` for a lone surrogate. Valid Unicode is retained, and
ElementTree handles normal XML markup escaping. The original findings
and other report formats are unchanged.

## GitLab SAST report

```bash
python3 loophalt.py scan ./src --gitlab gl-sast-report.json
```

Produces a GitLab SAST report (schema 15.x) for the Security
Dashboard and the merge request widget: one `vulnerability` per
finding, with a stable `id` (a hash of rule + file + snippet, the
file folded in relative to the working directory, so the same
finding keeps the same id across scans whatever path spelling the
scan was invoked with; when the same construct
is flagged on two lines, the later findings hash in their occurrence
rank among the identical findings, so every id in the report stays
unique and survives line shifts), `category: "sast"`,
`severity` mapped from Loophalt's `critical`/`high`/`medium` onto
GitLab's `Critical`/`High`/`Medium`, the rule id in `identifiers`
(with a link to the rule docs), and `location` (`file`,
`start_line`). A clean scan emits an empty `vulnerabilities` list.
Wire it into `.gitlab-ci.yml`:

```yaml
loophalt:
  image: python:3.12-slim
  script:
    - python3 loophalt.py scan ./src --gitlab gl-sast-report.json
  artifacts:
    when: always
    reports:
      sast: gl-sast-report.json
```

The scan exits 1 when critical/high findings exist, so the job
fails and the pipeline is gated — `when: always` makes sure the
SAST report still uploads on that failing job, so the findings
reach the Security Dashboard and the merge request widget instead
of being lost with the job.

## Project layout

```
loophalt/
├── loophalt.py            # the scanner (single file, stdlib only)
├── completions/           # shell completions for bash and zsh
│   ├── loophalt.bash
│   └── _loophalt
├── Dockerfile               # container image: python:3.12-slim, non-root, stdlib only
├── loophalt                # shell wrapper: loophalt scan <path>
├── README.md
└── tests/
    ├── selftest.py        # python3 tests/selftest.py
    └── fixtures/          # 92 fixtures (43 vulnerable + 41 clean + 8 other)
```

## Contributing

1. New rules go in `loophalt.py`: write a `rule_XXXnnn(ctx)` function
   returning a list of findings, register it in `RULES` with its languages.
2. Add a vulnerable fixture *and* a clean counterpart under
   `tests/fixtures/` — the clean one must produce **zero** findings.
3. Run `python3 tests/selftest.py` and the dogfood check below before
   submitting.
4. Add a changelog fragment `changes/<rule-id>.md` (see
   `changes/README.md`). Do not edit `CHANGELOG.md`, bump
   `CACHE_VERSION` (derived automatically from the scanner source),
   or hand-edit rule counts — shared lines like those made every
   merge conflict with every other open PR.

**Dogfood rule:** every change must keep `python3 loophalt.py scan loophalt.py`
clean (exit 0).

## License

MIT — see `LICENSE`. Loophalt is free and non-commercial: no paid tiers, no telemetry, no usage restrictions beyond the MIT terms.

