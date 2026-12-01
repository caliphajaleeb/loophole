# Changelog

All notable changes to Loophalt (formerly Loophole) are documented here.

## Unreleased

### Added

- **PATH001 ported to Ruby (fixes #206)** — `File.read`/`File.open`/
  `File.write`/`File.foreach`, `IO.read` and `send_file` (with or
  without parens) now fire when the path argument is tainted or built
  from user input via `#{...}` interpolation or an interpolated-string
  variable. Only the first argument is treated as the path, so tainted
  content written to a fixed path stays silent; `send_data` is
  intentionally not a sink — it takes data, not a path.

## 1.4.0 — 2026-12-01

### Renamed

- **Loophole is now Loophalt.** The old name was too generic to own:
  `loophole` on PyPI was taken, and the word belongs to tax law in
  search results. The scanner is now `loophalt.py`, the package is
  `pip install loophalt`, and the repo is `rootsiemen/loophalt`
  (GitHub redirects the old URLs). Backwards compatibility is kept:
  `loophole.py` / `loophole_mcp.py` shims forward to the new files,
  and `.loophole.json` / `.loopholeignore` are still read when the
  new `.loophalt.json` / `.loophaltignore` names are absent.
- **Cross-platform packaging:** standalone binaries for Windows,
  macOS and Linux are built by the release workflow (PyInstaller);
  the Linux binary is attached to this release.

### Added

- **`--fix-dry` coverage extended (9 → 16 rules)** — mechanical diff
  suggestions now also cover TLS002 (TLS 1.0/1.1 pins → TLS 1.2, JS
  and Go forms), PERM001 (0777→0755, 0666→0644), TF001 (public ACL
  → private), TF003 (storage_encrypted → true), KUB001/KUB002/KUB003
  (privileged / privilege-escalation / host-namespace flags → false).
  The Snyk / Veracode Fix / Copilot Autofix lesson from the
  2026-12-01 giants study: users rank "fix it for me" above "find
  more" — this is the safe, read-only end of that feature.
- **IaC scanning: Terraform + Kubernetes (8 rules, 91 → 99)** —
  TF001 public S3 ACL, TF002 security-group ingress open to
  0.0.0.0/0, TF003 RDS storage encryption disabled, TF004 IAM
  wildcard actions; KUB001 privileged containers, KUB002
  allowPrivilegeEscalation, KUB003 host namespaces, KUB004
  unpinned/:latest images. New file types: `.tf` and `.yaml`/`.yml`.
  The Snyk IaC / Checkmarx KICS lesson from the 2026-12-01 giants
  study: misconfiguration scanning is pattern work one file can do
  offline. Commented-out lines never fire.
- **Finding priority scores (fix-first ranking)** — every finding now
  carries a `priority` (0–100) and `priority_band` (P1–P4) in the JSON
  report and as SARIF result properties, computed from severity,
  taint verification (user input provably reaching the sink) and rule
  class (leaked secrets rank highest — they need no user interaction
  to abuse). The terminal report sorts each severity group fix-first
  and tags every finding with its band. Borrowed from the VM
  platforms (Qualys TruRisk, Rapid7, Wiz): what to fix first, not
  just what was found.
- **Fixture coverage for issue #168** — the 18 declared (rule,
  language) combos that never fired on any fixture now do:
  CRY001/CRY002 (Go), CRY002 (JS), CRY003 (JS/PHP/Python), CRY004
  (PHP/Python), PATH002 (PHP), REDIR001 (Go), SEC003/SEC004
  (Go/JS/PHP), and EVAL001 (Go, contrived pinning line — Go has no
  `eval()`); `EXPECTED` entries added and the `py_vuln.py`
  annotation counts updated (55 → 57 findings).
- **MCP server (`loophole_mcp.py`)** — a zero-dependency stdio MCP
  server exposing `scan` (full / `--diff` / `--history`),
  `explain_rule` and `list_rules` tools to MCP clients such as
  Claude Code and Cursor.
- **PyPI package renamed to `loophole-scanner`** — the name `loophole`
  on PyPI belongs to an unrelated project; the installed command
  stays `loophole`.
- **Agent skill (`skills/loophole-security-scan/`)** — an installable
  SKILL.md package that teaches AI coding agents the Loophole
  workflow (full / `--diff` / `--history` scans, JSON triage with
  taint traces, fix-and-rescan verification), with a generated
  command + rule reference.
- **DISP001 (Ruby)** — flags dynamic dispatch on user-controlled input
  (fixes #215): `send` / `public_send` / `__send__` with a tainted
  method name (direct `params`, a tainted variable, concatenation or
  `#{…}` interpolation, including dynamic symbols and command-style
  calls) and `.constantize` on a tainted class name. Literal method
  names (`:name`, `"name"`), literal class names, and names validated
  against an allowlist (`ALLOWED.include?(name)`, `name.in?(…)`,
  `case name`, or a trailing `if`/`unless` guard) stay clean.

- **Git-history scan (`--history`)** — scan every unique blob version
  across all refs instead of the working tree, so secrets that were
  committed and later removed are still caught; findings are labelled
  `path@<blob-sha>`.
- **Diff-aware scan (`--diff REF`)** — report only findings on lines
  changed vs a git ref, so PR/CI scans surface what the change
  introduced instead of every pre-existing finding (Semgrep-style
  baseline-relative scanning).
- **Competitor-study wave 3 (85 → 90 rules)** — XSS007 (Rails
  `html_safe`/`raw()`, Brakeman's signature check), LS001 (tokens in
  web storage), MSG001 (`postMessage` wildcard origin), PPROF001 (Go
  pprof exposure), EXTRACT001 (`extractall` without a path filter /
  zip-slip).

- **Competitor-study wave 2 (78 → 85 rules) + taint traces** — new
  Dockerfile file type with DOCK001–DOCK005 (root user, unpinned base,
  baked-in secrets, curl-pipe-shell / remote ADD, sudo in image);
  ASSERT001 (`assert` as runtime validation, stripped under `-O`) and
  CLEAR001 (cleartext FTP/Telnet); taint findings now print a
  line-numbered trace (input → hops → sink) in text and JSON output
  and emit multi-location SARIF codeFlows.

- **Six new rules from the competitor study (72 → 78)** — SEC006
  (credentials in known provider token formats: GitHub, GitLab,
  Stripe, Slack, Google, database URIs with embedded passwords, with
  documentation-placeholder filtering), PERM001 (world-writable
  chmod 0777/0666), BIND001 (services bound to 0.0.0.0), SSH001 (SSH
  host-key verification disabled), TIMEOUT001 (Python `requests`
  without a timeout) and EXC001 (silently swallowed `except: pass`).
- **SARIF `partialFingerprints` + taint `codeFlows`** — findings now
  carry a stable fingerprint (rule + file + line text) so GitHub code
  scanning can track them across runs, and taint findings emit a
  codeFlow describing the flow.

### Added (earlier)

- **Inline suppression on the line above (fixes #144)** — a
  `loophole:ignore` / `loophole: skip` comment on the line immediately
  above a finding now silences it (eslint `disable-next-line` style),
  with the same id-list semantics as the same-line form. The two forms
  stack, and an above-line comment reaches only the next line, so it
  never leaks onto findings two lines down.

## 1.3.0 — 2026-11-30

### New rules (62 → 72)

- **MASS001 (Ruby)** — flags Rails mass assignment (fixes #214): `.new` /
  `.create` / `.update` / `.assign_attributes` / `.update_attributes`
  (and the `!` variants) with raw `params` or a tainted variable derived
  from it. Strong Parameters stay clean — `params.require(:user).permit(...)`
  assigned to a variable, or `.permit(...)` inline — as do hash literals
  with explicit keys (`User.new(name: params[:name])`).

- **Ruby support (fixes #23)** — `.rb` and `.erb` files are now scanned
  (ERB as plain Ruby text). Taint sources: `params`, `cookies`,
  `request.body`, `STDIN`/`gets`. Five new rules: **SQLI005** (high) —
  `where`/`find_by_sql` with `#{…}` interpolation, interpolated strings,
  or tainted queries (hash conditions and `?` placeholders stay clean);
  **CMD005** (critical/high) — backticks, `%x()`, `system`/`exec`/`spawn`
  and `Open3.*` with interpolated or tainted commands (the array form
  `system("ls", dir)` stays clean); **EVAL004** (critical) — `eval` /
  `instance_eval` on dynamic input; **DESER003** (high/medium) —
  `Marshal.load` / `YAML.load` on dynamic data (`YAML.safe_load` stays
  clean); **RAND005** (medium) — `rand` for tokens/secrets (`SecureRandom`
  aware). Vulnerable + clean fixtures for `.rb` and `.erb`, plus a
  dedicated selftest covering taint flows, interpolation, the safe
  forms, and comment-only sources/sinks.

- **PATH003 (Python)** — flags `tempfile.mktemp()` and bare `mktemp()`
  when `tempfile` is imported (fixes #91): the returned name is not
  created, so a symlink race can redirect the write. `mkstemp()` and
  `NamedTemporaryFile()` stay clean.

- **REDOS002 (JavaScript)** — flags `new RegExp()` built from user input
  (fixes #92): a tainted, concatenated, or interpolated pattern hands the
  attacker control of the regex — ReDoS and pattern injection. Literal
  patterns and `escapeRegExp()`-wrapped constructions stay clean.

- **REDOS002 (Python)** — ported from JavaScript (fixes #160): `re.compile()`,
  `re.match()`, `re.search()`, `re.fullmatch()`, `re.findall()` and `re.sub()`
  built from user input — a tainted, concatenated, interpolated or
  `%`-formatted pattern hands the attacker control of the regex. Literal
  patterns and `re.escape()`-wrapped constructions stay clean.

- **EVAL003 (PHP)** — flags `extract()` on request-tainted data and
  one-argument `parse_str()` on request data (fixes #86): keys from
  `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`/`$_FILES`, `php://input`,
  `$_SERVER['QUERY_STRING']` or a variable assigned from one are imported
  as local variables, silently overwriting e.g. `$isAdmin`. Two-argument
  `parse_str($q, $out)` and `extract()` on untainted data stay clean.

- **XSS006 (Python)** — flags template escaping bypasses (fixes #85):
  Django's `mark_safe()` / Flask's `Markup()` on tainted, concatenated,
  interpolated or otherwise non-literal values, Jinja `|safe` on a
  dynamic expression, and `autoescape=False` in a Jinja Environment
  (medium heuristic). Static literals and `escape()`-wrapped values
  stay clean.

### New features

- **User-defined custom rules in `.loophole.json` (fixes #25)** —
  a `custom_rules` array adds your own regex rules (`id`, `severity`,
  `languages`, `pattern`, `title`, `why`, `fix`): custom findings
  flow through every output (text, JSON, SARIF, HTML, baseline) like
  built-in ones, `--rules` lists them marked `(custom)`, and `disable`
  silences them. An invalid entry warns on stderr naming the problem
  and is skipped — the scan never dies because of its config.
- **Multiple scan paths in one invocation (`loophole scan src/ tools/
  extra.py`)** — one merged report and one exit code (fixes #47): each
  root keeps its own `.loophole.json` / `.loopholeignore`, a file
  reachable through two paths is scanned and reported once, ignored
  tallies sum across roots, and `--cache` stays warm across roots.
  Single-path scans are byte-identical to before. The pre-commit hook
  now passes all staged files to a single scan instead of scanning
  each file in turn.
- **JUnit XML report (`--junit`)** — test-style XML output for CI
  dashboards (Jenkins, GitLab CI, Azure DevOps, CircleCI): one
  `<testsuite>` per scan, one `<testcase>` per finding.

- **Exit-code threshold (`--fail-on`)** — choose the lowest finding
  severity that fails a scan: `critical`, `high` (default), or `medium`.
  Use `never` for report-only scans (fixes #44).
- **Negation in `.loopholeignore`** — use `!pattern` to re-include
  matching files. The last matching pattern wins (fixes #45, PR #115).
- **Skip binary and oversized files** — skip files with a NUL byte in
  the first 8 KB and files over the `--max-size` limit (1024 KB by
  default; `0` disables the size limit) before scanning (fixes #49,
  PR #114).

- **Parallel scanning (`--jobs N`, fixes #28)** — scan files with a
  process pool instead of one at a time: `--jobs 4` uses four
  workers, `--jobs 0` means one worker per CPU, and the default
  `--jobs 1` keeps the current sequential behaviour. Results are
  identical at any job count — same findings, same order, same
  summary counts, same exit code — because each file's taint
  analysis is file-local and pool results are collected in file
  order; report, baseline and JSON assembly stay in the main process,
  and `--cache` keeps working (lookups stay in the main process,
  only fresh scans go to the pool). When no pool can be started the
  scan falls back to sequential with a warning instead of failing.

- **GitLab SAST report (`--gitlab`, PR #66)** — findings in GitLab's
  SAST report format, so GitLab CI security dashboards can ingest a
  Loophole scan next to the existing SARIF, JUnit and HTML outputs.
- **GitHub annotation mode (`--annotations`, PR #106)** — findings as
  GitHub workflow commands, so they appear inline on the Files
  Changed tab of a pull request in any Actions workflow.
- **Machine-readable rule list (`scan --rules --json`, fixes #149)**
  — the full rule catalogue (id, languages, severity, title,
  help_uri) as JSON, for tooling that wants to build on Loophole.
- **`--severity` now applies to the whole run (PR #257)** — the
  threshold filters reports, the baseline comparison and the exit
  code consistently, instead of only part of the output.
- **GitHub Action inputs for config and baseline (PR #193)** — the
  published Action accepts `config` and `baseline` inputs, matching
  what the CLI already supported.

### Taint & coverage

- **EVAL002 (JavaScript)** — also flags string or dynamically
  constructed callback code passed to `setTimeout` or `setInterval`;
  ordinary function callbacks are not flagged (fixes #87, PR #117).
- **JWT002 (Go) (fixes #167)** — the rule now covers Go
  (`github.com/golang-jwt/jwt`): `jwt.WithValidMethods` whose list
  contains `"none"` and `jwt.WithoutClaimsValidation()` are flagged
  **high**; `WithValidMethods([]string{"HS256"})` and plain
  `jwt.ParseWithClaims` with a real key function stay silent.
  `jwt.ParseUnverified` stays out of scope (see #75). Vulnerable and
  safe Go fixtures added and asserted in selftest; `scan --rules`
  lists JWT002 with `go`.

- **XSS005 (Go)** — `text/template` executed into an
  `http.ResponseWriter` is now flagged (fixes #90): unlike
  `html/template` it performs no contextual escaping, so user data in
  the template lands in the page raw. Rendering plain text (email,
  config) into another writer stays clean, as does `html/template`.

- **CRY005 (Go)** — zero-IV CBC and DES now flagged (fixes #83):
  `cipher.NewCBCEncrypter`/`NewCBCDecrypter` with an inline
  `make([]byte, ...)` IV or a `make([]byte, ...)` IV variable that is
  never filled from `crypto/rand`, and `des.NewCipher` /
  `des.NewTripleDESCipher` use. CBC with an IV filled via
  `io.ReadFull(rand.Reader, iv)` or `rand.Read(iv)` stays clean.

- **DESER001 (PHP)** — `unserialize()` is now taint-aware (fixes #10):
  input from a request superglobal (`$_GET`/`$_POST`/`$_REQUEST`/
  `$_COOKIE`/`$_FILES`, `php://input`) or a variable assigned from one
  is flagged **high** with the taint flow noted; dynamic data of unknown
  origin is still flagged, at **medium**. String literals,
  `['allowed_classes' => false]` and `json_decode()` stay silent.
  Review fixes: multiline calls keep their severity, only
  `allowed_classes => false` silences a call, taint propagates through
  plain copies and is dropped on reassignment to trusted data, taint is
  checked on the payload argument only, and sources named only in
  comments do not taint a variable.

### Rule updates

- **CWE identifiers on every rule (fixes #31, PR #112)** — all 72
  rules now carry their CWE id, and findings, `--explain` output and
  SARIF results expose it, so results map directly onto the weakness
  taxonomy the rest of the security tooling speaks.
- **Taint through helper functions (PR #235)** — taint now propagates
  through function parameters and return values, so a source wrapped
  in a helper still fires at the sink.
- **More file types scanned (PR #104)** — `.mts`, `.cts` and
  `.phtml` files are picked up alongside their base languages.
- **Baseline matches across path spellings (PR #132)** — the same
  finding recorded from a different scan-root spelling (relative vs
  absolute, `./`-prefixed) now matches its baseline entry instead of
  resurfacing as new; multi-path findings are deduped across
  spellings too (PR #240).
- **Custom-rule fixes (PR #185)** — `skip=` works for digit-less
  custom rule ids, and a config severity override now applies to
  custom rules as it does to built-ins.

- **SQLI002 (Python)** — Django's raw-SQL escape hatches and SQLAlchemy
  `text()` are now sinks (fixes #89): `Model.objects.raw()` /
  `.extra(where=[...])` and `text()` (when imported from sqlalchemy)
  reuse the existing dynamic/taint decision, so `%`-formatted,
  f-string or concatenated queries with request data fire, while the
  parameterised forms (`raw("... %s", [uid])`, `.extra(...,
  params=[uid])`, `text("... :id").bindparams(...)`) stay clean.
  Fixtures in `py_vuln.py` / `py_clean.py` cover the new cases.

- **COOKIE001** — cookies with `Secure` explicitly disabled are now
  flagged (fixes #163): `res.cookie(..., { httpOnly: true,
  secure: false })` (JS), `set_cookie(..., httponly=True,
  secure=False)` (Python) and `setcookie(..., ['secure' => false])`
  (PHP) fire "Cookie Secure explicitly off" (medium). Cookies with no
  `secure` key at all stay silent, as do `secure: true` controls, and
  the explicit-off check now also catches the Python
  `httponly=False` form. Fixtures in `v2_vuln.*` cover the new cases.

### Tests

- **Cross-language secret/crypto fixtures (fixes #96)** — SEC001 now
  fires on the Python and Go fixtures, CRY001 on the JS fixture and
  CRY002 on the PHP fixture (mirrored in the `.phtml` twin), all
  asserted via `EXPECTED` in `tests/selftest.py`. SEC002 coverage was
  extended to the JS, Go and PHP fixtures at the same time.

### Bug fixes

- **Go and PHP taint tracking no longer loses sources after a `//`
  inside a string (fixes #151)** — comment stripping used
  `line.split("//")[0]`, which also cuts a `//` inside a literal, so
  everything after `"http://"` on an assignment line was discarded,
  the taint source with it. `u := "http://" + r.URL.Query().Get("host")`
  flowing into `exec.Command` was missed entirely, and the PHP
  equivalent was downgraded from "user-controlled input" to the weaker
  "dynamic data". `_strip_line_comment()` walks the line and cuts only
  at a marker outside a string, and `_code_line()` (Go) and
  `_php_tainted_asof()` (`//` and `#`) now use it, as does the
  `rule_EVAL003` PHP fallback, so `parse_str()` on a variable built
  from `"http://" . $_SERVER['QUERY_STRING']` is flagged again. A
  source named only in a real trailing comment still taints nothing:
  a Go raw string takes no escapes, so a trailing backslash does not
  swallow its closing backtick, and a quote inside a `/* */` block
  comment does not flip the state. `CACHE_VERSION` is bumped so a
  cache written before this fix is rescanned rather than replaying
  the findings it missed.

- **Unwritable report and baseline paths are reported, not raised
  (fixes #203)** — every one of `--json`, `--sarif`, `--html`,
  `--junit`, `--gitlab` and `--write-baseline` opened its output with
  a bare `open()`, so a missing directory killed the run with a raw
  traceback. Worse, that exit code was 1, which is also "findings
  found", so CI could not tell a broken report path from a dirty
  scan. Each now prints `loophole: cannot write <path>: <reason>` on
  stderr and exits 2, matching the existing baseline and config
  handling. A writable path behaves exactly as before.

- **Source files without a known extension are now detected
  (fixes #226)** — detection was purely `LANG_BY_EXT`, so a `.rake`
  task, a `.pyw` script, a `Rakefile`, a `config.ru` and any
  extensionless script with a shebang were silently never scanned,
  though the same content in a `.rb` or `.py` file fired at once.
  `.pyw`, `.rake` and `.gemspec` join the extension table; a file
  with no extension is matched by well-known name and then by its
  `#!` line, stepping over `env`, `-S` and interpreter flags and
  allowing version suffixes (`#!/usr/bin/env -S python3 -u`,
  `#!/usr/bin/ruby2.7`). A README, a Makefile and a `#!/bin/sh`
  script stay unscanned. `config.ru` is matched by name rather than
  mapping all of `.ru`, which is not a Ruby extension in general.
- **`--explain` knows custom rules (fixes #200)** — `scan --rules`
  loaded the config and listed rules from `.loophole.json` with a
  `(custom)` marker, but `scan --explain` never loaded a config at
  all, so the same id was "known" in one command and
  `unknown rule` in the other. `--explain` now loads the config the
  way `--rules` does and prints a custom rule's id, languages,
  severity, title, why and fix, marked `(custom)`. The "did you
  mean" hint reaches custom ids too, and a genuinely unknown id
  still exits 2.

- **UTF-16 source is scanned instead of skipped (fixes #227)** — the
  binary sniff treated any NUL byte in the first 8 KB as binary, and
  UTF-16 text is NUL-dense, so ordinary Windows-authored source was
  dropped with nothing but a `1 file(s) skipped` line. A UTF-16 BOM,
  or NUL bytes filling one half of every two-byte code unit, now mark
  the file as text and it is transcoded before scanning; `--fix-dry`
  reads it the same way, so snippets are no longer mojibake.
  Genuinely binary files stay skipped, including a PNG under a `.py`
  name and UTF-32, whose leading `FF FE` looks like a UTF-16 BOM.

- **Explicit files no longer bypass `.loopholeignore` (fixes #155)**
  — a file passed directly on the command line used to be scanned
  even when it matched the ignore file (or `--exclude`), while the
  same file was skipped in a directory scan. Explicit paths now
  follow the same policy: ignored files are skipped and counted in
  `summary.ignored`, and `!pattern` re-includes them. The
  "scanned 0 files" warning now says the files were ignored or
  excluded instead of claiming nothing scannable was found.

- **Negative `--max-size` rejected (fixes #229)** — a negative value
  used to silently disable the size cap exactly like `0`. The scan
  now exits 2 with `loophole: --max-size must be >= 0` and scans
  nothing. `0` still disables the cap and positive values still cap,
  as documented.

- **JUnit reports stay well-formed (PR #238)** — finding text with
  XML-invalid characters is escaped, so a hostile filename or snippet
  can no longer corrupt the report CI dashboards parse.
- **`--cache` warms again when several rules are disabled (PR #183)**
  — with two or more rules disabled in config, the cache never
  warmed and every run rescanned everything; it now caches as
  intended.
- **CRY001/CRY002 `--fix-dry` no longer renames hash variables
  (PR #196)** — the suggested fix rewrote the variable holding the
  digest as if it were the algorithm; the suggestion now matches the
  code. The JS CRY004 pattern also matches the IV argument correctly
  (PR #176), and PHP JWT002 matching is fixed with fixture coverage
  for PHP JWT and JS deserialization (PR #109).
- **Swallowed rule exceptions are visible (PR #135)** — a rule that
  throws no longer fails silently: the exception is reported under
  `LOOPHOLE_DEBUG` and counted in the JSON summary.

## 1.2.2 — 2026-11-27

### Fixes

- Docs: the Website link now points to the live Loophole home
  (https://frinjo.me/loophole); the old portfolio URL was dead. No
  scanner changes; code is identical to v1.2.1.

## 1.2.1 — 2026-11-27

### Fixes

- Patch release to publish Loophole to the GitHub Marketplace:
  shortened the `action.yml` description to under 125 characters, as
  required for Marketplace listings. No scanner changes.

## 1.2.0 — 2026-11-27

### New rules (61 → 62)

- **TLS004** (high) — Go `tls.Config{InsecureSkipVerify: true}` flagged
  directly; the Go pattern moved out of TLS001 so Go files are no
  longer double-flagged.

### New features

- **`.loopholeignore`** — gitignore-style file/directory exclusions at
  the scanned root; ignored files are counted and reported.
- **Official Dockerfile** — run Loophole in a container as a non-root
  user.
- **CI** — the full selftest suite now runs in GitHub Actions on every
  push and pull request.

### Taint & coverage

- **Django / FastAPI taint sources (Python)** — `request.GET/POST/
  FILES/body/COOKIES/META/headers`, `query_params` / `path_params`,
  and `await request.json()` / `await request.form()` are now tracked
  into sinks, with guards against look-alike names.
- **PHP taint sources** — `$_FILES` and `php://input` now tracked.
- **DESER001** — Python `shelve.open()` with a dynamic path flagged.
- **XSS001** — `innerHTML` / `outerHTML` `+=` with dynamic content
  flagged; `==` / `===` comparisons excluded.
- **XSS005** — Go `template.HTML()` on dynamic values covered.
- Selftest fixture coverage completed for CRY002, EVAL002 and XSS002 —
  every rule now has fixtures.

### Fixes

- **`--severity` crash** — an unsupported severity value (e.g. `low`)
  crashed with a `KeyError`; the CLI now validates choices and config
  severities are normalised with a named warning.
- **XSS002** — the `document.write` pattern could never match
  `document.write` (only `writeln`); fixed to `document.write(?:ln)?`.

## 1.1.0 — 2026-11-16

### New rules (50 → 61)

- **SSTI001** (high) — server-side template injection: user input used
  *as* the template in EJS/Pug/Nunjucks/Handlebars (JS), Jinja2
  `Template`/`render_template_string` (Python), `text/template` /
  `html/template` `.Parse` (Go), Twig `createTemplate` / `Blade::render`
  (PHP).
- **COOKIE001** (medium) — cookies set without `HttpOnly`, or the flag
  explicitly disabled (`httpOnly: false`, Django
  `SESSION_COOKIE_HTTPONLY = False`, …).
- **RAND004** (medium) — PHP `rand()`/`mt_rand()`/`uniqid()` and friends
  used for tokens, OTPs and other security-sensitive values.
- **TLS003** (high) — TLS validation disabled via `ssl.CERT_NONE`,
  `_create_unverified_context()`, `check_hostname = False`,
  `CURLOPT_SSL_VERIFYHOST 0`, or `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- **CORS002** (high) — CORS that reflects any request `Origin`, or
  combines credentials with a wildcard origin (CORS001 covers the
  plain wildcard).
- **CRLF001** (medium) — HTTP header injection: user-influenced values
  written into response headers (response splitting).
- **CMP001** (medium) — secrets/tokens compared with `==`/`===`
  instead of a constant-time comparison (timing side channel; PHP
  type juggling).
- **REDIR002** (medium) — DOM open redirect: `location` assigned or
  navigated from user input in JS/TS (REDIR001 covers server-side).
- **XXE002** (high) — libxmljs entity expansion enabled
  (`noent: true`, `dtdload: true`, `nonet: false`).
- **XSS005** (high) — `insertAdjacentHTML` with dynamic content, Vue
  `v-html`, Angular `bypassSecurityTrust*`.
- **DESER002** (high) — `jsonpickle.decode` (Python) and
  `v8.deserialize` (JS) on dynamic data.

### New features

- **Config file** — `.loophole.json` in the scanned root (or
  `--config FILE`): `exclude` paths, `disable` rule ids, per-rule
  `severity` overrides.
- **Inline suppression alias** — `// loophole:ignore RULEID` (space or
  `=` form, or bare) now works alongside the existing
  `loophole: skip` comments.
- **Baseline** — `--write-baseline baseline.json` records current
  findings; `--baseline baseline.json` hides them so CI fails only on
  new issues.
- **HTML report** — `--html report.html` writes a single
  self-contained HTML report (inline CSS, no external assets) with
  findings grouped by severity.

### Changed

- `VERSION` in `loophole.py` synced with the release line (was stuck
  at `0.1.0`).

## 1.0.0

- First public release: 50 rules across JavaScript/TypeScript, Python,
  Go and PHP; taint tracking; terminal, JSON and SARIF output;
  `--fix-dry` patch suggestions; inline `loophole: skip` suppressions;
  GitHub Action with SARIF upload to code scanning.
