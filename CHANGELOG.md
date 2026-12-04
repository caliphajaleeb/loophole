# Changelog

All notable changes to Loophalt (formerly Loophole) are documented here.

## Unreleased

### Added

- **Scan `<script>` blocks of .vue / .svelte components (fixes #146)** — Vue and Svelte single-file components are now recognised as JavaScript and only their `<script>` blocks (plain, `setup`, `lang="ts"`) are scanned, with template markup and styles blanked so reported line numbers and snippets point at the real lines in the component file. A component with `eval(location.search)` in its script block now fires EVAL001; the same text in `<template>` markup stays silent. Fixtures for both extensions added and covered by selftest.

- **XPATH001 ported to Ruby (fixes #357)** — Nokogiri
  `.xpath()` / `.search()` / `.at_xpath()` / `.at()` with a user-controlled
  expression (tainted variable, direct source, `#{...}` interpolation, or
  string concatenation) now fires XPATH001 (high, CWE-643), mirroring the
  Python branch. A file only counts when it uses Nokogiri
  (`require "nokogiri"` / `Nokogiri::`), and `.search()` / `.at()` — generic
  names also used by Net::LDAP — only count on a known Nokogiri receiver,
  so `ldap.search(filter: ...)` stays silent. A static literal expression
  and single-quoted `'#{...}'` (no interpolation) stay silent. Ruby
  fixtures extended and covered by selftest.

- **CRY006 (fixes #162)** — flags SHA-256/SHA-512 used for password
  hashing (Python `hashlib.sha256`/`sha512`, JS
  `createHash('sha256'|'sha512')`, Go `sha256.Sum256`/`sha512.Sum512`,
  PHP `hash('sha256'|'sha512', …)`, Ruby `Digest::SHA256`/`SHA512`):
  fast, unsalted hashes are the exact thing developers reach for after
  "fixing" an MD5/SHA-1 finding. SHA-256 on non-password data (file
  checksums, HMAC, cache keys) stays silent, as does `hash_hmac`.

- **XSS007 rewritten taint-aware (fixes #216)** — the Rails
  `raw()` / `html_safe` escaping-bypass rule was a bare regex that
  fired on any `.html_safe`, including a static literal
  (`"<b>hi</b>".html_safe`) and an `escape()`-wrapped value, and it
  never fired on any fixture. It now mirrors `rule_XSS006`
  (`mark_safe`): `raw(<expr>)` / `<expr>.html_safe` in `.rb` and
  `.erb` fire when `<expr>` is tainted or non-literal (direct source,
  tainted variable, concatenation, `#{...}` interpolation), while a
  literal string, a literal concatenation, an `escape()`-wrapped
  value, and plain `<%= params[:name] %>` (default-escaped output)
  stay silent, as does sink-shaped text in a comment or a string.
  Ruby/ERB fixtures extended and covered by selftest; `scan --rules`
  lists XSS007 with `rb`; `CACHE_VERSION` 20.
- **CMD004 extended to PHP backticks (fixes #482)** — the backtick
  operator (`` `ls $dir` ``, exactly equivalent to `shell_exec()`) now
  fires CMD004 (critical, CWE-78) when the span is built from user
  input — a tainted variable, a direct superglobal, or `${...}`
  interpolation. A constant-only span (`` `ls -la` ``), a span whose
  arguments are all built with `escapeshellarg()`, an escaped `\$`,
  and backticks inside strings or comments stay silent. PHP fixtures
  extended and covered by selftest; `CACHE_VERSION` 19.
- **ASSERT001 ported to PHP (fixes #363)** — `assert()` calls guarding
  user input, auth or permissions (`assert($user->isAdmin())`,
  `assert($_GET['token'] === $expected)`) now fire ASSERT001 (medium,
  CWE-617), because PHP compiles out `assert()` when `zend.assertions`
  is `-1` in the production `php.ini`. A real `if (!...) throw ...`
  check, internal-invariant asserts (`assert($count > 0)`),
  `assert_options()`, and assert-shaped text in strings or comments
  stay silent. PHP fixtures extended and covered by selftest;
  `scan --rules` lists ASSERT001 with `php`; `CACHE_VERSION` 18.
- **DISP001 ported to PHP (fixes #360)** — `call_user_func()` /
  `call_user_func_array()` with a tainted callable (variable, direct
  superglobal, concatenation with user input, or an array callable
  holding a tainted method name), variable method calls
  (`$obj->$method()` / `$obj->{$method}()`) and variable variables
  (`$$var` / `${$var}`, read or write) now fire DISP001 (high,
  CWE-470) when the name is user-controlled. Literal callables
  (`'strtolower'`), literal-assigned names, fixed method names
  (`$obj->save()`), method calls (`$obj->call_user_func()`), and
  sink-shaped text in strings or comments stay silent. PHP fixtures
  extended and covered by selftest; `scan --rules` lists DISP001
  with `php`; `CACHE_VERSION` 17.

- **LOG001 ported to Ruby (fixes #285)** — `Rails.logger.*` / `logger.*`
  calls (parentheses optional in Ruby), `STDOUT.puts` / `$stdout.puts`
  and plain `puts` now fire LOG001 (medium, CWE-532) when the logged
  value names a password/token/secret — as a bare variable, a
  `params[...]` value, or interpolated (`#{...}`, `#@var` / `#$var`).
  Logging a user id or a redacted value stays clean. Ruby fixtures
  extended and covered by selftest; `scan --rules` lists LOG001
  with `rb`.
- **SSRF001 ported to Ruby (fixes #354)** — `Net::HTTP.get/post/...`,
  `URI.open` / `URI.parse(...).open`, `HTTParty.get/post/...`,
  `RestClient.get/post/...` and `Faraday.get/post/...` now fire SSRF001
  (high) when the URL carries request data (`params[...]`, a tainted
  variable, or `#{...}` interpolation of user input). A bare `open(...)`
  (Kernel#open with open-uri) is covered too, gated on
  `require 'open-uri'` so a plain file open stays out. A fixed literal
  URL and `URI.parse` without `.open` stay silent, as does a sink named
  only in a comment. Ruby fixtures extended and covered by selftest;
  `scan --rules` lists SSRF001 with `rb`.

- **HDR001 ported to PHP (fixes #300)** — a PHP file that handles
  requests (superglobal use, a `header("Location: ...")` redirect, or
  output) with no Content-Security-Policy / X-Frame-Options /
  X-Content-Type-Options / HSTS header anywhere in the file now fires
  HDR001 (medium) once, at the first request-handling line. A file
  that sends the baseline headers, or that handles no requests, stays
  silent. PHP fixtures extended and covered by selftest; `scan
  --rules` lists HDR001 with `php`.
- **NOSQL001 ported to Go (fixes #157)** — `collection.(Find|FindOne|
  FindOneAndUpdate|FindOneAndDelete|FindOneAndReplace|UpdateOne|
  UpdateMany|DeleteOne|DeleteMany|ReplaceOne|Aggregate|
  CountDocuments)(...)` calls in files importing `mongo-driver` now
  fire NOSQL001 (high) when the filter carries request data
  (`r.FormValue` / `r.URL.Query()`), including a filter held in a
  variable (`filter := bson.M{...}` — resolved to its last assignment,
  with taint retained when that assignment sits in a conditional
  branch, since composite literals do not propagate taint). Multiline
  filters, map-index writes, alias chains and `req`/`request`
  receivers are handled; scalar casts (`strconv.Atoi` and friends)
  stay silent, and only the filter argument is checked. A literal
  filter and a filter rebuilt from literals stay clean, as does a
  `Find` on a non-mongo type. Go fixtures extended and covered by
  selftest; `scan --rules` lists NOSQL001 with `go`.
- **ZIP001 ported to Ruby (fixes #213)** — `entry.extract(...)` /
  `zip.extract(...)` inside a `Zip::File.open` block now fire ZIP001
  (high, CWE-22) when the target path is built from the entry name
  (`entry.name`, directly or through a variable, or interpolated),
  including the bare `entry.extract` form (the destination defaults
  to the entry name) and sink calls split across lines. A guarded
  extraction (resolved path verified to stay inside the destination
  with `File.expand_path` + `start_with?`, or an entry-name `..`
  check) stays silent, as do fixed destinations, read-only entry
  access, and files with no rubyzip use. Ruby fixtures extended and
  covered by selftest; `scan --rules` lists ZIP001 with `rb`.
- **ZIP001 ported to Go (fixes #158)** — `os.Create` / `os.OpenFile` /
  `os.WriteFile` whose path is built from a zip/tar member name (`f.Name`,
  `hdr.Name`, or a variable assigned from one) now fire ZIP001 (high,
  CWE-22) when the file uses `archive/zip` or `archive/tar`, including
  paths built with `filepath.Join` or `fmt.Sprintf` and sink calls split
  across lines. A guarded extraction (`filepath.Clean` + destination-prefix
  `strings.HasPrefix` check) stays silent, as do fixed output paths and
  files with no archive import. Go fixtures extended and covered by
  selftest; 111 rules total, `CACHE_VERSION` 14.
- **New rule EVAL009: PHP create_function() with user-controlled code (fixes #371)** —
  `create_function('$args', $code)` compiles `$code` into a function at
  runtime — `eval()` in disguise. A tainted or dynamically built code
  body (superglobal, tainted variable, concatenation / interpolation)
  now fires EVAL009 (critical, CWE-94); a fully literal body stays
  silent. PHP fixtures extended and covered by selftest; 113 rules
  total.
- **EVAL005 (fixes #365)** — new rule: Node `vm` module executes
  user-controlled code — `vm.runInNewContext` / `runInThisContext` /
  `runInContext` / `compileFunction` with a tainted or dynamically
  built first (code) argument. A literal code string stays silent. A
  `vm` context is not a sandbox, so the rule is high severity
  (CWE-95), like EVAL002. JS fixtures added and covered by selftest;
  112 rules total.
- **C# support (fixes #42)** — `.cs` files are now detected and scanned:
  five new C# rules (SQLI006 `SqlCommand` / `CommandText` built from
  `$"…{…}"` interpolation, `+` concat or `string.Format`; CMD006
  `Process.Start` / `ProcessStartInfo` with user-controlled input,
  especially `cmd.exe /c` / `powershell`; XSS008 `Response.Write` of
  unencoded input; DESER004 `BinaryFormatter.Deserialize`; TLS005
  `ServerCertificateCustomValidationCallback => true` /
  `DangerousAcceptAnyServerCertificateValidator`), plus taint sources
  (`Request.Query` / `Form` / `Headers` / `Body`, `HttpContext.Request`,
  `Console.ReadLine()`, `args[0]`). The secrets/crypto rules are wired
  for C# too (SEC001–SEC006, CRY001/CRY002/CRY003/CRY006). Parameterized
  queries, literal commands, `HtmlEncode`d output and validating TLS
  callbacks stay clean. C# fixtures added and covered by selftest;
  107 rules total, `CACHE_VERSION` 10.
- **New rule DOS001: unbounded request-body read in Go (fixes #368)** —
  `io.ReadAll` / `ioutil.ReadAll` on `r.Body` / `req.Body` /
  `c.Request.Body` now fire DOS001 (medium, CWE-400): one oversized
  request can exhaust server memory. Reads wrapped in
  `http.MaxBytesReader` / `io.LimitReader`, a body reassigned to a
  bounded reader, and `ReadAll` of a non-body value stay clean. Go
  fixtures extended and covered by selftest; 108 rules total,
  `CACHE_VERSION` 11.

- **Scan standard input (fixes #143)** — `loophole scan -` reads piped
  code instead of a file, for editor and pipeline integration
  (`echo 'eval(x)' | loophole scan - --stdin-lang py`). `--stdin-lang`
  states the language; `--stdin-filename` guesses it from the extension
  and is the path shown in reports (`<stdin>` when omitted). The full
  rule set, inline suppressions, `.loophalt.json` config, `--severity` /
  `--fail-on`, and the `--json` / `--sarif` / `--html` / `--junit` /
  `--gitlab` writers behave exactly as for a file scan, with the same
  exit-code contract. `-` cannot be combined with file paths, and the
  `--max-size` cap applies to the piped bytes.
- **Rust support (fixes #43)** — `.rs` files are now scanned: taint
  sources for `std::env::args`, `std::io::stdin` and axum / actix-web
  extractors (`Query` / `Json` / `Form` / `Path`); new rules CMD007
  (`Command::new("sh")` with `-c` and tainted input, or a tainted
  program/argument) and SQLI007 (`format!`-built or tainted queries to
  `.query()` / `.execute()` / `sqlx::query`); TLS001 (reqwest
  `danger_accept_invalid_certs(true)`), CRY001/CRY002/CRY006 (`md5` /
  `sha1` / `sha2` crates for password hashing), SEC001–SEC006,
  PATH001/PATH002 (`fs::read` / `File::open`), REDOS001
  (`Regex::new` with nested quantifiers), PERM001 (`set_mode(0o777)`)
  and BIND001 (`TcpListener::bind("0.0.0.0:…")`) extended to Rust.
  Fixtures `rs_vuln.rs` / `rs_clean.rs` and `test_issue43_rust`
  cover the new shapes; parameterized queries (`?` / `$1`), literal
  commands and literal paths stay silent. 111 rules total, `CACHE_VERSION` 12.

- **SEC001–SEC005 ported to Ruby** — hardcoded API keys, passwords,
  private-key material, `AKIA…` AWS keys and high-entropy
  secret-named strings are now flagged in `.rb` files, including
  `CONSTANT`, hash-key (`key:`) and hash-rocket (`:key =>`) forms
  (fixes #281). `ENV['…']` reads and placeholder values stay clean.
  Maintainer review: also covers quoted-key hash rockets
  (`"key" =>`), bracket-index assignment (`config[:key] =`) and
  or-assign (`@key ||=`); a hardcoded fallback after `ENV["K"] ||`
  is still flagged, and a long `ENV.fetch("NAME")` name no longer
  fires SEC005. (Rebased onto upstream main ef72f0e; no behaviour
  change — keeps the C#/Rust SEC wiring alongside Ruby. SonarCloud:
  clean-fixture `ENV.fetch` defaults are `nil` so no credential
  literal remains, and the intentional password line in
  `ruby_vuln.rb` carries `NOSONAR`.)
- **DESER003 extended to Oj.load (fixes #310)** — `Oj.load` /
  `Oj.object_load` in `:auto` / `:object` mode on dynamic or
  tainted input now fire DESER003 (high on user-controlled input,
  medium on dynamic data of unknown origin), matching the existing
  `Marshal.load` handling. `Oj.load` with `mode: :strict` /
  `mode: :compat`, `Oj.strict_load`, and a literal JSON string stay
  clean. Ruby fixtures extended and covered by selftest.

- **TLS002 ported to Ruby** — flags `ssl_version = :TLSv1` / `:TLSv1_1` /
  `:SSLv3` / `:SSLv23` (and the `"TLSv1"` string form) on
  `OpenSSL::SSL::SSLContext` (fixes #287). Pinning TLS 1.2+ (`:TLSv1_2` /
  `:TLSv1_3`) stays clean, and `--fix-dry` now rewrites Ruby pins to
  `:TLSv1_2`.

- **CRLF001 ported to Ruby** — flags `headers[...] = ...` /
  `response.headers[...] = ...` assignments whose value is tainted
  or interpolated from user input (fixes #298). A literal header
  value stays clean, as does a sink named only in a comment.
  Follow-up: concatenation, shorthand (`#@var`) interpolation,
  request-header copies, compound writes (`||=`, `+=`), and
  multiline/heredoc values are flagged too; validated picks of
  literals, percent literals, and sinks inside strings stay clean.
- **JWT001 ported to Go** — flags `ParseUnverified` (always skips
  verification) and `jwt.Parse` / `ParseWithClaims` called with a
  `nil` key function (fixes #75). A real key function — variable,
  func literal, or signing-method check — stays clean; multiline
  calls, comments and string literals are handled.
- **CSRF001 ported to Go** — state-changing `net/http` handlers with
  no CSRF defence (gin/chi `POST`/`PUT`/`PATCH`/`DELETE` routes,
  `mux`/`http` `HandleFunc`/`Handle` registrations with no method
  restriction, and Go 1.22 `"POST /..."` method patterns) now fire
  CSRF001 once, at the first registration (fixes #79). `gorilla/csrf`
  (`csrf.Protect`) and `SameSite=Strict` session cookies stay clean,
  as do GET-only routes and routes files that are never served; the
  app-entrypoint gate from #265 applies. Go fixtures extended and
  covered by selftest.
- **PATH001 ported to Ruby (issue #206)** — `File.read` / `File.open` /
  `File.write` / `File.foreach`, `IO.read` and `send_file` now fire
  PATH001 (high) when the path argument is tainted or dynamically built
  from user input, including parenthesised, command-style
  (`send_file path`) and multi-line calls and `#{...}` interpolation.
  Only the first (path) argument is checked, so tainted file *contents*
  with a fixed path stay silent, as do fixed literals, `'..'` (PATH002's
  territory), commented-out sinks and sinks named inside a string.
  `send_data` is not a PATH001 sink: its first argument is file
  contents, not a path. Ruby fixtures extended and covered by selftest.
- **ERR001 ported to Ruby (fixes #284)** — `render json:` / `plain:` /
  `status:` / `body:` and Sinatra `halt` now fire ERR001 (medium) when
  they send exception details to the client (`e.message`,
  `e.full_message`, `e.backtrace`, `e.to_s`, `$!.message` and friends,
  including `rescue => error` bindings). Parenthesised calls,
  multi-line calls and `#{...}` interpolation are covered; commented-out
  renders, quoted examples and server-side-only logging stay silent, as
  does a render followed by `;` and a separate log statement.
  `CACHE_VERSION` is bumped 8 → 9 so caches written before this port
  are rescanned.
- **LDAP001 ported to Ruby (fixes #212)** — `Net::LDAP#search` with a
  `filter:` built from user input — `#{...}` interpolation,
  concatenation, a tainted variable, or a request parameter used
  directly — now fires LDAP001 (high). Static filters and
  `Net::LDAP::Filter.eq` (the library escapes the value) stay silent.
  Ruby fixtures extended and covered by selftest.

- **REDOS002 ported to Go (fixes #299)** — `regexp.Compile` /
  `regexp.MustCompile` now fire REDOS002 (high) when the pattern is
  built from user input — a tainted variable, a request parameter
  used directly, concatenation, or `fmt.Sprintf`. A fixed literal
  pattern stays clean, as does input wrapped in `regexp.QuoteMeta`
  (the Go analogue of `re.escape()`). Go fixtures extended and
  covered by selftest.

- **REDOS002 ported to PHP (fixes #301)** — `preg_match` /
  `preg_replace` / `preg_split` / `preg_grep` now fire REDOS002 (high)
  when the pattern is built from user input — a tainted variable, a
  request parameter used directly, concatenation, or double-quoted
  interpolation. A fixed literal pattern stays clean, as does input
  wrapped in `preg_quote()` (the PHP analogue of `re.escape()`). PHP
  fixtures extended and covered by selftest.

- **GitHub Action inputs for eight more scan flags (fixes #383)** —
  `action.yml` now exposes `jobs`, `max-size`, `cache`, `diff`,
  `write-baseline`, `html`, `junit` and `gitlab`, so a diff-only PR
  scan and a parallel cached scan run through the action's inputs
  alone. Every new input follows the existing pass-only-when-set
  pattern (`SCAN_*` env vars, appended only when non-empty) and
  defaults to current CLI behaviour (`--jobs 1`, `--max-size 1024`
  when unset). README documents the new inputs with a diff-only PR
  example and a parallel cached example, and the action-input
  pinning test in selftest now covers all ten value inputs.
- **TMO001 (Go)** — flags a Go HTTP server started with no timeouts
  (fixes #93): bare `http.ListenAndServe` / `ListenAndServeTLS`, or an
  `http.Server{...}` with no timeout fields, runs with zero read/write
  timeouts, so a client that dribbles request headers holds a
  connection forever (Slowloris). A Server with `ReadHeaderTimeout`
  (or `ReadTimeout`) set stays clean; `WriteTimeout` or `IdleTimeout`
  alone does not count. Review fixes: a zero-value
  `var srv http.Server` is now flagged, negative timeout values fall
  back to `ReadTimeout` instead of silencing the rule, and same-line
  literals, assignments and declarations are judged by position.

### Performance

- **Minified / very long lines scan ~2.7x faster (fixes #141)** — a
  983 KB one-line JS bundle took ~3.6 s and now takes ~1.3 s on the
  same machine, with findings byte-identical on the full fixture
  corpus (604 findings) and on the scanner's own code. Three
  changes: (1) a DNF literal pre-filter (`_required_literals` /
  `_gated_search`) that parses each regex into the literal pieces a
  match must contain and skips the scan when no conjunction's pieces
  occur — applied in `regex_rule`, `call_args`, `_iter_call_args`,
  `_formatted_sites` and the file-level marker/guard searches, and
  proven sound over ~8.7M (pattern, line) checks against the fixture
  corpus; (2) the per-character walks in `_in_string`,
  `_call_args_at`, `_split_top_level_args` and
  `_js_hardcoded_cipher_ivs` now jump between interesting characters
  with regex/`str.find`, and `_strip_strings` is a single regex pass;
  (3) a benchmark fixture `tests/fixtures/js_minified_bundle.js`
  (regenerate with `scripts/gen_minified_fixture.py`) holding three
  planted sinks (SQLI001, XSS001, EVAL001) that must still fire, now
  covered by `TestIssue141LongLines` in selftest.

### Bug fixes

- **`--write-baseline` is rejected on stdin (fixes #495)** — `scan - --write-baseline` stored paths relative to a directory named `-`, so a later scan of the real file still reported every finding and the command had printed "Baseline written". The combination now exits 2 with a clear message and writes nothing. File and directory scans are unchanged.

- **`--diff` now sees untracked files** (fixes #490): `--diff REF`
  took its changed lines from `git diff REF`, which lists tracked files
  only, so a new file that was not `git add`ed yet was never scanned.
  Every line of an untracked file now counts as changed. Files that
  `.gitignore` and the git excludes ignore stay out, and the tracked
  change handling is unchanged.

- **`--write-baseline` with `--diff` is now rejected (fixes #496)** — the
  baseline only recorded findings on changed lines, so a later full scan
  still reported every pre-existing one. The combination now exits 2 with
  a clear message and writes nothing.

- **`--exclude` takes a directory with a trailing slash or as a path (fixes #494)** — `--exclude generated/`, `--exclude src/generated` and `--exclude src/generated/` were silently ignored, so only the bare name `generated` excluded the directory. Each spelling now excludes the directory and everything under it, as `.loophaltignore` does: `generated/` matches a directory of that name at any depth, `src/generated` is a path from the scanned root and may contain a glob (`src/gen*`). Bare names and globs such as `*.min.js` behave as before. Covered by `test_exclude_directory_spellings` in selftest.

- **A FIFO in the tree no longer hangs the scan (fixes #491)** — `skip_reason()` opened every scannable file to sniff its first 8 KB, and `open()` on a FIFO blocks until a writer appears, so a tree holding `fifo.py` made `scan` hang for ever, with no output and no way out but a kill. A file that is not a regular file is now skipped and counted in `summary.skipped` instead: `stat.S_ISREG` is read from `os.stat`, so a symlink is judged by what it points at and a symlink to a regular file is still scanned. Sockets and device nodes are skipped the same way, and the console line that counts the skipped files now says "not a regular file" beside binary and oversized, because a FIFO is neither.
- **GitLab vulnerability ids are stable across path spellings (fixes #380)** — the id is a hash of rule + file + snippet, but the file was folded in exactly as the scan was invoked, so the same code scanned by a relative, absolute or `./`-prefixed path got disjoint id sets and GitLab treated every vulnerability as new on each differently-spelled scan. The file is now folded in root-relative to the working directory (the same normalisation the baseline uses), falling back to the supplied spelling for files outside the working directory, so the three spellings produce identical id sets while the common relative-path spelling keeps its existing ids; duplicate findings still get unique ids.
- **CMD002 reports every sink on a line (fixes #386)** — only the
  first `os.system()` / `os.popen()` / `subprocess` sink call on a
  line was reported, so `os.system(a); os.system(b)` produced one
  finding instead of two. The rule now examines every sink call on
  the line (a shared paren/string-aware extractor backs both the
  single- and multi-call forms), so each tainted sink fires with
  its own taint note; an identical sink repeated on the line still
  collapses to one finding, and a literal or fully `shlex.quote()`-
  sanitised second sink stays silent. Review fixes: CMD001 reports
  every `exec` / `spawn` sink on a line too (`exec(a); exec(b)` is
  two CMD001 findings, completing the JavaScript half of the
  issue); a sink nested inside another call's arguments is reported
  (`os.popen(shlex.quote(os.popen(cmd).read()))` still flags the
  inner sink); sink-shaped text in a string or comment stays silent;
  and distinct same-line sinks with the same taint note keep
  separate findings (each finding carries its call's argument text,
  which the dedupe key now includes). `CACHE_VERSION` is bumped
  14 → 15 so caches written before these fixes are rescanned. Known
  limitation, unchanged: baselines still key on (rule, path,
  snippet), so a pre-fix baseline for a line hides a newly reported
  second sink on that same line — the same pre-existing behaviour
  as any other rule reporting twice on one line.

- **CMD002 honours shlex.quote() (fixes #385)** — `os.system()` /
  `os.popen()` / `subprocess` with `shell=True` no longer flag a
  command built solely from `shlex.quote()`-wrapped values, e.g.
  `os.system(shlex.quote(user))` or `subprocess.run("ls " +
  shlex.quote(user), shell=True)`, mirroring the `escapeshellarg()`
  handling for PHP (issue #263). Partial sanitisation still fires
  and names the unsanitised part (`os.system(shlex.quote(user) +
  " " + other)` reports `sys.argv[2] -> system`), as does a
  variable built only from literals and `shlex.quote()` calls
  (`cmd = "ls " + shlex.quote(user)`). `CACHE_VERSION` is bumped
  12 → 13 so caches written before this fix are rescanned.

- **HDR001/CSRF001 only fire on app entrypoints (fixes #265)** —
  the two app-config heuristics assessed the whole Express/Flask
  app in a file, so they fired on any bare snippet or routes file
  that created the app — identically on vulnerable and clean
  samples in the benchmark corpus, where they were 3 of the 5
  false-positive findings. They now run only when the file looks
  like a served app entrypoint: the app is actually started
  (`app.listen(...)` / `app.run(...)`), or the file is named
  `app`/`server`/`index`/`main`/`wsgi`/`application`/`run`. The Go
  branch already required a server setup line and is unchanged, as
  is the Django `MIDDLEWARE` branch of CSRF001. The vuln fixtures
  (`js_vuln.js`, `ts_vuln.ts/.mts/.cts`) gain an `app.listen(3000)`
  line so they stay true entrypoints; `CACHE_VERSION` is bumped
  7 → 8 so caches written before this fix are rescanned.

- **DBG001 ported to Go (issue #76)** — the rule now flags the blank
  `net/http/pprof` import, explicit `pprof.` handler registrations
  and the `expvar` package's HTTP handler exposure, with Go-adapted
  fix text (build-tag / flag-gate the debug server, or serve it on a
  separate localhost-only listener). Go fixture coverage added to
  `go_vuln.go`; clean Go fixtures stay silent.
### Bug fixes

- **Ruby `%Q{}` interpolated strings are tracked as formatted
  strings (fixes #202)** — the formatted-string detection and
  `Ctx.formatted_asof()` only recognised the double-quoted and
  backtick forms, so `q = %Q{...#{...}}` followed by `User.where(q)`
  was missed even though the identical double-quoted version fired
  SQLI005. Both now reuse `_rb_interp_present()`, which already
  knows `%Q` (any delimiter) and stays silent for `%q`, `%w` and
  `%i`; `%x` and bare `%()` interpolate too, so they are tracked as
  well. Fixtures and a dedicated selftest cover `%Q{}`, `%Q()`,
  `%Q[]`, `%q{}` silence, and reassignment to a constant.
  **Bot review on PR #250:** `_rb_statements()` now splits on `;`
  and newlines outside string spans, so a `;` inside a `%Q`
  literal (or a `;` delimiter) no longer splits the assignment
  and a multi-line `%Q` assignment is one statement; a `#` on a
  continuation line is string content, not a comment
  (`_rb_code_text()`); `#{` preceded by an even run of backslashes
  is live interpolation; `||=`/`&&=` follow Ruby truthiness —
  `nil`/`false` lets `||=` assign, a truthy value lets `&&=`
  assign, an unknown prior value is treated conservatively;
  `=>` and `==` are not assignments; assignment text inside a
  string literal (e.g. `puts 'q = "safe"'`) never clears state;
  `@q`/`@@q`/`$q` are distinct from the bare local `q` (the taint
  replay's destructuring skip no longer swallows the Ruby sigil
  pattern, which used to clear the wrong variable); hash-literal
  values are bound parameters, so a variable holding a hash stays
  silent at `where()` even when tainted — but only when the hash
  assignment sits at or above the sink's indent, and
  `{...}[:key]` returns the stored value, not the hash; formatted
  state is computed only through statements before the sink call
  on its own line, and identical `where()` calls on one line are
  deduped by call position, not argument text; `CACHE_VERSION`
  bumped 15 → 16 so pre-fix caches are rescanned. Not fixed: a `%Q` (or `"..."`) interpolation whose
  value is used as a non-string (e.g. `.length`) still flags —
  that needs type knowledge the scanner does not have, and the
  double-quoted form behaves the same way today.

### Fixes

- **CMD003 allowlist recognition (Go)** — the high-severity
  tainted-arg variant no longer fires when the argument was first
  validated against an explicit allowlist: a map-membership check
  with early exit (`if !allowed[mode]`, comma-ok form, or
  `slices.Contains`) or a `switch` over the value (fixes #264).
  The check must come before the sink; routing the value through
  `sh -c` still fires at critical. The guard is now strict: its
  rejection branch (or the switch's `default:`) must exit, the guard
  must be in the same function as the sink, the value must not be
  reassigned between guard and sink, and every tainted argument must
  be allowlisted. The allowlist patterns are precompiled literals,
  so the scanner no longer flags itself with REDOS002.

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
- **Fixture coverage for issue #372** — the 10 rules that still never
  fired on any fixture now do: SSH001 (`paramiko.AutoAddPolicy()`)
  and ASSERT001 (`assert user.is_authenticated`) in Python, LS001
  (`localStorage.setItem('access_token', …)`) and MSG001
  (`postMessage(…, '*')`) in JavaScript, XSS007 (`html_safe` /
  `raw()`) in Ruby and ERB, and DOCK001–DOCK005 in a new
  `Dockerfile_vuln` fixture (with a clean `Dockerfile_clean`
  counterpart: digest-pinned `FROM`, unprivileged `USER`, no secrets);
  `EXPECTED` entries added. (SEC006, PERM001 and BIND001 from the
  same issue were already covered by the Rust fixture.)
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
- **XPATH001 (Python, JS, PHP)** — flags XPath injection (fixes #161):
  user input concatenated into an XPath expression — `tree.xpath()` on
  lxml (gated on an `lxml` import), `document.evaluate()`, and
  `DOMXPath::query()` (gated on a `new DOMXPath` receiver). Literal
  expressions and lxml `$variable` bindings stay clean. `DOMXPath::query`
  no longer misfires as SQLI004, which now only covers real SQL sinks.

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
