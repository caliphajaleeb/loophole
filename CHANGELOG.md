# Changelog

All notable changes to Loophalt (formerly Loophole) are documented here.

## Unreleased

### Added

- **TMO001 ported to JavaScript (fixes #857)** — Node
  `http.createServer(...)` / `https.createServer(...)` / `new
  http.Server(...)` followed by `.listen(...)` now fires TMO001
  (medium, CWE-400) when no timeout is configured anywhere in the
  file (`server.timeout = ...`, `server.setTimeout(...)`, or
  `headersTimeout` / `requestTimeout` as createServer options or
  property assignments). A server with any timeout set, a server
  that is created but never started, and other frameworks'
  `.listen(...)` (Express `app.listen`) stay silent, as do
  `server.timeout = 0` / `setTimeout(0)` (zero means no timeout).
  JS fixtures extended and covered by selftest; `scan --rules`
  lists TMO001 with `go,js`; `CACHE_VERSION` 141.

- **SSTI001 ported to C# (fixes #705)** — `engine.CompileRenderStringAsync(key, template, model)` (RazorLight, the template is the 2nd argument), `engine.CompileRenderAsync(key, model)` with a dynamic key, `Scriban.Template.Parse(template)` and `Engine.Razor.RunCompile / Parse(template, ...)` (RazorEngine) now fire SSTI001 (high, CWE-1336) when the template argument is tainted, concatenated or `$""`-interpolated. A fixed literal template stays silent, as does user data passed only as the model. C# fixtures extended and covered by selftest; `scan --rules` lists SSTI001 with `js,py,go,php,rb,rs,cs`; `CACHE_VERSION` 140.

- **CORS002 ported to C# (fixes #781)** — ASP.NET Core CORS policies
  calling `AllowAnyOrigin().AllowCredentials()` or
  `SetIsOriginAllowed(_ => true)` / `SetIsOriginAllowed(origin => true)`
  now fire CORS002 (high, CWE-942). Explicit origin allowlists
  (`WithOrigins(...).AllowCredentials()`) and `AllowAnyOrigin()` without
  credentials stay silent. C# fixtures, `REFERENCE.md`, and selftest
  updated; `CACHE_VERSION` 139.

- **KUB007** — Kubernetes seccomp profile is Unconfined. Use seccompProfile type RuntimeDefault, or a restricted Localhost profile. Block-mapping and safe/commented-text regressions added; scanner cache version 135.

- **DOS001 ported to JavaScript (fixes #917)** — a
  `req.on('data', ...)` handler that accumulates chunks into a
  string, Buffer or array (`body += chunk`, `chunks.push(chunk)`)
  with no byte-length guard, and `express.json()` /
  `bodyParser` middleware configured with `limit: Infinity`
  (incl. `Number.POSITIVE_INFINITY`), now fire DOS001 (medium,
  CWE-400): one oversized request is buffered whole in memory.
  An accumulator guarded by a length check that destroys/aborts
  the request, a finite `limit:` option, a bare `express.json()`
  (body-parser's 100kb default), a streamed (not buffered) chunk,
  and commented-out or quoted sink text stay silent. JS fixtures
  extended and covered by selftest (411 of 424 supported pairs
  pinned); `scan --rules` lists DOS001 with `go,py,cs,js`;
  `CACHE_VERSION` 114.

- **PATH003 ported to JavaScript (fixes #923)** — a `/tmp/` (or
  `os.tmpdir()`) path built from `Math.random()`, `Date.now()` or
  `process.pid` and written with `fs.writeFile`/`writeFileSync`,
  `createWriteStream` or `open`/`openSync` now fires PATH003 (high,
  CWE-377): the name is guessable, so a local attacker can pre-create
  a symlink at that path and redirect the write. The build may sit in
  a variable (tracked forward in file order, so a reassignment to a
  safe value clears it), arrive across `+=` statements, or sit inline
  in the sink call, including template literals and
  `path.join(os.tmpdir(), ...)`. `fs.mkdtempSync(path.join(os.tmpdir(),
  'up-'))`, a crypto-random suffix, a fixed literal name, a build
  with no write, and commented-out code stay silent. JS fixtures
  added and covered by selftest (409 of 422 supported pairs pinned);
  `scan --rules` lists PATH003 with `py,js`;
  `CACHE_VERSION` 112.

- **HDR002 Ruby gate widened to `ActionController::API`
  (issue #854 follow-up)** — the Ruby port merged in #942 gated on
  `ApplicationController` / `ActionController::Base` controllers, so
  weak security-header values set in a Rails API controller stayed
  silent. API controllers now fire HDR002 the same way; strong
  values stay silent. Ruby fixtures extended and covered by
  selftest; `CACHE_VERSION` 99.
- **DOS001 ported to C# (fixes #920)** — ASP.NET Core
  `Request.Body.CopyToAsync()` / `CopyTo()` and
  `new StreamReader(Request.Body).ReadToEndAsync()` /
  `ReadToEnd()` now fire DOS001 (medium, CWE-400) when no size
  limit is configured in the file: one oversized request is copied
  or read whole into memory. The same reads stay silent under a
  `[RequestSizeLimit(n)]` attribute, a `MaxRequestBodySize`
  assignment, or a `Request.ContentLength` comparison against a
  byte cap, while `MaxRequestBodySize = null` (the no-limit
  default), `[DisableRequestSizeLimit]`, a `ContentLength > 0`
  emptiness check, and commented-out or quoted sink text still
  fire or stay silent as appropriate. C# fixtures extended and
  covered by selftest (409 of 422 supported pairs pinned);
  `scan --rules` lists DOS001 with `go,py,cs`;
  `CACHE_VERSION` 113.

- **DOS001 ported to Python (fixes #916)** — Flask
  `request.get_data()`, `request.stream.read()` with no length and
  the `request.data` property now fire DOS001 (medium, CWE-400)
  when no `MAX_CONTENT_LENGTH` is configured in the file: one
  oversized request is buffered whole in memory. The same reads
  stay silent with a cap configured (`app.config[...]`,
  `app.config.update(...)` or a config class), a bounded
  `request.stream.read(n)` stays silent, and a cap set to `None`
  (Flask's no-limit default) still fires, as does commented-out
  config. Python fixtures extended and covered by selftest (408 of
  421 supported pairs pinned); `scan --rules` lists DOS001 with
  `go,py`; `CACHE_VERSION` 111.

- **LIB002 added for Rust (fixes #859)** — `libloading::Library::new(...)`
  now fires LIB002 (high, CWE-829) when the library path is user
  input: a caller-supplied parameter, a tainted variable
  (`std::env::args()`), a `format!`/concatenation build, or a user
  name joined onto a fixed directory (which can still traverse out
  of it). Loading a shared object runs its initializers immediately,
  so a user-controlled path is arbitrary native code execution — the
  Rust counterpart of Go `plugin.Open` (PLG001) and Python
  `ctypes.CDLL` (LIB001). A literal path, a fixed name resolved
  against a fixed plugin directory, and a match-allowlisted name
  stay silent, as does a sink named only in a comment or string; the
  file must use `libloading` first, and aliased imports
  (`use libloading::Library as Lib`) are covered. Rust fixtures
  extended and covered by selftest (414 of 427 supported pairs pinned);
  `scan --rules` lists LIB002
  with `rs`; `CACHE_VERSION` 134.

- **MASS001 ported to Rust (fixes #915)** — axum
  `Json(user): Json<User>` / actix `web::Json<User>` handler
  bindings and `serde_json::from_str`/`from_value` of the request
  body into a model type now fire MASS001 (high, CWE-915) when the
  bound value is persisted (insert/save/update and friends, incl.
  diesel `.values(&model)` and SeaORM `model.insert(&db)`): serde
  fills every field present in the JSON, so a client can set
  fields the form never offered (`is_admin`, `balance`). Binding
  into a dedicated DTO (`CreateUserRequest`, `...Input`,
  `...Form`, `...Payload`), a `#[serde(deny_unknown_fields)]`
  struct, a read-only binding, and a config-file parse stay
  silent. Rust fixtures extended and covered by selftest;
  `scan --rules` lists MASS001 with `rb,py,go,rs`;
  `CACHE_VERSION` 93.

- **DISP001 ported to C# (fixes #846)** — `Type.GetMethod(...)`
  now fires DISP001 (high, CWE-470) when the method name is user
  input: a tainted variable, a direct request source
  (`type.GetMethod(Request.Query["method"])`), a concatenation, or an
  interpolated `$"Run_{name}"` build. `GetMethod` turns a string into
  a method call, so a user-controlled name hands the attacker every
  public method on the type. `GetProperty(...)` / `GetField(...)`
  with a tainted name also fire when the result is used for a set
  (`.SetValue(...)`); a read (`GetValue`) stays silent. A literal
  name stays silent, as does a name checked against an allowlist
  before the sink — a `Contains` / `ContainsKey` / `TryGetValue` /
  `Array.IndexOf` guard, an enclosing positive guard, an exit guard,
  a `switch` with a literal case, or an equality check against a
  literal. A sink inside the rejection branch, a guard after the
  sink, a reassignment after the guard, an allowlist built from
  request input, and `||` / `&&`-weakened guards still fire. C#
  fixtures extended and covered by selftest; `scan --rules` lists
  DISP001 with `rb,php,py,go,cs`; `CACHE_VERSION` 91.

- **HDR002 ported to Ruby (fixes #854)** — a Rails controller
  setting `response.headers["Strict-Transport-Security"] = "max-age=60"`,
  `response.headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"`
  or `headers["X-Frame-Options"] = "ALLOWALL"` now fires HDR002
  (medium, CWE-693). A strong HSTS max-age, a CSP without
  'unsafe-inline'/'unsafe-eval', and X-Frame-Options DENY/SAMEORIGIN
  stay silent, as does a `headers[...]` assignment in a file that is
  not a Rails controller and a header value held in a variable. Ruby
  fixtures extended and covered by selftest; `scan --rules` lists
  HDR002 with `js,py,go,php,rb`; `CACHE_VERSION` 101.

- **CLEAR001 ported to Rust (fixes #840)** — `FtpStream::connect(...)`
  (the `ftp` / `suppaftp` crates, including fully-qualified
  `suppaftp::FtpStream::connect(...)`) now fires CLEAR001 (medium,
  CWE-319): plain FTP sends credentials and data in cleartext. The
  explicit-TLS variant `FtpStream::connect_secure(...)` and an SFTP
  session via `ssh2` stay silent. Rust fixtures extended and covered
  by selftest; `scan --rules` lists CLEAR001 with
  `js,py,go,php,rb,cs,rs`; `CACHE_VERSION` 90.
- **SES001 ported to Python (fixes #927)** — a hand-rolled Django login
  that calls `authenticate()` and then writes the identity to
  `request.session[...]` now fires SES001 (medium, CWE-384) when the same
  function never rotates the key: no `request.session.cycle_key()`, no
  `request.session.flush()` and no `auth.login(request, ...)` call.
  Without that rotation the pre-login session ID stays valid, so an
  attacker who planted it owns the authenticated session.
  `django.contrib.auth.login()` and a `cycle_key()`/`flush()` before or
  after the write stay silent, as do a commented-out write, an ordinary
  session write outside any `authenticate()` function, and an
  `authenticate()` call outside a `def`. Python fixtures extended on both
  sides and covered by selftest (the pinned pair is `SES001 py`), and the
  cache version moves to 121 so existing caches rescan;

- **ASSERT001 ported to C# (fixes #851)** — `Debug.Assert(...)` /
  `Trace.Assert(...)` now fire ASSERT001 (medium, CWE-617) when the
  condition guards user input, auth or permissions (`Request`,
  `user`, `auth`, `token`, `permission`, `role`, `session` and
  friends), mirroring the Python and PHP branches: `Debug.Assert`
  is stripped from Release builds, so such a check silently
  disappears in production. A `Debug.Assert` on a pure internal
  invariant, a real `if`/`throw` check, and assert-shaped text in a
  comment or a string stay silent. C# fixtures extended and covered
  by selftest; `scan --rules` lists ASSERT001 with `py,php,cs`;

- **CRY005 ported to Rust (fixes #835)** — a zero IV (an all-zero
  array repeat such as `GenericArray::from_slice(&[0u8; 16])`,
  `&[0; 16]` or `vec![0; 16]`) now fires CRY005 (medium, CWE-327)
  when it reaches the IV argument of a `cbc::Encryptor` /
  `Decryptor` construction — built in a `let` binding and passed
  later, inline, or across lines — as does ECB mode via
  `ecb::Encryptor` / `ecb::Decryptor` / `Ecb<...>`. The IV variable is
  resolved at its use site, so an `iv` filled from `OsRng` in one
  function does not hide a zero `iv` in another. A random IV
  (`OsRng`-filled), a variable IV and GCM constructions stay silent.
  Rust fixtures extended and covered by selftest; `scan --rules`
  lists CRY005 with `js,py,php,go,cs,rs`; `CACHE_VERSION` 86.


- **XSS005 ported to PHP (fixes #913)** — Laravel Blade's unescaped
  `{!! ... !!}` output on user input now fires XSS005 (high, CWE-79):
  `$request->input('name')`, `$request->query/get/post/cookie/header/
  all/...`, bare `$request->name`, the `request('x')` /
  `request()->input(...)` helpers, `Request::input(...)` /
  `Input::get(...)` / `Route::input(...)`, the superglobals
  (`$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`/`$_SERVER`), and variables
  tainted from them — including `"<p>$name</p>"` interpolation. The
  escaped `{{ ... }}` form, literal HTML strings, `e()` /
  `htmlspecialchars()` / `htmlentities()` wrapping, Blade comments, PHP
  comments, and `@{!! ... !!}` stay silent; `strip_tags()` is not an
  escaper. PHP and Blade fixtures extended and covered by selftest;
  `scan --rules` lists XSS005 with `js,go,py,rb,php`; `CACHE_VERSION`
  98.
- **EVAL007 (fixes #367)** — new rule: Ruby `require` / `require_relative` / `load` with a user-controlled path now fire EVAL007 (critical, CWE-706) — a tainted variable (`plugin = params[:plugin]; require plugin`), a direct source (`require params[:plugin]`), or live `#{...}` interpolation of user input (`load "lib/#{params[:file]}.rb"`) — while literal paths (`require "json"`, `load "lib/tasks.rake"`) and interpolation of constants stay silent. Ruby fixtures extended and covered by selftest; 125 rules total.

- **SQLI001–SQLI004 stop flagging scalar-cast values (fixes #903)** —
  a value that passes through a scalar cast — PHP `(int)$_GET['id']` /
  `intval(...)`, Python `int(...)`, Go `strconv.Atoi` / `strconv.Itoa`
  and numeric conversions, JS `Number(...)` / `parseInt(...)` /
  `parseFloat(...)` — no longer fires SQLI001–SQLI004 (high, CWE-89):
  a numeric cast cannot carry SQL syntax, so the old HIGH finding on
  the normal, recommended way of making an ID safe was a false
  positive. The same code without the cast still fires, as does a cast
  value mixed with raw input. One regression fixture per language
  added and covered by selftest; `CACHE_VERSION` 85. (The BENCHMARK.md
  staleness mentioned in the issue is a separate follow-up, not done
  here.)
- **DESER001 ported to C# (fixes #842)** — `JsonConvert.DeserializeObject`
  / `PopulateObject` on dynamic data now fires DESER001 (high when the
  payload is user-controlled, medium for dynamic data of unknown origin,
  CWE-502) when the call runs under `TypeNameHandling.All` / `Auto` /
  `Arrays` / `Objects` — via a settings variable, a later property
  assignment, or an inline settings object. A plain call with default
  settings, `TypeNameHandling.None`, a constant payload, and a sink named
  only in a comment stay silent. C# fixtures extended and covered by
  selftest; `scan --rules` lists DESER001 with `js,py,php,cs`;
  `CACHE_VERSION` 83.
- **HDR002 ported to PHP (fixes #853)** — `header("Strict-Transport-Security: max-age=60")`,
  `header("Content-Security-Policy: default-src 'self' 'unsafe-inline'")` and
  `header("X-Frame-Options: ALLOWALL")` now fire HDR002 (medium, CWE-693).
  A strong HSTS max-age, a CSP without 'unsafe-inline'/'unsafe-eval', and
  X-Frame-Options DENY/SAMEORIGIN stay silent, as does a `Location:`
  redirect on its own and a header value held in a variable. PHP fixtures
  extended and covered by selftest; `scan --rules` lists HDR002 with
  `js,py,go,php`; `CACHE_VERSION` 81.
- **CRY007 ported to Ruby (fixes #712)** — `BCrypt::Password.create(pw, cost: N)`
  with `N < 10` now fires CRY007 (high at `N <= 4`, medium at `5–9`,
  CWE-916), including the `:cost => N` hash-rocket form. `cost: 12`, no
  `cost:` argument (the gem default is 12), a boundary `cost: 10` and a
  non-numeric cost stay silent. Ruby fixtures extended and covered by
  selftest; `scan --rules` lists CRY007 with `js,py,cs,php,go,rb,rs`;
  `CACHE_VERSION` 82.

- **XSS005 ported to C# (fixes #848)** — `@Html.Raw(tainted)` /
  `Html.Raw(...)` in `.cs` files and Razor views (`.cshtml` /
  `.razor`, now scanned as C#) now fire XSS005 (high, CWE-79) when
  the argument is dynamic (tainted, a direct request source,
  an interpolation, or a concatenation). A literal string marked
  raw, a value encoded first (`HtmlEncode(...)` /
  `HtmlEncoder.Default.Encode(...)`), and a sink named only in a
  comment stay silent. C# and Razor fixtures extended and covered
  by selftest; `scan --rules` lists XSS005 with `js,go,py,rb,cs`;
  `CACHE_VERSION` 92.


- **XSS005 ported to Ruby (fixes #847)** — `raw(tainted)` /
  `tainted.html_safe` in `.rb` and ERB templates (including ERB
  inside a `render inline:` string) now fire XSS005 (high, CWE-79)
  when the value is dynamic. A literal string marked safe, a value
  escaped first (`escape(...)`), a value sanitized first
  (`sanitize(...)`), and a sink named only in a comment or a plain
  string stay silent. Ruby fixtures extended and covered by
  selftest; `scan --rules` lists XSS005 with `js,go,py,rb`;
  `CACHE_VERSION` 80.


- **PERM001 ported to C# (fixes #839)** — a `FileSystemAccessRule`
  granting `Everyone` / `World` / `BUILTIN\Users` (or
  `WellKnownSidType.WorldSid` / `BuiltinUsersSid`)
  `FileSystemRights.FullControl` (or `Modify` / `Write`) with
  `AccessControlType.Allow` now fires PERM001 (medium, CWE-732): the
  ACL equivalent of chmod 0777. A named service account, Read-only
  access, a Deny rule, and a sink named only in a comment or a
  string stay silent. C# fixtures extended and covered by selftest;
  `scan --rules` lists PERM001 with `js,py,go,php,rb,rs,cs`;
  `CACHE_VERSION` 78.

- **XPATH001 ported to Rust (fixes #837)** — sxd-xpath
  `evaluate_xpath(doc, expr)` and `Factory` builds
  (`Factory::build` / `Factory::new().build` / `.build` on a
  `Factory::new()` variable) now fire XPATH001 (high, CWE-643) when
  the XPath expression is built from user input — a tainted
  variable, a `format!` that interpolates (including over a
  variable template), a `+` concatenation, or a variable built
  that way (including `push_str` / `+=` / `write!` builds) before
  the sink. The file must use sxd-xpath / sxd-document first,
  mirroring the Python branch's lxml gate. A literal expression, a
  literal-only concatenation, a placeholder-free `format!`, a
  match-allowlisted expression and one reassigned to a constant
  stay silent. Rust fixtures extended and covered by selftest;
  `scan --rules` lists XPATH001 with `js,py,php,rb,cs,rs`;
  `CACHE_VERSION` 77.

- **TLS002 ported to Rust (fixes #841)** — openssl
  `set_min_proto_version(Some(SslVersion::TLS1_0 | TLS1_1))` and
  `set_max_proto_version(...)` with the same versions now fire TLS002
  (medium, CWE-327), including a fully-qualified
  `openssl::ssl::SslVersion::...` path. TLS 1.2/1.3 pins and a bare
  version mention outside a setter stay silent; rustls cannot
  negotiate TLS 1.0/1.1 at all, so there is no rustls pattern to add.
  `--fix-dry` suggests the TLS 1.2 pin. Rust fixtures extended and
  covered by selftest; `scan --rules` lists TLS002 with
  `js,py,go,php,rb,cs,rs`; `CACHE_VERSION` 75.

- **SES001: PHP session fixation via session_id() with user-controlled input (fixes #720)** — `session_id($_GET['PHPSESSID'])`, a tainted variable, or a concatenated superglobal now fires SES001 (medium, CWE-384). A literal argument, the bare `session_id()` getter, and `session_regenerate_id(true)` stay silent, as do method/static calls and sinks named only in a comment or a string. PHP fixtures extended and covered by selftest; `scan --rules` lists SES001 with `php`; `CACHE_VERSION` 79.

- **XSS005 ported to Python (fixes #849)** — `Markup(tainted)` /
  `markupsafe.Markup(...)` / `jinja2.Markup(...)` / `flask.Markup(...)`
  now fire XSS005 (high, CWE-79) when the argument is dynamic
  (tainted, concatenated, an f-string, or otherwise built at runtime),
  as does a `Markup(...)` literal formatted with dynamic data
  (`Markup("<b>{}</b>").format(user_input)`). A literal string marked
  safe, a value escaped first (`escape(...)`), and a sink named only
  in a comment stay silent. Python fixtures extended and covered by
  selftest; `scan --rules` lists XSS005 with `js,go,py`;
  `CACHE_VERSION` 74.

- **ZIP001 ported to C# (fixes #474)** — `ZipFile.ExtractToDirectory(...)` now fires ZIP001 (high, CWE-22) once per bulk extraction, and `ZipArchiveEntry.ExtractToFile(...)` fires when its target path is built from the entry name — `entry.FullName` directly, through a variable, via interpolation, from a `ZipArchiveEntry` parameter, or via `GetEntry` / `Entries.First` / index. A file that resolves each entry with `Path.GetFullPath` and checks `StartsWith(destDir)`, an entry-name `Contains("..")` rejection, `entry.Name` alone, and a fixed destination stay silent. C# fixtures extended and covered by selftest; `scan --rules` lists ZIP001 with `js,py,php,go,rb,cs`; `CACHE_VERSION` 68.

- **CRLF001 ported to C# (fixes #777)** — `Response.Headers.Add` / `Append` (including via `HttpContext.Response`) and the `Response.Headers["X-..."] = value` indexer form now fire CRLF001 (medium, CWE-113) when the value is tainted, built by concatenation/interpolation, or a direct request value. A fixed literal value stays silent. C# fixtures extended and covered by selftest; `scan --rules` lists CRLF001 with `js,py,php,rb,cs`.

- **LDAP001 ported to Rust (fixes #707)** — `ldap3` / `LdapConn` `.search(` / `.search_ext(` calls whose filter argument is user input now fire LDAP001 (high, CWE-90), including multi-line calls and filters held in a variable resolved via the `let` binding. A static filter string, a variable holding a literal, and a sink named only in a comment or a string stay silent. Rust fixtures extended and covered by selftest; `scan --rules` lists LDAP001 with `js,py,php,rb,cs,rs`.

- **CMP001 ported to Ruby (fixes #286)** — secret `==` comparisons in Ruby (`token == params[:token]`) now fire CMP001 (medium, CWE-208); the guidance points to `ActiveSupport::SecurityUtils.secure_compare` / `Rack::Utils.secure_compare`. `secure_compare` and a non-secret `==` stay silent. Ruby fixtures extended and covered by selftest; `scan --rules` lists CMP001 with `js,py,go,php,rb`.

- **SEC007 ported to Ruby (fixes #719)** — `Net::HTTP.*`, `URI.open`,
  `HTTParty.*`, `RestClient.*` and `Faraday.*` calls now fire SEC007
  (medium, CWE-598) when the URL carries a credential query parameter
  (`?api_key=` / `?token=` / `?password=` ...), including a URL built in
  a variable behind `URI(...)`. A credential in an Authorization header,
  a non-sensitive query parameter and a POST-body credential stay
  silent. Ruby fixtures extended and covered by selftest;
  `scan --rules` lists SEC007 with `py,js,rb`; `CACHE_VERSION` 73.

- **DESER004 covers every unsafe .NET deserializer (fixes #505)** —
  `LosFormatter` / `SoapFormatter` `.Deserialize(...)` and
  `NetDataContractSerializer.ReadObject(...)` now fire DESER004
  (high, CWE-502) alongside `BinaryFormatter`, with the finding
  naming the deserializer used; a constant payload stays silent and
  dynamic data of unknown origin is medium. `Request.InputStream`
  and the classic ASP.NET `Request["..."]` indexer count as C#
  taint sources so those shapes report high. C# fixtures extended
  and covered by selftest; `CACHE_VERSION` 84.

- **DISP001 ported to Go (fixes #716)** — reflect `MethodByName(...)`
  now fires DISP001 (high, CWE-470) when the method name is user input:
  a tainted variable, a direct request source
  (`v.MethodByName(r.FormValue("op"))`), a concatenation, or an
  `fmt.Sprintf` build. `MethodByName` turns a string into a method
  call, so a user-controlled name hands the attacker every exported
  method on the value. A literal name stays silent, as does a name
  checked against an allowlist before the sink — a map / comma-ok /
  `slices.Contains` exit guard, an enclosing positive guard, a
  `switch` with an exiting default or a literal case around the sink,
  or a name read from a `map[string]string` literal with only literal
  values. A sink inside the rejection branch, a guard after the sink,
  a reassignment after the guard (including one on the sink's own
  line), an exit guard nested in another conditional, a literal
  switch case reached by `fallthrough`, an `||`-weakened comma-ok
  guard, and an allowlist built from request input still fire; the
  guard scans are bounded to the enclosing function so crafted
  guard-heavy files cannot stall the scan. Go fixtures extended
  and covered by selftest; `scan --rules` lists DISP001 with
  `rb,php,py,go`; `CACHE_VERSION` 69.

- **CSRF001 ported to Rust (fixes #773)** — a served axum / actix-web app that registers state-changing handlers now fires CSRF001 (medium, CWE-352) once, at the first registration: axum `.route(path, post(h))` / `put` / `patch` / `delete`, a `get(h).post(h)` method-router chain, a bare-handler route, a multi-line `.route(` call, and actix `web::post()` / `web::delete()` routes (including `web::resource(...).route(...)` and `web::route()`). GET-only routes, a file with a token-middleware marker (`CsrfConfig` / any `csrf` crate use) or a `SameSite::Strict` session cookie, a reqwest client `.post()` call, a registration named only in a comment, and a routes file that is never served all stay silent. Rust fixtures extended and covered by selftest; `scan --rules` lists CSRF001 with `js,py,go,php,rs`; `CACHE_VERSION` 70.- **AUTH001 ported to Rust (fixes #775)** — axum `Router::route` / `.route` and actix-web `web::scope` / `web::resource` routes under /admin (or similar) now fire AUTH001 (medium, CWE-306) when no auth middleware covers them: a route on a plain router, a multi-line chain, a nested router mounted under /admin via `.nest`, and an actix scope/resource all fire. The same route stays silent under an auth layer (chained after or before the route, on the method router, on the router variable, or as a trailing router layer), under an actix `.wrap`, and on a public path; a trailing comment naming auth is not middleware. Rust fixtures extended and covered by selftest; `scan --rules` lists AUTH001 with `js,py,go,php,rb,cs,rs`; `CACHE_VERSION` 66.
- **CORS002 ported to Rust (fixes #782)** — `CorsLayer::permissive()`,
  `allow_origin(Any)` / `AllowOrigin::any()` and
  `allow_origin(AllowOrigin::mirror())` now fire CORS002 (high, CWE-942):
  a tower-http layer that reflects any Origin, and credentials combined
  with a wildcard origin (`.allow_credentials(true)` on a layer that
  allows any origin) in the same file. An explicit origin list
  (`allow_origin(["https://app.example.com".parse().unwrap()])`) with
  credentials stays silent. Rust fixtures extended and covered by
  selftest; `scan --rules` lists CORS002 with `js,py,go,php,rb,rs`;
  `CACHE_VERSION` 71.

- **SSH001 ported to C# (fixes #711)** — a `HostKeyReceived` handler on an SSH.NET (`Renci.SshNet`) client that sets `e.CanTrust = true` unconditionally now fires SSH001 (high, CWE-295): accepting any host key removes the only check that the SSH server is the machine you meant to reach. Covered forms are inline lambdas (braced and expression-bodied), `delegate` blocks, and named-method handlers. A handler that compares `e.FingerPrint` against a pinned key before setting `CanTrust`, or sets `CanTrust` from the comparison itself, stays silent, as do handlers named only in a comment or a string. C# fixtures extended and covered by selftest; `scan --rules` lists SSH001 with `js,py,go,php,rb,rs,cs`; `CACHE_VERSION` 77.

- **DBG001 ported to C# (fixes #783)** — `app.UseDeveloperExceptionPage()`
  wired without an environment gate now fires DBG001 (medium, CWE-489):
  the ASP.NET Core developer exception page ships stack traces and
  request details to anyone who triggers an error. A call gated behind
  `if (app.Environment.IsDevelopment())` (braced, brace-less, or the
  else branch of a negated check), or after an early return for
  non-Development environments, stays silent, as do calls named only in
  a comment or a string. C# fixtures extended and covered by selftest;
  `scan --rules` lists DBG001 with `js,py,go,php,rb,cs`;
  `CACHE_VERSION` 63.
- **EVAL001 ported to C# (fixes #700)** — Roslyn `CSharpScript.EvaluateAsync<T>(code)` (including the non-generic form and a bare `EvaluateAsync` via `using static`) and `CSharpScript.Create(code)` now fire EVAL001 (critical, CWE-95) when the code argument is dynamic: a tainted variable, a direct source (`Request.Query[...]`), a `$"..."` interpolation, a concatenation, or a `string.Format(...)` build — a bare variable counts too, like `eval(x)` in the other languages. A constant script string (`EvaluateAsync<int>("1+1")`, `Create("1+1")`, a verbatim `@"..."` literal) stays silent, as does `script.RunAsync()` on a script created from a literal or on an unrelated object; `RunAsync()` fires only on a script created from dynamic code. C# fixtures extended and covered by selftest; `scan --rules` lists EVAL001 with `js,py,go,php,cs`; `CACHE_VERSION` 126.

- **LOG002 ported to C# (fixes #703)** — `ILogger` extension methods (`LogTrace` / `LogDebug` / `LogInformation` / `LogWarning` / `LogError` / `LogCritical` on any receiver) and the static Serilog `Log.Verbose` / `Debug` / `Information` / `Warning` / `Error` / `Fatal` shape now fire LOG002 (medium, CWE-117) when user input is built into the message: `$"User login: {username}"` interpolation (including `$@"..."` / `@$"..."`), `"User login: " + username` concatenation, or a `string.Format(...)` build. A structured template with the value as a parameter (`LogInformation("User login: {Username}", username)`), a bare tainted variable, and a value sanitised with `.Replace("\n", "")` / `.Replace("\r", "")` or URL/HTML encoding stay silent. C# fixtures extended and covered by selftest; `scan --rules` lists LOG002 with `js,py,go,php,rb,cs`; `CACHE_VERSION` 61.

- **CLEAR001 ported to C# (fixes #785)** — `FtpWebRequest.Create(...)`, `(FtpWebRequest)WebRequest.Create("ftp://...")` and `WebRequest.Create("ftp://...")` now fire CLEAR001 (medium, CWE-319): `FtpWebRequest` is .NET's built-in FTP client and sends credentials and data in cleartext. `WebRequest.Create("https://...")` stays silent. C# fixtures extended and covered by selftest; `scan --rules` lists CLEAR001 with `js,py,go,php,rb,cs`; `CACHE_VERSION` 59.
- **SSH001 ported to Rust (fixes #784)** — `sess.handshake(&tcp)` (ssh2 crate `Session::handshake`) with no host-key verification in the same file now fires SSH001 (high, CWE-295): the ssh2 crate performs no host-key verification by default, so the handshake succeeds against any server. A file that verifies the key against known hosts (`session.knownhosts()` + `check` / `check_port`) or compares the `session.host_key()` fingerprint stays silent. Rust fixtures extended and covered by selftest; `scan --rules` lists SSH001 with `js,py,go,php,rb,rs`; `CACHE_VERSION` 60.
- **CMP001 ported to C# (fixes #693)** — `token == expectedToken` and `apiKey.Equals(storedKey)` (including `string.Equals(a, b)` / `String.Equals(a, b, ...)`) now fire CMP001 (medium, CWE-208) when either operand name looks like a secret, matching the existing JS/Python/Go/PHP/Ruby branches. Literal comparisons (`== ""`, `== null`, `.Equals("")`) and `CryptographicOperations.FixedTimeEquals` stay silent. C# fixtures extended and covered by selftest; `scan --rules` lists CMP001 with `js,py,go,php,rb,cs`; `CACHE_VERSION` 77.

- **TLS003 ported to Rust (fixes #702)** — openssl `SslConnectorBuilder::set_verify(SslVerifyMode::NONE)` and a rustls custom verifier whose `verify_server_cert` body is a lone `Ok(...)` now fire TLS003 (high, CWE-295). A builder that verifies with `SslVerifyMode::PEER` (or a default `TlsConnector`), and a verifier that does real work — returning `Err(...)` on failure, a check, or a second statement — stay silent. Rust fixtures extended and covered by selftest; `scan --rules` lists TLS003 with `js,py,php,rb,rs`; `CACHE_VERSION` 53.

- **XXE001 ported to C# (fixes #565)** — `XmlDocument.Load` / `LoadXml` on a document whose `XmlResolver` was never set to `null` (when the loaded XML is not a static literal), `XmlReader.Create` with `DtdProcessing.Parse` (including a settings variable carrying it), and `XDocument.Load` / `Parse` fed such a reader now fire XXE001 (high, CWE-611). Setting `doc.XmlResolver = null` (including an object-initializer assignment), `DtdProcessing.Prohibit` / `Ignore`, and loading a static literal stay silent. C# fixtures extended and covered by selftest; `scan --rules` lists XXE001 with `py,php,cs`; `CACHE_VERSION` 51.

- **XPATH001 ported to C# (fixes #568)** — `SelectSingleNode` / `SelectNodes` on an `XmlDocument` / `XmlNode`, and `Select` / `Evaluate` on an `XPathNavigator` (or a `CreateNavigator()` result), now fire XPATH001 (high, CWE-643) when the XPath expression is built from user input — a tainted variable, concatenation or `$"..."` interpolation. A literal expression stays silent, as do `Select` / `Evaluate` calls whose argument is a lambda (`=>`). C# fixtures extended and covered by selftest; `scan --rules` lists XPATH001 with `js,py,php,rb,cs`; `CACHE_VERSION` 51.

- **TIMEOUT001 ported to C# (fixes #593)** — `new HttpClient(...)` now fires TIMEOUT001 (medium, CWE-400) when no `Timeout = ...` assignment appears anywhere in the file: .NET's `HttpClient` defaults to a 100s timeout, so the rule flags the missing explicit timeout rather than an unbounded wait. Any `.Timeout = ...` assignment in the file stays silent. `HttpClientFactory` clients are out of scope (they need cross-file analysis). C# fixtures extended and covered by selftest; `scan --rules` lists TIMEOUT001 with `py,rb,rs,cs`; `CACHE_VERSION` 51.

- **JWT002 ported to C# (fixes #472)** — `TokenValidationParameters` with `ValidateIssuerSigningKey = false`, `ValidAlgorithms` containing `SecurityAlgorithms.None` / `"none"`, a `SignatureValidator` that builds a `JwtSecurityToken` without validation, or a `SymmetricSecurityKey` built from a weak literal (`"secret"`, `"changeme"`, `"password"`, `"123456"`, `"key"`) now fire JWT002 (high, CWE-347). `ValidateIssuerSigningKey = true` with a real key and `ValidAlgorithms` pinned to e.g. `SecurityAlgorithms.HmacSha256` stay silent. C# fixtures extended and covered by selftest; `scan --rules` lists JWT002 with `js,py,php,go,rb,rs,cs`; `CACHE_VERSION` 51.

- **New rule CMD008: Ruby `open("|…")` pipe command execution (fixes #721)** — `Kernel#open` / bare `open()` with a leading `'|'` argument now fires CMD008 (critical, CWE-78): Ruby runs the string after the pipe as a shell command, with a taint note when the pipe string carries user input (interpolation or concatenation). `File.open` / `URI.open` and a plain filename argument stay silent. Ruby fixtures extended and covered by selftest; `scan --rules` lists CMD008 with `rb`; `CACHE_VERSION` 50.

- **SSTI001 ported to Rust (fixes #706)** — `Tera::one_off(tpl, ...)`, `tera.render_str(tpl, ...)` and `handlebars.render_template(tpl, ...)` (including `Handlebars::render_template`) now fire SSTI001 (high, CWE-1336) when the template argument is user input — a tainted variable, a direct `env::args()` use, a `format!` build, a `+` concatenation, or a variable built that way before the sink (including an `.as_str()` view). A literal template, a `format!` with no `{}` placeholder, and `render("name", ...)` (a fixed template name) stay silent, as do sinks named only in a comment or a string. Rust fixtures extended and covered by selftest; `scan --rules` lists SSTI001 with `js,py,go,php,rb,rs`; `CACHE_VERSION` 55.
- **CRY004 ported to Rust (fixes #698)** — fixed bytes passed as the
  IV argument to `cbc::Encryptor` / `Decryptor` construction now fire
  CRY004 (medium, CWE-329): `GenericArray::from_slice(b"...")`,
  `b"...".into()`, `[0u8; 16]` repeats and `[1u8, 2u8, ...]` element
  lists in `::new` / `::new_from_slices` (including `cbc::`-qualified
  and turbofish forms). A variable IV, an `OsRng` / `rand` IV, a
  short (< 8 byte) literal, a byte-string key in the first argument
  and a literal in a trailing comment stay silent. Rust fixtures
  extended and covered by selftest; `scan --rules` lists CRY004 with
  `js,py,go,php,rb,cs,rs`; `CACHE_VERSION` 57.

- **CRY004 ported to C# (fixes #697)** — fixed bytes assigned to a
  symmetric cipher's IV now fire CRY004 (medium, CWE-329):
  `aes.IV = Encoding.UTF8.GetBytes("...")` (including verbatim
  strings), `Convert.FromBase64String("...")` /
  `Convert.FromHexString("...")`, `new byte[16] { 1, 2, ... }` and
  C# 12 collection-expression literals, including object-initializer
  `IV =` assignments. `aes.GenerateIV()`,
  `RandomNumberGenerator.GetBytes(16)`, IV bytes built from a
  variable or an interpolated string, and `==` comparisons stay
  silent; an all-zero array remains CRY005's case. C# fixtures
  extended and covered by selftest; `scan --rules` lists CRY004 with
  `js,py,go,php,rb,cs`; `CACHE_VERSION` 54.

- **TLS002 ported to C# (fixes #701)** — `ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls / Tls11`, `SslClientAuthenticationOptions.EnabledSslProtocols = SslProtocols.Tls / Tls10 / Tls11` and `HttpClientHandler.SslProtocols = SslProtocols.Tls10 / Tls11` now fire TLS002 (medium, CWE-327). `SecurityProtocolType.Tls12` and `SslProtocols.Tls12 | SslProtocols.Tls13` stay silent, and `--fix-dry` suggests the TLS 1.2 pin. C# fixtures extended and covered by selftest; `scan --rules` lists TLS002 with `js,py,go,php,rb,cs`; `CACHE_VERSION` 53.

- **MASS001 ported to Go (fixes #714)** — gin `ShouldBindJSON` / `Bind` / `ShouldBind` and `json.NewDecoder(r.Body).Decode` / `json.Unmarshal` of the request body straight into a struct now fire MASS001 (high, CWE-915), as does a decoder held in a variable (`dec := json.NewDecoder(r.Body); dec.Decode(&user)`) and a bind split across lines. Binding into a dedicated DTO/request struct — by variable or declared-type name (`CreateUserRequest`, `...Input`, `...Form`, `...Payload`, `...DTO`) — stays silent, as do a non-pointer target, a decoder fed a non-body source, `Unmarshal` of bytes that are not request-body bytes, and a sink named only in a comment or a string. Go fixtures extended and covered by selftest; `scan --rules` lists MASS001 with `rb,py,go`; `CACHE_VERSION` 56.

- **BIND001 ported to C# (fixes #695)** — Kestrel / socket binds to all interfaces now fire BIND001 (medium, CWE-200): `UseUrls("http://0.0.0.0:5000")` and `Urls.Add("http://0.0.0.0:5000")` (including the `http://*:5000` wildcard), `ConfigureKestrel(o => o.ListenAnyIP(5000))` / `Listen(IPAddress.Any, ...)`, and `new TcpListener(IPAddress.Any, port)` / `new IPEndPoint(IPAddress.Any, port)`. `127.0.0.1`, `IPAddress.Loopback` and `ListenLocalhost` stay silent. C# fixtures extended and covered by selftest; `scan --rules` lists BIND001 with `js,py,go,php,rb,rs,cs`; `CACHE_VERSION` 50.

- **CRY007 ported to Rust (fixes #699)** — `bcrypt::hash(pw, <n>)` and `bcrypt::hash_with_result(pw, <n>)` with a numeric cost below 10 now fire CRY007 (high at cost <= 4, medium at 5-9, CWE-916), matching the existing C#/Go branches. `bcrypt::hash(pw, 12)`, `bcrypt::DEFAULT_COST`, a variable cost and the boundary cost of 10 stay silent. Rust fixtures extended and covered by selftest; `scan --rules` lists CRY007 with `js,py,cs,php,go,rs`; `CACHE_VERSION` 51.

- **LOG001 ported to C# (fixes #590)** — `ILogger` extension methods
  (`LogTrace` / `LogDebug` / `LogInformation` / `LogWarning` /
  `LogError` / `LogCritical` on any receiver) and the static Serilog
  `Log.Verbose` / `Debug` / `Information` / `Warning` / `Error` /
  `Fatal` shape now fire LOG001 (medium, CWE-532) when the logged
  value names a password/token/secret, reusing the existing
  sensitive-name set. Logging a user name or an elapsed time stays
  clean. C# fixtures extended and covered by selftest; the skill
  REFERENCE.md language list updated to match;
  `scan --rules` lists LOG001 with `cs`; `CACHE_VERSION` 52.

- **TIMEOUT001 ported to Rust (fixes #692)** — `reqwest::get / post / put / delete / head / patch` free-function calls, `.get / .post / ...` calls on a variable bound from `Client::new()` or from a `Client::builder()` chain, and inline `Client::new().<verb>(...)` chains now fire TIMEOUT001 (medium, CWE-400) when no timeout is configured anywhere: a `Client::builder()` chain with no `.timeout(...)` is flagged at the builder line itself, and a request call is flagged unless the builder that produced the client or the request chain carries a `.timeout(...)`. A builder with `.timeout(Duration::from_secs(10))` (and requests on the client it builds) and a per-request `.timeout(...)` (single- or multi-line chains) stay silent, as do calls named only in a comment or a string and `.get(...)` on a receiver that is not a reqwest client. Rust fixtures extended and covered by selftest; `scan --rules` lists TIMEOUT001 with `py, rb, rs`; `CACHE_VERSION` 49.

- **SSRF001 ported to C# and Rust (fixes #476)** — `HttpClient.GetAsync / PostAsync / PutAsync / DeleteAsync / SendAsync / GetStringAsync / GetStreamAsync` on a variable the file constructs with `new HttpClient(...)` (or a `new HttpClient().<verb>(...)` chain) and `reqwest::get / post / put / delete / head / patch` plus `Client::new().<verb>(...)` chains (inline or via a variable bound from `Client::new()`) now fire SSRF001 (high, CWE-918) when the URL carries user input — a tainted variable, a direct `Request.Query[...]` / `env::args()` use, concatenation, or `$"..."` / `format!` interpolation. A fixed literal URL stays silent, as does a `GetAsync` / `.get(...)` call on a receiver that is not a proven HttpClient / reqwest client, and a sink named only in a comment. C# and Rust fixtures extended and covered by selftest; `scan --rules` lists SSRF001 with `js,py,go,php,rb,cs,rs`; `CACHE_VERSION` 48.

- **LOG002: log injection via unsanitised user input (fixes #572)** —
  user input concatenated or interpolated into a log message now
  fires LOG002 (medium, CWE-117) with a taint note: `logging.info(
  "Login attempt for user: " + username)`, f-strings, template
  literals, `#{...}` interpolation, %-format, `.format()` and
  `Sprintf()` builds, plus messages built before the call (`msg =
  "x" + username; log(msg)`), across js/py/go/php/rb. A %-args call
  (`logging.info("...%s", username)`), a structured `extra={...}`
  field and a bare tainted variable stay silent, as does a value
  sanitised on a nearby line (`.replace("\n", ...)`, `re.sub`,
  allowlist validation) or inline. Fixtures extended and covered by
  selftest; `scan --rules` lists LOG002 with `js,py,go,php,rb`;
  `CACHE_VERSION` 45.
- **DISP001 ported to Python (fixes #359)** — `getattr(obj, name)` /
  `setattr(obj, name, value)` now fire DISP001 (high, CWE-470) when the
  attribute name is user-controlled — a tainted variable, a direct
  `request.args` / `request.form` / `input()` use, or a name built from
  user input with an f-string, `%` formatting, `.format()` or
  concatenation — as do `obj.__getattribute__(name)`,
  `obj.__setattr__(name, value)` and `operator.attrgetter(name)`.
  Literal attribute names (`getattr(obj, "name")`) stay silent, as do
  names built only from constants and sinks named only in a comment or
  a string literal. Python fixtures extended and covered by selftest;
  `scan --rules` lists DISP001 with `rb,php,py`; `CACHE_VERSION` 65.
- **AUTH001 ported to Ruby (fixes #355)** — a Rails admin controller
  (`Admin::UsersController`, or a controller nested in `module Admin`)
  with no authentication now fires AUTH001 (medium, CWE-306) once per
  public action: no `before_action :authenticate_user!` (or
  `:require_login` / `:authenticate_admin!`),
  `http_basic_authenticate_with`, or
  `authenticate_or_request_with_http_token` anywhere in the class body.
  `skip_before_action :authenticate_user!` does not count as
  authentication, and actions after a bare `private`/`protected` line
  (plus `initialize` and class methods) stay silent, as do
  non-sensitive controllers, controllers whose auth is named only in a
  comment, and nested-class actions (checked against their own class).
  Ruby fixtures extended and covered by selftest; `scan --rules` lists
  AUTH001 with `rb`; `CACHE_VERSION` 44.

- **MASS001 ported to Python (fixes #364)** — `Model(**request.form)` /
  `Model(**request.form.to_dict())`, `Model.objects.create(**request.POST)`
  and `model.update(request.json)` now fire MASS001 (high, CWE-915),
  as does a `**`-spread of a tainted variable holding raw request data
  (`data = request.data; Member(**data)`). Explicit-field construction
  (`User(name=request.form["name"])`), validated forms (`form.save()`),
  literal mappings (`**{"name": ...}`) and `.update({...})` with
  explicit keys stay silent, as does the pattern named only in a comment
  or a string literal. Python fixtures extended and covered by selftest;
  `scan --rules` lists MASS001 with `rb,py`; `CACHE_VERSION` 37.

- **HDR001 ported to Rust (fixes #598)** — an axum (`axum::serve`,
  `axum::Server`, `axum_server`) or actix-web (`HttpServer::new`)
  server with no security-header protection anywhere in the file now
  fires HDR001 (medium) once, at the server setup line.
  `SetResponseHeader(Layer)`, actix `DefaultHeaders`, or a baseline
  header name or constant silences it, as do routes-only files and
  servers inside `#[cfg(test)]` modules. Rust fixtures extended and
  covered by selftest; `scan --rules` lists HDR001 with `rs`;
  `CACHE_VERSION` 35.

- **CSRF002: new rule for Rails CSRF protection disabled (fixes #309)** — a controller that opts out of Rails' default forgery protection now fires CSRF002 (medium, CWE-352): `skip_before_action :verify_authenticity_token`, `skip_forgery_protection`, or `protect_from_forgery with: :null_session` in a controller that renders HTML forms. The default `with: :exception` stays clean, as does `:null_session` in an API-only controller that renders only JSON. Ruby fixtures extended and covered by selftest; `scan --rules` lists CSRF002 with `rb`; `CACHE_VERSION` 40.

- **New rule HDR002: security headers set with weak values (fixes #478)** —
  HDR001 is presence-only, so a header that is set but misconfigured
  scanned clean. HDR002 (medium, CWE-693) flags an HSTS `max-age`
  below one year (or missing entirely), a Content-Security-Policy
  containing `'unsafe-inline'` / `'unsafe-eval'`, and an
  X-Frame-Options value other than `DENY` / `SAMEORIGIN`, on the same
  Express/Flask/Go net/http entrypoint gating as HDR001. Strong
  values, a weak value named only in a comment, and a dynamic
  (variable) value stay silent. Fixtures extended and covered by
  selftest; `scan --rules` lists HDR002 with `js, py, go`;
  `CACHE_VERSION` 46.

- **CSRF001 ported to PHP (fixes #165)** — a `$_POST` handler (or a
  `REQUEST_METHOD === "POST"` check) with no CSRF token check anywhere
  in the file now fires CSRF001 (medium), mirroring the Flask branch.
  Files guarded by `csrf_token`, `hash_equals` with a session token,
  `VerifyCsrfToken` or Laravel `@csrf` stay silent. `scan --rules`
  now lists CSRF001 with `php`; `CACHE_VERSION` 30.
- **LDAP001 ported to C# (fixes #569)** — `DirectorySearcher.Filter`
  built from user input — a tainted variable, `$"..."` interpolation,
  concatenation, or `String.Format` — now fires LDAP001 (high,
  CWE-90), as does the filter argument of
  `new SearchRequest(dn, filter, ...)` from
  `System.DirectoryServices.Protocols`. A static filter stays silent,
  as does a `.Filter =` assignment in a file with no DirectoryServices
  usage and a sink named only in a comment or a string. The fix text
  spells out the RFC 4515 escapes (`* ( ) \ NUL` → `\2a \28 \29 \5c
  \00`); .NET ships no built-in LDAP filter escaper. C# fixtures
  extended and covered by selftest; `scan --rules` lists LDAP001
  with `cs`; `CACHE_VERSION` 33.
- **DBG001 ported to Ruby (fixes #295)** — Rails'
  `config.consider_all_requests_local = true` and debugger entry
  points (`binding.pry`, `binding.irb`, `byebug`, `debugger`) left
  in shipped code now fire DBG001 (medium, CWE-489). A `false` or
  env-gated setting (`Rails.env.development?`, `ENV[...]`, a trailing
  if/unless modifier), the development/test environment configs,
  debugger calls in test/spec files, and commented-out or quoted
  debugger calls stay silent. Ruby fixtures extended and covered by
  selftest; `scan --rules` lists DBG001 with `rb`;
  `CACHE_VERSION` 43.

- **HDR001 ported to C# (fixes #467)** — a minimal-API ASP.NET Core
  app (`WebApplication.CreateBuilder` / `Create` / `new
  WebApplicationBuilder` plus `app.Run` / `RunAsync`) with no
  security-header protection anywhere now fires HDR001 (medium) once,
  at the builder line. `app.UseHsts()`, NWebsec's `UseSecurityHeaders`,
  or middleware setting a baseline header (CSP / X-Frame-Options /
  X-Content-Type-Options / HSTS) silences it, as does a file that only
  defines controllers or never starts the app. C# fixtures extended
  and covered by selftest; `scan --rules` lists HDR001 with `cs`;
  `CACHE_VERSION` 23.

- **EXC001 ported to Go (fixes #361)** — an empty `if err != nil {}`
  block (or one holding only comments) now fires EXC001 (medium,
  CWE-703), mirroring the Python/JS/PHP empty-catch behaviour. Named
  error variables (`err2`, `readErr`, ...) and the init-statement
  form (`if err := f(); err != nil {}`) count too. A block that logs,
  returns or otherwise handles the error stays silent, as does the
  pattern named only in a comment or a string literal and an empty
  check on a non-error variable. Go fixtures extended and covered by
  selftest; `scan --rules` lists EXC001 with `go`;
  `CACHE_VERSION` 25.

- **UPL001 ported to Ruby (fixes #296)** — `params[:file]` (or
  another file-ish key) saved with `File.binwrite` / `File.open`
  in write mode / `File.write` / `IO.write` / `FileUtils.cp|mv`,
  or attached via ActiveStorage `attach()`, now fires UPL001
  (high) when no type validation appears anywhere in the file.
  A `content_type` check, `Marcel::MimeType` sniffing or an
  extension allowlist stays silent, as do read-mode opens and
  non-upload params. Ruby fixtures extended and covered by
  selftest; `scan --rules` lists UPL001 with `rb`;
  `CACHE_VERSION` 24.

- **CORS002 ported to Ruby (fixes #283)** — `headers['Access-Control-Allow-Origin']`
  set from `request.headers['Origin']` (or `env['HTTP_ORIGIN']`) now
  fires CORS002 (high) for a reflected Origin, and a rack-cors block
  with `origins '*'` combined with `credentials: true` fires CORS002
  for credentials with a wildcard origin. An explicit origin (or an
  explicit origin list with credentials) stays silent. Ruby fixtures
  extended and covered by selftest; `scan --rules` lists CORS002
  with `rb`; `CACHE_VERSION` 34.

- **CRY007 (fixes #484)** — flags an explicitly low bcrypt/argon2
  cost factor: `bcrypt.gensalt(rounds=N)` / `bcrypt.hash(pw, N)` /
  `BCrypt.HashPassword(pw, N)` with N < 10 (high at N <= 4, medium
  at 5-9), and `argon2.PasswordHasher` with `time_cost` < 2 or
  `memory_cost` < 19456 (medium). The message names the cost found.
  The library default (no explicit cost), the recommended cost
  (rounds 12) and a non-numeric cost stay silent. Python, JS and C#
  fixtures extended and covered by selftest; `scan --rules` lists
  CRY007 with `js,py,cs`.
- **SEC007 — credential in a URL query string (fixes #571)** — a new
  rule (medium, CWE-598) for an API key / token / password sent as a
  `?name=` / `&name=` query parameter to an outbound HTTP call
  (`requests.*` / `httpx.*` / `urllib.request.urlopen`, `fetch` /
  `axios.*` / `https.get|request`): it fires on the literal shape
  (`?api_key=` in the URL passed to the call), the taint shape (a
  tainted value concatenated into the query string) and the variable
  shape (the URL built in a variable, then passed to the call). The
  same credential in an `Authorization` header, a non-sensitive query
  parameter (`?page=2`) or a POST body stays silent. Python and JS
  fixtures extended and covered by selftest; `scan --rules` lists
  SEC007 with `py,js`.
- **CRLF002 — PHP mail() header injection (fixes #486)** — a new
  rule (high, CWE-113) for PHP's `mail()`, whose 4th argument
  (`$additional_headers`) is written verbatim into the SMTP message
  headers: it fires when the headers argument is built from user
  input — a tainted variable, a direct superglobal, concatenation
  with a variable, or `"$var"` interpolation — and when a CR/LF
  escape is concatenated into `$to`/`$subject` from user input. A
  fixed literal headers string stays silent, as do calls with fewer
  than four arguments and no CR/LF in `$to`/`$subject`. New
  `mail_php.php` fixture covered by selftest; `scan --rules` lists
  CRLF002 with `php`; `CACHE_VERSION` 27.
- **CRY004 ported to Ruby (fixes #289)** — a fixed string assigned
  to `OpenSSL::Cipher#iv=` (`cipher.iv = "0123456789abcdef"`,
  single-quoted, or `%q{...}`) now fires CRY004 (medium,
  CWE-329; CWE-323 next to a GCM cipher name), mirroring the
  js/py/go/php branches. The setter form is required — a bare
  `iv =` local stays silent — and an interpolated
  `"#{...}"` string, a short string, and a random IV from
  `SecureRandom.random_bytes` / `OpenSSL::Random.random_bytes`
  stay clean. Ruby fixtures extended and covered by selftest;
  `scan --rules` lists CRY004 with `rb`; `CACHE_VERSION` 41.

- **REDOS002 ported to Ruby (fixes #294)** — `Regexp.new` /
  `Regexp.compile` now fire REDOS002 (high) when the pattern is
  built from user input — a tainted variable, a request parameter
  used directly, concatenation, or `#{...}` interpolation. A fixed
  literal pattern stays clean, as does input wrapped in
  `Regexp.escape()` (the Ruby analogue of `re.escape()`). Ruby
  fixtures extended and covered by selftest; `scan --rules` lists
  REDOS002 with `rb`; `CACHE_VERSION` 22.
- **PATH001 extended to Flask file serving (fixes #487)** — Flask's
  `send_file(path)` and `send_from_directory(directory, filename)`
  now fire PATH001 (high) when the served path comes from user
  input, the same way `open()` already does. Only the second
  argument of `send_from_directory` is checked — the first is the
  trusted base directory and a tainted directory with a fixed
  filename stays silent. The sinks only count in a file that imports
  Flask (`import flask` / `from flask import ... send_file`), so an
  unrelated local helper of the same name stays silent, and a fixed
  literal path stays silent. `..` combined with user input in either
  sink fires PATH002 instead. Flask fixtures added and covered by
  selftest; `CACHE_VERSION` 22.

- **SEC003/SEC004/SEC005 fixtures for C# (fixes #499)** — `cs_vuln.cs`
  now has a private-key line (`-----BEGIN PRIVATE KEY-----`), an AWS
  access key ID (`AKIAIOSFODNN7EXAMPLE`) and a high-entropy token
  (`apiToken`, 32 chars), so the three rules fire on C# for the first
  time; `EXPECTED` entries added and the three pairs moved from
  `EXEMPT_MATRIX` to `PINNED_MATRIX`.
- **SSTI001 ported to Ruby (fixes #207)** — `ERB.new(...)` /
  `ERB.new(...).result` and `render inline: ...` (paren or command
  style) now fire when the template argument is tainted or
  dynamically built from user input. A literal template that merely
  interpolates a value stays clean, as do other `render` forms
  (`:show`, `"name"`, `json:`, `plain:`), commented-out sinks, and
  sinks named only inside a string literal. Ruby fixtures (`.rb`
  and `.erb`) extended and covered by selftest.

- **Scan `<script>` blocks of .vue / .svelte components (fixes #146)** — Vue and Svelte single-file components are now recognised as JavaScript and only their `<script>` blocks (plain, `setup`, `lang="ts"`) are scanned, with template markup and styles blanked so reported line numbers and snippets point at the real lines in the component file. A component with `eval(location.search)` in its script block now fires EVAL001; the same text in `<template>` markup stays silent. Fixtures for both extensions added and covered by selftest.

- **JWT001 ported to C# (fixes #470)** — `new JwtSecurityToken(token)`
  and `JwtSecurityTokenHandler.ReadJwtToken()` / `.ReadToken()` now fire
  JWT001 (high, CWE-347), as does a `TokenValidationParameters` with
  `ValidateIssuerSigningKey = false`; a real `ValidateToken()` call with
  verification enabled stays silent, as do comment-only and string-only
  mentions. C# fixtures extended and covered by selftest;
  `CACHE_VERSION` 47.
- **TIMEOUT001 ported to JavaScript (fixes #302)** — `fetch()` and
  `axios.<verb>()` / `axios()` calls with no timeout signal now fire
  TIMEOUT001 (medium, CWE-400), mirroring the Python `requests`
  branch. A `signal:` (`AbortSignal.timeout(...)` or an
  `AbortController`'s signal) on fetch, or `timeout:` / `signal:` in
  the axios config, stays silent. A call spanning multiple lines
  fires on its opening line, exactly like the Python branch. JS
  fixtures extended and covered by selftest; `scan --rules` lists
  TIMEOUT001 with `py, rb, js, rs, cs`; `CACHE_VERSION` 64.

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
- **AUTH001 ported to PHP (fixes #164)** — Laravel `Route::`
  registrations (`get`/`post`/`put`/`patch`/`delete`/`any`/`view`/
  `resource`/`apiResource`/`match`) and Symfony `#[Route]` attributes
  under a sensitive path (`/admin`, `/dashboard`, `/settings`, …) now
  fire AUTH001 (medium, CWE-306) when no auth covers them. Laravel
  coverage resolves chain middleware (`->middleware('auth')`,
  `'auth:sanctum'`, array forms, multiline chains), `->prefix(...)`
  and enclosing `->group(...)` prefixes and middleware in both the
  fluent and group-array (`['middleware' => 'auth']`) forms; Symfony
  coverage joins class-level `#[Route]` prefixes and honours
  `#[IsGranted]` / `#[Security]` on the method or its class,
  including invokable controllers routed by the class attribute
  alone. Commented-out or quoted route text, non-auth middleware
  (`throttle`), public routes, and plain PHP files with no
  `Route::` / `#[Route]` stay silent. PHP fixtures extended and
  covered by selftest; `scan --rules` lists AUTH001 with `php`;
  `CACHE_VERSION` 23.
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

- **TIMEOUT001 ported to Ruby (fixes #362)** — `HTTParty.<verb>(...)`
  calls with no `timeout:` option now fire TIMEOUT001 (medium, CWE-400):
  HTTParty sets no default timeout, so a stalled server hangs the
  calling thread/worker indefinitely. Calls with an explicit `timeout:`
  (or `:timeout =>`) stay silent, as do commented-out calls, calls named
  inside a string, and `Net::HTTP` (which already defaults to a 60s
  timeout). Multiline calls are judged on their full argument list. Ruby
  fixtures extended and covered by selftest; `scan --rules` lists
  TIMEOUT001 with `py, rb`.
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

- **Taint flows through derived expressions (fixes #222)** — a value
  built from a tainted variable now carries the taint into sink rules
  (Python, JS, Go, PHP): concatenation (`"/data/" + u`, `"/data/" . $u`),
  interpolation (f-strings, template literals, `fmt.Sprintf`),
  method/attribute access on the tainted value (`u.strip()`,
  `args.get("x")`), subscripting (`d["k"]`, `lst[0]`), conditionals
  (`u if True else "safe"`), augmented assignment (`p += u`,
  `$p .= $u`), and destructuring the request object itself
  (`const {query} = req`). A bare call wrapping the value
  (`sanitize(u)`, `escape(u)`, `path.resolve(BASE, f)`) still does not
  propagate — the call may validate — while known-pure constructors
  (`str(u)`, `String(u)`) and string-builders (`"...".format(u)`,
  `fmt.Sprintf`) do. Fixtures extended and covered by selftest; no
  rule or language list changes. `CACHE_VERSION` 40.

### Performance

- **Minified lines packed with sinks scan ~20x faster (fixes #691)**
  — an 860 KB one-line JS file of sink calls on tainted values took
  ~40 s and now takes ~2 s on the same machine, with findings
  byte-identical on the full fixture corpus. Two rescans-per-question
  are now computed once per line: `_in_string` rescanned the line
  from position 0 for every regex match and call site (quadratic in
  line length), so it now answers from the line's string/comment
  spans, computed once and cached (a differential check over ~50K
  positions confirms the spans answer exactly like the old scan);
  and `_suppressed` re-ran the skip-marker regex over the whole line
  for every finding, so the marker is now parsed once per line and
  reused. A benchmark fixture
  `tests/fixtures/js_minified_sinks.js` (regenerate with
  `scripts/gen_minified_fixture.py`) holds the sink-packed line and
  its findings are pinned by `TestIssue691LongLines` in selftest.

- **Interprocedural taint no longer super-linear in function count
  (fixes #393)** — `_interproc_facts` re-collected every function's
  call sites by rescanning the whole file on every fixpoint round,
  and the taint checks compiled a fresh regex per tainted variable /
  per returner helper on every call, so a 400-helper file scanned
  ~11x slower than a plain file of the same length. Call sites,
  method-ness and return expressions are now collected once per
  function before the fixpoint, `_call_sites` skips lines that never
  mention the function name, and `tainted_in_call` / `_returner_desc`
  pre-filter by the identifiers actually present in the text.
  Findings are unchanged; selftest pins that call-site collection
  runs once per function.

- **`_formatted_sites` no longer quadratic on long lines (fixes
  #489)** — the formatted-string assignment patterns shared an
  unanchored `NAME\s*=` prefix, so on a long line that happened to
  contain the pre-filter's gate literals (e.g. a 10 KB comment or
  string literal containing `=` and `f`) the search retried at every
  position inside a run of word characters and `\w*` backtracked to
  the end of the line each time: ~2 s at 10 KB, ~50 s at 50 KB.
  Every pattern now carries the same `(?<!\w)` identifier-start
  guard `ASSIGN_PATTERNS` got for this issue, so a match can only
  start where an identifier starts; the same 50 KB lines now take
  milliseconds and formatted-string detection is unchanged
  (selftest `TestIssue489FormattedSitesLongLine`).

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

- **Python taint now respects function scope (fixes #389)** — an
  assignment to a name inside a function body no longer taints the
  same-named module-level variable: the taint replay shadows each
  function's locals (parameters, assignments, for-targets,
  `with` / `except` / `import ... as` targets) on entry and restores
  the module value on exit, while `global` / `nonlocal` assignments
  still write through to the enclosing scope. The issue's repro
  (`x = "safe"` at module level, `x = sys.argv[1]` inside `f()`,
  `os.system(x)`) drops from a P1 taint finding to the P2
  dynamic-argument fallback with no taint trace; the `global x`
  control, sinks inside the function, `nonlocal` writes, seeded
  parameters and genuine module-level flows are unchanged. Python
  fixtures extended and covered by selftest; `CACHE_VERSION` 122.

- **README: HDR001 PHP branch is not entrypoint-gated (fixes #904)** —
  the HDR001 rule-table row listed PHP in the same parenthetical as
  the entrypoint-gated languages, so a reader could transfer the
  app-entrypoint gate to PHP and read a single-file PHP finding as a
  false positive. The row now mirrors CSRF001's wording
  ("entrypoint files only except PHP") and spells out that PHP fires
  on any request-handling file, with no entrypoint gate.
  Documentation only; no rule behaviour changes, so no
  `CACHE_VERSION` bump.

- **CMD003 stays silent on literal-assigned command variables (fixes #391)** — `exec.Command("sh", "-c", cmd)` fired whenever the last argument was a variable, even when that variable only ever held a string literal (`cmd := "ls"`), while the Python half (`x = "safe"; os.system(x)`) was already silent via the `shlex.quote()` helper (issue #385). The Go rule now resolves a same-file, single-assignment string literal for the trailing variable and treats it as a fixed command; a later reassignment to a source (`cmd = os.Args[1]`) or an augmented assignment (`cmd += os.Args[1]`) still fires, and the Python shell-safe check now treats a later augmented assignment the same way. Py/Go fixtures extended and covered by selftest; `CACHE_VERSION` is 67 in the merged tree so caches written before this fix are rescanned.

- **SEC001/SEC002 miss suffixed secret names (fixes #769)** — a hardcoded secret whose variable name carries a numeric or `_N` suffix (`password2`, `password_2`, `my_password2`, `passwd1`, `pwd2`, `api_key2`, `api_key_2`, `access_token1`, `secret_token2`) was silently missed in every language the rules cover, because the name patterns required the assignment operator immediately after the name. The patterns now allow only a digit / `_digits` suffix before the operator, so a plural list name (`api_keys = [...]`) and a different identifier (`password_hash`, `passwordHash`) stay silent, as do placeholder values. `secret_token` joins the SEC001 name set alongside `secret_key`. Covered by selftest across js, py, go, php, cs, rs, rb, tf, yaml and Dockerfiles; `CACHE_VERSION` 62.

- **Stdin scan review fixes (follow-up to #417)** — the CodeRabbit /
  Sourcery findings that went into main with the merged stdin scan
  are fixed: the piped read is now bounded by `--max-size` (at most
  one byte past the cap is ever read); `--diff` + `scan -` exits 2
  instead of silently dropping every finding; a baseline written
  from a file now matches the same content piped through stdin with
  that file's name; the language is never inferred from a shebang on
  the file at `--stdin-filename`; `--fix-dry` no longer reads that
  file off disk (a FIFO filename blocked forever) and suggests the
  fix in the piped language (a Ruby TLS002 finding now gets
  `"TLSv1_2"`, not the Python `"TLSv1.2"`); an excluded or
  `.loophaltignore`d filename and binary piped input are skipped
  like a file scan; and SARIF reports stdin findings under the
  valid URI `stdin` instead of `<stdin>`. Nine new selftest cases
  cover the fixes, including a language-distinguishing
  `--stdin-lang` precedence test (the old one passed even when the
  flag was ignored).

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

- **`--history` with `--diff` is now rejected (fixes #493)** — history
  findings live under a temp tree the `--diff` changed-line filter can
  never match, so the combination printed "No loophalts found" (exit 0)
  even when the history held findings — a false clean in CI. The two
  flags also compare different line-number spaces (blob versions vs the
  ref's version), so there is no correct combined semantics to implement
  yet. The combination now exits 2 with a clear message. `--history`
  alone and `--diff` alone behave exactly as before. Covered by
  `test_history_rejects_diff` in selftest.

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

- **Top-level `--help` and module docstring now list the full language scope (fixes #786)** — both still said "JS/TS, Python, Go and PHP" even though the scanner also covers Ruby, Rust, C# and Dockerfiles, plus Terraform and Kubernetes manifests. The `--help` description and the module docstring now match the README's scope, and a selftest pins both against the four-language wording.

- **pyproject.toml description now lists C# (fixes #787)** — the package description now reads "Zero-dependency static security scanner for JS/TS, Python, Go, PHP, Ruby, Rust, C#, Terraform, Kubernetes and Dockerfiles - 123 rules, ...", matching `action.yml` and the README, which already listed C#. Rule count 123 unchanged.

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

- **COOKIE001 ported to Ruby** — flags Rails `cookies[...] = ...`
  assignments (plain, `signed` and `encrypted` jars) set without
  HttpOnly / Secure, or with either flag explicitly disabled
  (fixes #209). A cookie with `httponly: true, secure: true,
  same_site: :lax` stays clean.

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
