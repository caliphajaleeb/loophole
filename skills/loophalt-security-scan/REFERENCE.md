# Loophalt — command & rule reference

Companion to `SKILL.md` in this folder. Generated from the scanner
itself (`loophalt scan --rules`); regenerate after any rule change.

## Commands

| Task | Command |
| --- | --- |
| Scan a path | `loophalt scan <path>` |
| Scan only lines changed vs a ref (PR work) | `loophalt scan <path> --diff origin/main` |
| Scan git history (all refs) for removed secrets | `loophalt scan <repo> --history` |
| Machine-readable findings | `loophalt scan <path> --json out.json` |
| SARIF for code-scanning UIs | `loophalt scan <path> --sarif out.sarif` |
| Minimum severity shown | `loophalt scan <path> --severity high` |
| Exit 1 at/above a severity (CI gate) | `loophalt scan <path> --fail-on critical` |
| Record accepted findings | `loophalt scan <path> --write-baseline base.json` |
| Scan against a baseline | `loophalt scan <path> --baseline base.json` |
| Silence one line (with a reason in review) | trailing or preceding-line `loophalt:ignore` comment |
| Explain one rule | `loophalt scan --explain SQLI001 .` |
| List all rules | `loophalt scan --rules .` |

Exit codes: `0` clean at the `--fail-on` threshold, `1` findings at or
above it, `2` usage/environment errors (missing path, bad git ref).

## Rules (90)

| Rule | CWE | Languages |
| --- | --- | --- |
| SEC001 | CWE-798 | js,py,go,php,rb |
| SEC002 | CWE-798 | js,py,go,php,rb |
| SEC003 | CWE-321 | js,py,go,php,rb |
| SEC004 | CWE-798 | js,py,go,php,rb |
| SEC005 | CWE-798 | js,py,go,php,rb |
| SQLI001 | CWE-89 | js |
| SQLI002 | CWE-89 | py |
| SQLI003 | CWE-89 | go |
| SQLI004 | CWE-89 | php |
| SQLI005 | CWE-89 | rb |
| XSS001 | CWE-79 | js |
| XSS002 | CWE-79 | js |
| XSS003 | CWE-79 | js |
| XSS004 | CWE-79 | php |
| CMD001 | CWE-78 | js |
| CMD002 | CWE-78 | py |
| CMD003 | CWE-78 | go |
| CMD004 | CWE-78 | php |
| CMD005 | CWE-78 | rb |
| PATH001 | CWE-22 | js,py,go,php |
| PATH002 | CWE-22 | js,py,go,php |
| PATH003 | CWE-377 | py |
| RAND001 | CWE-338 | js |
| RAND002 | CWE-338 | py |
| RAND003 | CWE-338 | go |
| CRY001 | CWE-916 | js,py,go,php,rb |
| CRY002 | CWE-916 | js,py,go,php,rb |
| CRY003 | CWE-327 | js,py,go,php |
| CRY004 | CWE-329 | js,py,go,php |
| EVAL001 | CWE-95 | js,py,go,php |
| EVAL002 | CWE-95 | js |
| EVAL003 | CWE-473 | php |
| EVAL004 | CWE-95 | rb |
| EVAL009 | CWE-94 | php |
| SSRF001 | CWE-918 | js,py,go,php,rb |
| AUTH001 | CWE-306 | js,py,go |
| CORS001 | CWE-942 | js,py,go,php |
| JWT001 | CWE-347 | js,py,php |
| TLS001 | CWE-295 | js,py,php,rb |
| DBG001 | CWE-489 | js,py,go,php |
| ERR001 | CWE-209 | js,py,go,php,rb |
| PROTO001 | CWE-1321 | js |
| DESER001 | CWE-502 | js,py,php |
| NOSQL001 | CWE-943 | js,py,php,go |
| XXE001 | CWE-611 | py,php |
| XPATH001 | CWE-643 | js,py,php,rb |
| REDIR001 | CWE-601 | js,py,go,php |
| ZIP001 | CWE-22 | js,py,php,go,rb |
| CSRF001 | CWE-352 | js,py,go |
| UPL001 | CWE-434 | js,py,php |
| REDOS001 | CWE-1333 | js,py,go,php |
| REDOS002 | CWE-1333 | js,py,go,php |
| JWT002 | CWE-347 | js,py,php |
| TLS002 | CWE-327 | js,py,go,php |
| CRY005 | CWE-327 | js,py,php,go |
| LOG001 | CWE-532 | js,py,go,php |
| LDAP001 | CWE-90 | js,py,php |
| HDR001 | CWE-693 | js,py,go,php |
| SSTI001 | CWE-1336 | js,py,go,php,rb |
| COOKIE001 | CWE-614 | js,py,php |
| RAND004 | CWE-338 | php |
| RAND005 | CWE-338 | rb |
| TLS003 | CWE-295 | js,py,php,rb |
| TLS004 | CWE-295 | go |
| CORS002 | CWE-942 | js,py,go,php |
| CRLF001 | CWE-113 | js,py,php,rb |
| CMP001 | CWE-208 | js,py,go,php |
| REDIR002 | CWE-601 | js |
| XXE002 | CWE-611 | js |
| XSS005 | CWE-79 | js,go |
| DESER002 | CWE-502 | js,py |
| XSS006 | CWE-79 | py |
| DESER003 | CWE-502 | rb |
| MASS001 | CWE-915 | rb |
| SEC006 | CWE-798 | js,py,go,php,rb |
| PERM001 | CWE-732 | js,py,go,php,rb |
| BIND001 | CWE-200 | js,py,go,php,rb |
| SSH001 | CWE-295 | js,py,go,php,rb |
| TIMEOUT001 | CWE-400 | py |
| DOS001 | CWE-400 | go |
| EXC001 | CWE-703 | py,js,php |
| ASSERT001 | CWE-617 | py |
| CLEAR001 | CWE-319 | js,py,go,php |
| DOCK001 | CWE-250 | docker |
| DOCK002 | CWE-829 | docker |
| DOCK003 | CWE-798 | docker |
| DOCK004 | CWE-829 | docker |
| DOCK005 | CWE-250 | docker |
| XSS007 | CWE-79 | rb |
| LS001 | CWE-922 | js |
| MSG001 | CWE-707 | js |
| PPROF001 | CWE-489 | go |
| EXTRACT001 | CWE-22 | py,js |
| TF001 | CWE-732 | tf |
| TF002 | CWE-200 | tf |
| TF003 | CWE-311 | tf |
| TF004 | CWE-284 | tf |
| KUB001 | CWE-250 | yaml |
| KUB002 | CWE-250 | yaml |
| KUB003 | CWE-200 | yaml |
| KUB004 | CWE-829 | yaml |
