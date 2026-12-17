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

## Rules (183)
| Rule | CWE | Languages |
| --- | --- | --- |
| SEC001 | CWE-798 | js,py,go,php,cs,rs,rb,tf,yaml,docker |
| SEC002 | CWE-798 | js,py,go,php,cs,rs,rb,tf,yaml,docker |
| SEC003 | CWE-321 | js,py,go,php,cs,rs,rb,tf,yaml,docker |
| SEC004 | CWE-798 | js,py,go,php,cs,rs,rb,tf,yaml,docker |
| SEC005 | CWE-798 | js,py,go,php,cs,rs,rb,tf,yaml,docker |
| SQLI001 | CWE-89 | js |
| SQLI002 | CWE-89 | py |
| SQLI003 | CWE-89 | go |
| SQLI004 | CWE-89 | php |
| SQLI005 | CWE-89 | rb |
| SQLI006 | CWE-89 | cs |
| SQLI007 | CWE-89 | rs |
| XSS001 | CWE-79 | js |
| XSS002 | CWE-79 | js |
| XSS003 | CWE-79 | js |
| XSS004 | CWE-79 | php |
| CMD001 | CWE-78 | js |
| CMD002 | CWE-78 | py |
| CMD003 | CWE-78 | go |
| CMD004 | CWE-78 | php |
| CMD005 | CWE-78 | rb |
| CMD006 | CWE-78 | cs |
| CMD007 | CWE-78 | rs |
| CMD008 | CWE-78 | rb |
| PATH001 | CWE-22 | js,py,go,php,rb,rs,cs |
| PATH002 | CWE-22 | js,py,go,php,rs,cs |
| PATH003 | CWE-377 | py,js,php,rs,cs,go |
| RAND001 | CWE-338 | js |
| RAND002 | CWE-338 | py |
| RAND003 | CWE-338 | go |
| CRY001 | CWE-916 | js,py,go,php,rb,cs,rs |
| CRY002 | CWE-916 | js,py,go,php,rb,cs,rs |
| CRY006 | CWE-916 | js,py,go,php,rb,cs,rs |
| CRY007 | CWE-916 | js,py,cs,php,go,rb,rs |
| CRY008 | CWE-327 | js,py,go,php,cs,rb,rs |
| CRY009 | CWE-327 | js,py,go,php,cs,rb,rs |
| CRY010 | CWE-327 | js,py,go,php,cs,rb,rs |
| CRY011 | CWE-327 | js,py,go,php,cs,rb,rs |
| CRY003 | CWE-327 | js,py,go,php,cs,rs,rb |
| CRY004 | CWE-329 | js,py,go,php,rb,cs,rs |
| EVAL001 | CWE-95 | js,py,go,php,cs,rs |
| EVAL002 | CWE-95 | js |
| EVAL003 | CWE-473 | php |
| EVAL004 | CWE-95 | rb |
| EVAL005 | CWE-95 | js |
| EVAL006 | CWE-706 | py |
| EVAL007 | CWE-706 | rb |
| EVAL008 | CWE-706 | js |
| LIB001 | CWE-829 | py,php,js,rb |
| EVAL009 | CWE-94 | php |
| SSRF001 | CWE-918 | js,py,go,php,rb,cs,rs |
| AUTH001 | CWE-306 | js,py,go,php,rb,cs,rs |
| CORS001 | CWE-942 | js,py,go,php,rb,rs,cs |
| JWT001 | CWE-347 | js,py,php,go,rs,cs,rb |
| TLS001 | CWE-295 | js,py,php,rb,rs |
| DBG001 | CWE-489 | js,py,go,php,rb,cs,rs |
| ERR001 | CWE-209 | js,py,go,php,rb,cs,rs |
| PROTO001 | CWE-1321 | js |
| DESER001 | CWE-502 | js,py,php,cs,go |
| NOSQL001 | CWE-943 | js,py,php,go,cs,rs |
| XXE001 | CWE-611 | py,php,rb,cs |
| REDIR001 | CWE-601 | js,py,go,php,rb,cs,rs |
| ZIP001 | CWE-22 | js,py,php,go,rb,cs,rs |
| CSRF001 | CWE-352 | js,py,go,php,rs,cs,rb |
| CSRF002 | CWE-352 | rb,py,go,cs,php,js |
| UPL001 | CWE-434 | js,py,php,go,rb,cs,rs |
| REDOS001 | CWE-1333 | js,py,go,php,rb,rs,cs |
| REDOS002 | CWE-1333 | js,py,go,php,rb,cs,rs |
| REDOS003 | CWE-1333 | cs |
| JWT002 | CWE-347 | js,py,php,go,rb,rs,cs |
| TLS002 | CWE-327 | js,py,go,php,rb,cs,rs |
| CRY005 | CWE-327 | js,py,php,go,cs,rs,rb |
| LOG001 | CWE-532 | js,py,go,php,rb,cs,rs |
| LOG002 | CWE-117 | js,py,go,php,rb,cs,rs |
| LDAP001 | CWE-90 | js,py,php,rb,cs,rs,go |
| HDR001 | CWE-693 | js,py,go,php,cs,rs,rb |
| HDR002 | CWE-693 | js,py,go,php,rb,cs,rs |
| SSTI001 | CWE-1336 | js,py,go,php,rb,rs,cs |
| COOKIE001 | CWE-614 | js,py,php,rb,rs,go,cs |
| RAND004 | CWE-338 | php |
| RAND005 | CWE-338 | rb |
| TLS003 | CWE-295 | js,py,php,rb,rs |
| TLS004 | CWE-295 | go |
| TLS005 | CWE-295 | cs |
| TLS006 | CWE-319 | py,js |
| CORS002 | CWE-942 | js,py,go,php,rb,rs,cs |
| CRLF001 | CWE-113 | js,py,go,php,rb,cs,rs |
| CRLF002 | CWE-113 | php |
| CMP001 | CWE-208 | js,py,go,php,rb,cs,rs |
| REDIR002 | CWE-601 | js |
| XXE002 | CWE-611 | js |
| XSS005 | CWE-79 | js,go,py,rb,cs,php,rs |
| DESER002 | CWE-502 | js,py |
| XSS006 | CWE-79 | py |
| DESER003 | CWE-502 | rb |
| DESER004 | CWE-502 | cs |
| MASS001 | CWE-915 | rb,py,php,go,rs,js,cs |
| DISP001 | CWE-470 | rb,php,py,go,cs,rs,js |
| DESER005 | CWE-502 | rs |
| SEC006 | CWE-798 | js,py,go,php,rb,cs,rs,tf,yaml,docker |
| SEC007 | CWE-598 | py,js,rb,cs,go,php |
| SEC008 | CWE-552 | js |
| PERM001 | CWE-732 | js,py,go,php,rb,rs,cs |
| BIND001 | CWE-200 | js,py,go,php,rb,rs,cs |
| SSH001 | CWE-295 | js,py,go,php,rb,rs,cs |
| TIMEOUT001 | CWE-400 | py,rb,js,rs,cs,go,php |
| DOS001 | CWE-400 | go,py,cs,js,php,rb,rs |
| PLG001 | CWE-829 | go |
| LIB002 | CWE-829 | rs |
| EXC001 | CWE-703 | py,js,php,go,cs |
| ASSERT001 | CWE-617 | py,php,cs,rs,js |
| CLEAR001 | CWE-319 | js,py,go,php,rb,cs,rs |
| DOCK001 | CWE-250 | docker |
| DOCK002 | CWE-829 | docker |
| DOCK003 | CWE-798 | docker |
| DOCK004 | CWE-829 | docker |
| DOCK005 | CWE-250 | docker |
| DOCK013 | CWE-200 | docker |
| TMO001 | CWE-400 | go,js,py,rs,cs,rb |
| DOCK006 | CWE-295 | docker |
| DOCK007 | CWE-732 | docker |
| DOCK008 | CWE-295 | docker |
| DOCK011 | CWE-319 | docker |
| XSS007 | CWE-79 | rb |
| XSS008 | CWE-79 | cs |
| LS001 | CWE-922 | js |
| MSG001 | CWE-707 | js |
| WS002 | CWE-1385 | js |
| PPROF001 | CWE-489 | go |
| EXTRACT001 | CWE-22 | py,js |
| TF001 | CWE-732 | tf |
| TF002 | CWE-200 | tf |
| TF014 | CWE-200 | tf |
| TF003 | CWE-311 | tf |
| TF004 | CWE-284 | tf |
| TF015 | CWE-284 | tf |
| TF007 | CWE-306 | tf |
| TF009 | CWE-918 | tf |
| TF012 | CWE-200 | tf |
| TF011 | CWE-284 | tf |
| TF016 | CWE-311 | tf |
| TF020 | CWE-200 | tf |
| TF021 | CWE-319 | tf |
| TF022 | CWE-200 | tf |
| TF024 | CWE-200 | tf |
| TF029 | CWE-319 | tf |
| TF005 | CWE-200 | tf |
| TF006 | CWE-200 | tf |
| TF010 | CWE-320 | tf |
| TF013 | CWE-778 | tf |
| TF019 | CWE-732 | tf |
| TF017 | CWE-311 | tf |
| TF018 | CWE-200 | tf |
| TF023 | CWE-311 | tf |
| TF008 | CWE-311 | tf |
| KUB001 | CWE-250 | yaml |
| KUB002 | CWE-250 | yaml |
| KUB003 | CWE-200 | yaml |
| KUB004 | CWE-829 | yaml |
| KUB005 | CWE-250 | yaml |
| KUB010 | CWE-250 | yaml |
| KUB007 | CWE-693 | yaml |
| KUB006 | CWE-250 | yaml |
| KUB016 | CWE-250 | yaml |
| KUB018 | CWE-250 | yaml |
| KUB019 | CWE-250 | yaml |
| KUB020 | CWE-250 | yaml |
| XPATH001 | CWE-643 | js,py,php,rb,cs,rs,go |
| SES001 | CWE-384 | php,py,rb,rs,js,go,cs |
| GQL001 | CWE-943 | js,py |
| KUB009 | CWE-522 | yaml |
| KUB011 | CWE-200 | yaml |
| KUB012 | CWE-693 | yaml |
| KUB015 | CWE-250 | yaml |
| KUB013 | CWE-200 | yaml |
| KUB014 | CWE-693 | yaml |
| WS001 | CWE-346 | go,rb |
| GHA001 | CWE-829 | yaml |
| GHA002 | CWE-78 | yaml |
| KUB017 | CWE-693 | yaml |
| GQL002 | CWE-200 | py |
| KUB008 | CWE-200 | yaml |
| PROXY002 | CWE-345 | py |

