#!/usr/bin/env python3
"""Loophalt self-test: vulnerable fixtures must be caught, clean ones pass.

Run:  python3 tests/selftest.py
"""
import hashlib
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import unquote
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCANNER = os.path.join(ROOT, "loophalt.py")
FIX = os.path.join(HERE, "fixtures")


def scan(path, *extra):
    """Run the scanner, return (exit_code, parsed_json_findings)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        cmd = [sys.executable, SCANNER, "scan", path,
               "--json", out, "--no-color"] + list(extra)
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            data = json.load(fh)
        return proc.returncode, data["findings"]
    finally:
        os.unlink(out)


def rule_ids(findings):
    return {f["rule_id"] for f in findings}


def scan_json(path, *extra):
    """Run the scanner, return (exit_code, full parsed JSON report)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        cmd = [sys.executable, SCANNER, "scan", path,
               "--json", out, "--no-color"] + list(extra)
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            data = json.load(fh)
        return proc.returncode, data
    finally:
        os.unlink(out)


def run_scan_full(path, *extra):
    """Run the scanner, return (CompletedProcess, parsed JSON report).

    The JSON report is None when the scanner exits before writing one
    (for example exit code 2 on an unreadable baseline); the process
    result still carries the exit code and stderr.
    """
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", path,
             "--json", out, "--no-color"] + list(extra),
            capture_output=True, text=True, cwd=ROOT)
        try:
            with open(out) as fh:
                return proc, json.load(fh)
        except (OSError, ValueError):
            return proc, None
    finally:
        os.unlink(out)


def scan_sarif(path):
    """Run the scanner with --sarif, return (exit_code, parsed SARIF)."""
    with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", path,
             "--sarif", out, "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            return proc.returncode, json.load(fh)
    finally:
        os.unlink(out)


def scan_gitlab(path):
    """Run the scanner with --gitlab, return (exit_code, parsed report)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", path,
             "--gitlab", out, "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            return proc.returncode, json.load(fh)
    finally:
        os.unlink(out)


def scan_annotations(path, *extra):
    """Run the scanner with --format annotations, return (exit_code, lines)."""
    proc = subprocess.run(
        [sys.executable, SCANNER, "scan", path,
         "--format", "annotations", "--no-color"] + list(extra),
        capture_output=True, text=True, cwd=ROOT)
    return proc.returncode, proc.stdout.splitlines()


def scan_stdin(text, *extra):
    """Run the scanner on piped stdin, return (exit_code, parsed JSON findings)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        cmd = [sys.executable, SCANNER, "scan", "-",
               "--json", out, "--no-color"] + list(extra)
        proc = subprocess.run(cmd, input=text, capture_output=True,
                              text=True, cwd=ROOT)
        with open(out) as fh:
            data = json.load(fh)
        return proc.returncode, data["findings"]
    finally:
        os.unlink(out)


def run_scan_stdin(text, *extra):
    """Run the scanner on piped stdin, return (CompletedProcess, parsed JSON report).

    The JSON report is None when the scanner exits before writing one
    (for example exit code 2 on a missing --stdin-lang); the process
    result still carries the exit code and stderr.
    """
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "-",
             "--json", out, "--no-color"] + list(extra),
            input=text, capture_output=True, text=True, cwd=ROOT)
        try:
            with open(out) as fh:
                return proc, json.load(fh)
        except (OSError, ValueError):
            return proc, None
    finally:
        os.unlink(out)
# SARIF level values (SARIF 2.1.0, section 3.27.9). write_sarif only
# emits "error" and "warning", but any of these is structurally valid.
SARIF_LEVELS = {"error", "warning", "note", "none"}


def validate_sarif(sarif, testcase):
    """Hand-rolled SARIF 2.1.0 structural validation (issue #50).

    No jsonschema package — plain assertions, per the project's
    zero-dependency rule. Raises AssertionError on the first defect.
    Returns the set of rule IDs that produced a result.
    """
    sys.path.insert(0, ROOT)
    import loophalt  # for snippet_of (snippet truncation, issue #50)
    # the document round-trips through JSON and carries $schema/version
    testcase.assertEqual(json.loads(json.dumps(sarif)), sarif,
                         "SARIF document does not round-trip through JSON")
    testcase.assertEqual(
        sarif.get("$schema"),
        "https://json.schemastore.org/sarif-2.1.0.json",
        "SARIF $schema is missing or wrong")
    testcase.assertEqual(sarif.get("version"), "2.1.0",
                         "SARIF version is not 2.1.0")
    runs = sarif.get("runs")
    testcase.assertIsInstance(runs, list, "SARIF runs is not a list")
    testcase.assertEqual(len(runs), 1, "SARIF must have exactly one run")
    run = runs[0]
    driver = run["tool"]["driver"]
    testcase.assertEqual(driver.get("name"), "Loophalt",
                         "SARIF driver name is not Loophalt")
    version = driver.get("version")
    testcase.assertIsInstance(version, str, "SARIF driver version is not a string")
    testcase.assertTrue(version.strip(), "SARIF driver version is empty")
    rules = driver.get("rules")
    testcase.assertIsInstance(rules, list, "SARIF driver rules is not a list")
    testcase.assertTrue(rules, "SARIF driver rules is empty")
    rule_ids = [r["id"] for r in rules]
    testcase.assertEqual(len(rule_ids), len(set(rule_ids)),
                         "SARIF driver rule IDs are not unique")
    rule_by_id = {r["id"]: r for r in rules}
    results = run.get("results")
    testcase.assertIsInstance(results, list, "SARIF results is not a list")
    # a clean scan legitimately produces zero results — the rules array
    # above is the metadata that must still be present (issue #50).
    fired = {r["ruleId"] for r in results}
    testcase.assertTrue(
        fired <= set(rule_ids),
        "a result references a rule missing from driver rules: "
        f"{sorted(fired - set(rule_ids))}")
    # every rule that fired carries full metadata on its driver entry;
    # custom rules have no README anchor, so they carry no helpUri
    # (issue #379) — SARIF leaves it optional.
    for rid in sorted(fired):
        entry = rule_by_id[rid]
        keys = ("shortDescription", "fullDescription",
                "help", "defaultConfiguration")
        if not entry.get("properties", {}).get("custom"):
            keys += ("helpUri",)
        for key in keys:
            testcase.assertIn(key, entry,
                              f"firing rule {rid}: missing {key}")
            if key in ("shortDescription", "fullDescription", "help"):
                testcase.assertTrue(entry[key]["text"].strip(),
                                    f"firing rule {rid}: empty {key}")
    # per-result checks, with regions bounded by the scanned files
    file_lines = {}
    for result in results:
        testcase.assertIn(result.get("level"), SARIF_LEVELS,
                          f"{result.get('ruleId')}: invalid SARIF level "
                          f"{result.get('level')!r}")
        message = result.get("message", {}).get("text", "")
        testcase.assertIsInstance(message, str,
                                  f"{result.get('ruleId')}: message is not text")
        testcase.assertTrue(message.strip(),
                            f"{result.get('ruleId')}: empty result message")
        locations = result.get("locations")
        testcase.assertIsInstance(locations, list,
                                  f"{result.get('ruleId')}: locations is not a list")
        testcase.assertTrue(locations,
                            f"{result.get('ruleId')}: result has no locations")
        for loc in locations:
            phys = loc["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]
            testcase.assertTrue(uri, "SARIF location has an empty uri")
            testcase.assertNotIn(
                " ", uri, "SARIF location uri contains a literal space")
            if uri not in file_lines:
                # URIs are percent-encoded (write_sarif), so unquote
                # before opening the file they name.
                with open(unquote(uri), encoding="utf-8",
                          errors="replace") as fh:
                    file_lines[uri] = fh.read().splitlines()
            lines = file_lines[uri]
            region = phys["region"]
            start_line = region.get("startLine")
            # type() is int, not isinstance: bool is an int subclass,
            # so True would otherwise pass as line 1.
            testcase.assertIs(type(start_line), int,
                              f"{uri}: startLine is not an integer")
            testcase.assertGreaterEqual(start_line, 1,
                                        f"{uri}: startLine {start_line} < 1")
            testcase.assertLessEqual(
                start_line, len(lines),
                f"{uri}: startLine {start_line} is past end of file "
                f"({len(lines)} lines)")
            if "startColumn" in region:
                column = region["startColumn"]
                testcase.assertIs(type(column), int,
                                  f"{uri}: startColumn is not an integer")
                testcase.assertGreaterEqual(column, 1,
                                            f"{uri}: startColumn {column} < 1")
                testcase.assertLessEqual(
                    column, len(lines[start_line - 1]) + 1,
                    f"{uri}:{start_line}: startColumn {column} is past "
                    f"end of line")
            if "endLine" in region:
                end_line = region["endLine"]
                testcase.assertIs(type(end_line), int,
                                  f"{uri}: endLine is not an integer")
                testcase.assertGreaterEqual(end_line, start_line,
                                            f"{uri}: endLine < startLine")
                testcase.assertLessEqual(end_line, len(lines),
                                         f"{uri}: endLine is past end of file")
            else:
                end_line = start_line
            if "endColumn" in region:
                end_column = region["endColumn"]
                testcase.assertIs(type(end_column), int,
                                  f"{uri}: endColumn is not an integer")
                testcase.assertGreaterEqual(end_column, 1,
                                            f"{uri}: endColumn "
                                            f"{end_column} < 1")
                testcase.assertLessEqual(
                    end_column, len(lines[end_line - 1]) + 1,
                    f"{uri}:{end_line}: endColumn {end_column} is past "
                    f"end of line")
                if end_line == start_line and "startColumn" in region:
                    testcase.assertGreaterEqual(
                        end_column, column,
                        f"{uri}:{start_line}: endColumn {end_column} is "
                        f"before startColumn {column}")
            snippet = region.get("snippet", {}).get("text")
            if snippet is not None:
                testcase.assertTrue(snippet.strip(),
                                    f"{uri}:{start_line}: empty snippet")
                # snippets are truncated at 100 chars by snippet_of,
                # so compare against the truncated form, not the raw
                # source line.
                testcase.assertEqual(
                    snippet.strip(),
                    loophalt.snippet_of(lines, start_line).strip(),
                    f"{uri}:{start_line}: snippet does not match the "
                    f"source line")
    return fired


# rule -> fixtures that must trigger it (subset assertion: each listed rule
# must appear at least once in the fixture's findings)
EXPECTED = {
    "py_concat_vuln.py": {"CMD002", "PATH001", "SSRF001"},
    "php_concat_vuln.php": {"CMD004"},
    "js_vuln.js": {"SEC006", "EXC001", "SEC001", "SEC002", "SEC005", "SQLI001", "AUTH001", "XSS001", "XSS002", "XSS003", "CRY004",
                   "CMD001", "EVAL001", "EVAL002", "JWT001", "CORS001", "TLS001",
                   "ERR001", "RAND001", "SSRF001",
                   "PROTO001", "NOSQL001", "REDIR001", "JWT002", "UPL001",
                   "REDOS001", "REDOS002", "LOG001", "LOG002", "ZIP001", "TLS002", "CRY001", "CRY005",
                   "LDAP001", "CSRF001", "HDR001", "DESER001", "DBG001",
                   "CRY002", "CRY003", "SEC003", "SEC004", "XPATH001", "CRY006", "EVAL005",
                   "EXTRACT001", "LS001", "MSG001", "CLEAR001", "CRY007", "SEC007", "EVAL008", "TIMEOUT001", "DOS001", "TMO001"},
    "ts_vuln.ts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "ts_vuln.mts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "ts_vuln.cts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "py_vuln.py": {"SEC006", "SEC001", "SEC002", "SQLI002", "CMD002", "SSRF001", "TLS001", "TIMEOUT001",
                   "PATH001", "EVAL001", "EVAL006", "RAND002", "CRY001", "CRY002",
                   "AUTH001", "DBG001", "ERR001",
                   "DESER001", "NOSQL001", "XXE001", "REDIR001", "ZIP001",
                   "CSRF001", "UPL001", "REDOS001", "REDOS002", "JWT001", "JWT002", "TLS002",
                   "CRY005", "LOG001", "LOG002", "LDAP001", "HDR001", "XSS006",
                   "CRY003", "CRY004", "XPATH001", "CRY006", "EXTRACT001", "SSH001", "ASSERT001",
                   "CLEAR001", "CRY007", "SEC007", "EXC001", "MASS001", "LIB001", "DISP001", "XSS005",
                   "DOS001", "SES001"},
    "py_suppress_next.py": {"EVAL001", "SEC001"},
    "mktemp_vuln.py": {"PATH003"},
    # PATH001 also fires on the inline concatenation below: any dynamic
    # path argument to a file sink counts as user-influenced there.
    "mktemp_vuln.js": {"PATH003", "PATH001"},
    "tf_vuln.tf": {"SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006", "TF001", "TF002", "TF003", "TF004", },
    "k8s_vuln.yaml": {"KUB007", "KUB001", "KUB002", "KUB003", "KUB004", "SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006", },
    "go_vuln.go": {"SEC006", "SEC001", "SEC002", "SEC005", "SQLI003", "CMD003", "CRY003", "CRY004", "RAND003",
                   "TLS004", "TLS002", "REDOS001", "LOG001", "LOG002", "XSS005", "AUTH001",
                   "HDR001", "UPL001", "CRY005", "ERR001", "CORS001", "JWT002",
                   "SSRF001", "PATH001", "PATH002",
                   "CRY001", "CRY002", "SEC003", "SEC004", "REDIR001", "EVAL001", "JWT001",
                   "DBG001", "PPROF001", "REDOS002", "CSRF001", "CRY006", "DOS001", "TMO001",
                   "ZIP001", "NOSQL001", "CLEAR001", "EXC001", "CRY007", "MASS001", "PLG001", "DISP001"},
    "go_bare_listen.go": {"HDR001", "SEC002", "TMO001"},
    "php_vuln.php": {"CRY007", "SEC006", "SEC001", "SEC002", "SEC005", "SQLI004", "XSS004", "CMD004", "EVAL001", "EVAL003", "EVAL009",
                     "CRY001", "CRY002", "SSRF001", "TLS001", "PATH001",
                     "DESER001", "XXE001", "REDIR001", "ZIP001", "UPL001",
                     "REDOS001", "REDOS002", "TLS002", "CRY005", "LOG001", "LOG002", "LDAP001",
                     "RAND004", "JWT001", "JWT002", "NOSQL001", "ERR001", "CORS001", "DBG001",
                     "CRY003", "CRY004", "SEC003", "SEC004", "PATH002", "XPATH001", "CRY006",
                     "DISP001", "ASSERT001", "HDR001", "CLEAR001", "AUTH001", "EXC001", "CSRF001", "SES001", "XSS005"},
    "blade_vuln.blade.php": {"XSS005"},
    "mail_php.php": {"CRLF002"},
    "hdr002_vuln.php": {"HDR002", "SEC002"},
    "mixed_vuln.py": {"SEC003", "SEC004", "SEC005", "PATH002", "CORS001",
                      "DBG001", "HDR002"},
    "v2_vuln.js": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "REDIR002", "XXE002", "XSS005", "DESER002",
                   "HDR002", "CSRF001"},
    "v2_vuln.py": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "DESER002", "DOS001"},
    "v2_vuln.php": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                    "CMP001", "RAND004", "HDR001"},
    "v2_vuln.go": {"SSTI001", "CORS002", "CMP001", "XSS005", "HDR002"},
    "ruby_vuln.rb": {"SEC006", "CMD005", "EVAL004", "EVAL007", "SQLI005", "DESER003", "RAND005", "CRY001", "CRY002", "MASS001",
                     "DISP001", "REDIR001", "CLEAR001", "TLS001", "JWT002", "PATH001", "ERR001", "LDAP001", "TLS002", "TLS003", "CRLF001",
                     "SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "CRY004", "CRY006", "CRY007", "REDOS001", "ZIP001", "LOG001", "LOG002", "SSRF001", "XPATH001", "XSS007", "REDOS002", "TIMEOUT001", "UPL001", "BIND001", "SSTI001", "CORS002", "CSRF002", "DBG001", "AUTH001", "CMP001", "SEC007", "COOKIE001", "XSS005", "HDR002"},
    "ruby_vuln.erb": {"CMD005", "SQLI005", "EVAL004", "DESER003", "RAND005", "XSS007", "SSTI001", "MASS001", "XSS005"},    "cs_vuln.cs": {"CRY004", "CRY005", "SEC006", "CMD006", "SQLI006", "XSS008", "DESER004", "TLS005", "LOG001",
                   "SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "CRY001", "CRY002", "CRY003",
                   "CRY006", "CRY007", "AUTH001", "NOSQL001", "HDR001", "EXC001", "LDAP001", "UPL001", "PATH002", "REDIR001", "JWT001", "SSRF001", "BIND001", "JWT002", "TIMEOUT001", "XPATH001", "XXE001", "TLS002", "CLEAR001", "LOG002", "CMP001", "DBG001", "CRLF001", "ZIP001", "PERM001", "DESER001", "ASSERT001", "DISP001", "EVAL001", "XSS005", "DOS001", "SSH001", "CORS002", "SSTI001"},
    "cs_razor_vuln.cshtml": {"XSS005"},
    "rs_vuln.rs": {"SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006",
                   "SQLI007", "CMD007", "TLS001", "TLS003", "CRY001", "CRY002", "CRY006",
                   "PATH001", "PATH002", "REDOS001", "PERM001", "BIND001", "HDR001", "CORS001", "CORS002", "JWT002", "COOKIE001", "JWT001", "NOSQL001", "SSRF001", "TIMEOUT001", "CRY007", "CRY004",
                   "SSTI001", "SSH001", "LDAP001", "AUTH001", "CSRF001", "CRY005", "TLS002", "CLEAR001", "XPATH001", "MASS001", "LIB002"},
    "Dockerfile_vuln": {"DOCK001", "DOCK002", "DOCK003", "DOCK004", "DOCK005",
                        "SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006"},
    "vue_vuln.vue": {"EVAL001"},
    "svelte_vuln.svelte": {"EVAL001"},
}

# Same rules must fire for the alternate extensions as for their .php counterpart.
EXPECTED["php_vuln.phtml"] = EXPECTED["php_vuln.php"]

CLEAN = ["py_concat_clean.py", "php_concat_clean.php",
         "js_clean.js", "ts_clean.ts", "ts_clean.mts", "php_clean.phtml", "py_clean.py", "go_clean.go",
         "php_clean.php", "blade_clean.blade.php", "all_clean.js", "v2_clean.js", "v2_clean.py",
         "v2_clean.php", "v2_clean.go", "mktemp_clean.py", "mktemp_clean.js",
         "go_text_template_clean.go", "ruby_clean.rb", "ruby_clean.erb",
         "ruby_redirect_clean.rb", "tf_clean.tf", "k8s_clean.yaml",
         "cs_clean.cs", "cs_razor_clean.cshtml",
         "rs_clean.rs", "Dockerfile_clean", "vue_clean.vue",
         "svelte_clean.svelte"]

# Rule x language firing matrix (issue #99). The EXPECTED lists above
# are subset assertions: they cannot notice when a rule stops firing for
# one language. PINNED_MATRIX is the full set of supported
# (rule_id, language) pairs that fire on at least one vulnerable
# fixture. EXEMPT_MATRIX lists the supported pairs that never fire on
# any vulnerable fixture – no fixture exercises them yet (their counts
# are derived directly from PINNED_MATRIX, EXEMPT_MATRIX, and RULES).
# When a contributor# adds coverage for an exempt pair, they move it to PINNED_MATRIX in the
# same PR; when a pinned pair stops firing, test_fixture_matrix_pinned
# fails and names it.
#
# To re-measure after adding or moving a pair, from the repository root:
#
#   python3 -c "import loophalt, sys; sys.path.insert(0, 'tests'); \
#   import selftest as s; \
#   print(sum(len(l) for _r, l, _f in loophalt.RULES), len(s.PINNED_MATRIX))"
#
# It prints the supported total, then the pinned count; the exempt count is
# the difference. Both sets must stay subsets of the RULES registry and must
# not overlap (test_fixture_matrix_pinned checks that).
PINNED_MATRIX = {
    ("SEC001", "tf"), ("SEC001", "yaml"), ("SEC001", "docker"), ("SEC002", "tf"),
    ("SEC002", "yaml"), ("SEC002", "docker"), ("SEC003", "tf"), ("SEC003", "yaml"),
    ("SEC003", "docker"), ("SEC004", "tf"), ("SEC004", "yaml"), ("SEC004", "docker"),
    ("SEC005", "tf"), ("SEC005", "yaml"), ("SEC005", "docker"), ("SEC006", "tf"),
    ("SEC006", "yaml"), ("SEC006", "docker"),
    ("ASSERT001", "php"), ("ASSERT001", "py"), ("ASSERT001", "cs"), ("AUTH001", "cs"), ("AUTH001", "go"), ("AUTH001", "js"), ("AUTH001", "php"), ("AUTH001", "py"), ("AUTH001", "rb"), ("AUTH001", "rs"),
    ("BIND001", "cs"), ("BIND001", "rb"), ("BIND001", "rs"), ("CLEAR001", "go"), ("CLEAR001", "js"), ("CLEAR001", "php"),
    ("CLEAR001", "py"), ("CLEAR001", "rb"), ("CLEAR001", "cs"), ("CLEAR001", "rs"), ("CMD001", "js"), ("CMD002", "py"),
    ("CMD003", "go"), ("CMD004", "php"), ("CMD005", "rb"), ("CMD006", "cs"),
    ("CMD007", "rs"), ("CMD008", "rb"), ("CMP001", "go"), ("CMP001", "js"), ("CMP001", "php"),
    ("CMP001", "py"), ("CMP001", "rb"), ("CMP001", "cs"), ("COOKIE001", "js"), ("COOKIE001", "php"), ("COOKIE001", "py"), ("COOKIE001", "rb"), ("COOKIE001", "rs"),
    ("CORS001", "go"), ("CORS001", "js"), ("CORS001", "php"), ("CORS001", "py"),
    ("CORS001", "rs"),
    ("CORS002", "go"), ("CORS002", "js"), ("CORS002", "php"), ("CORS002", "py"),
    ("CORS002", "rb"), ("CORS002", "rs"), ("CORS002", "cs"),
    ("CRLF001", "js"), ("CRLF001", "php"), ("CRLF001", "py"), ("CRLF001", "rb"),
    ("CRLF001", "cs"),
    ("CRLF002", "php"),
    ("CRY001", "cs"), ("CRY001", "go"), ("CRY001", "js"), ("CRY001", "php"),
    ("CRY001", "py"), ("CRY001", "rb"), ("CRY001", "rs"), ("CRY002", "cs"),
    ("CRY002", "go"), ("CRY002", "js"), ("CRY002", "php"), ("CRY002", "py"),
    ("CRY002", "rb"), ("CRY002", "rs"), ("CRY003", "cs"), ("CRY003", "go"),
    ("CRY003", "js"), ("CRY003", "php"), ("CRY003", "py"), ("CRY004", "go"),
    ("CRY004", "cs"), ("CRY004", "js"), ("CRY004", "php"), ("CRY004", "py"), ("CRY004", "rb"),
    ("CRY004", "rs"),
    ("CRY005", "cs"), ("CRY005", "go"),
    ("CRY005", "js"), ("CRY005", "php"), ("CRY005", "py"), ("CRY005", "rs"),
    ("CRY006", "cs"),
    ("CRY006", "go"), ("CRY006", "js"), ("CRY006", "php"), ("CRY006", "py"),
    ("CRY006", "rb"), ("CRY006", "rs"), ("CRY007", "cs"), ("CRY007", "go"), ("CRY007", "js"),
    ("CRY007", "php"), ("CRY007", "py"), ("CRY007", "rb"), ("CRY007", "rs"), ("CSRF001", "go"), ("CSRF001", "js"),
    ("CSRF001", "php"), ("CSRF001", "py"), ("CSRF001", "rs"), ("CSRF002", "rb"), ("DBG001", "go"), ("DBG001", "js"),    ("DBG001", "php"), ("DBG001", "py"), ("DBG001", "rb"), ("DBG001", "cs"), ("DESER001", "js"), ("DESER001", "php"), ("DESER001", "py"), ("DESER001", "cs"),
    ("DESER002", "js"), ("DESER002", "py"), ("DESER003", "rb"), ("DESER004", "cs"),
    ("DISP001", "cs"), ("DISP001", "go"), ("DISP001", "php"), ("DISP001", "py"), ("DISP001", "rb"), ("DOCK001", "docker"), ("DOCK002", "docker"),
    ("DOCK003", "docker"), ("DOCK004", "docker"), ("DOCK005", "docker"), ("DOS001", "go"), ("DOS001", "py"), ("DOS001", "cs"), ("DOS001", "js"), ("PLG001", "go"), ("LIB002", "rs"),
    ("ERR001", "go"), ("ERR001", "js"), ("ERR001", "php"), ("ERR001", "py"), ("ERR001", "rb"),
    ("EVAL001", "cs"), ("EVAL001", "go"), ("EVAL001", "js"), ("EVAL001", "php"), ("EVAL001", "py"),
    ("EVAL002", "js"), ("EVAL003", "php"), ("EVAL004", "rb"), ("EVAL005", "js"),
    ("EVAL006", "py"), ("EVAL007", "rb"), ("EVAL008", "js"), ("EVAL009", "php"), ("LIB001", "py"), ("EXC001", "cs"), ("EXC001", "go"), ("EXC001", "js"), ("EXC001", "php"), ("EXC001", "py"), ("EXTRACT001", "js"), ("EXTRACT001", "py"),
    ("HDR001", "go"), ("HDR001", "js"), ("HDR001", "php"), ("HDR001", "py"),
    ("HDR001", "cs"), ("HDR001", "rs"),
    ("HDR002", "go"), ("HDR002", "js"), ("HDR002", "py"), ("HDR002", "php"), ("HDR002", "rb"), ("JWT001", "cs"), ("JWT001", "go"), ("JWT001", "js"), ("JWT001", "php"), ("JWT001", "py"),
     ("JWT001", "rs"),
    ("JWT002", "go"), ("JWT002", "js"), ("JWT002", "php"), ("JWT002", "py"),
    ("JWT002", "rb"), ("KUB001", "yaml"), ("KUB002", "yaml"), ("KUB003", "yaml"),
    ("KUB004", "yaml"), ("KUB007", "yaml"), ("LDAP001", "js"), ("LDAP001", "php"), ("LDAP001", "py"),
    ("LDAP001", "rb"), ("LDAP001", "cs"), ("LDAP001", "rs"), ("LOG001", "go"), ("LOG001", "js"), ("LOG001", "php"),
    ("LOG001", "py"), ("LOG001", "rb"), ("LOG001", "cs"), ("LOG002", "go"), ("LOG002", "js"), ("LOG002", "php"),
    ("LOG002", "py"), ("LOG002", "rb"), ("LOG002", "cs"), ("LS001", "js"), ("MASS001", "go"), ("MASS001", "py"), ("MASS001", "rb"), ("MASS001", "rs"), ("MSG001", "js"),
    ("NOSQL001", "cs"), ("NOSQL001", "go"), ("NOSQL001", "js"), ("NOSQL001", "php"), ("NOSQL001", "py"),
    ("PATH001", "go"), ("PATH001", "js"), ("PATH001", "php"), ("PATH001", "py"), ("PATH001", "rb"),
    ("PATH001", "rs"), ("PATH002", "go"), ("PATH002", "js"), ("PATH002", "php"),
    ("PATH002", "py"), ("PATH002", "rs"), ("PATH003", "py"), ("PATH003", "js"), ("PERM001", "rs"), ("PERM001", "cs"),
    ("PPROF001", "go"), ("PROTO001", "js"), ("RAND001", "js"), ("RAND002", "py"),
    ("RAND003", "go"), ("RAND004", "php"), ("RAND005", "rb"), ("REDIR001", "go"),
    ("REDIR001", "js"), ("REDIR001", "php"), ("REDIR001", "py"), ("REDIR001", "rb"),
    ("REDIR002", "js"), ("REDOS001", "go"), ("REDOS001", "js"), ("REDOS001", "php"),
    ("REDOS001", "py"), ("REDOS001", "rb"), ("REDOS001", "rs"), ("REDOS002", "go"),
    ("REDOS002", "js"), ("REDOS002", "php"), ("REDOS002", "py"), ("REDOS002", "rb"), ("SEC001", "cs"),
    ("SEC001", "go"), ("SEC001", "js"), ("SEC001", "php"), ("SEC001", "py"),
    ("SEC001", "rb"), ("SEC001", "rs"), ("SEC002", "cs"), ("SEC002", "go"),
    ("SEC002", "js"), ("SEC002", "php"), ("SEC002", "py"), ("SEC002", "rb"),
    ("SEC002", "rs"), ("SEC003", "cs"), ("SEC003", "go"), ("SEC003", "js"), ("SEC003", "php"),
    ("SEC003", "py"), ("SEC003", "rb"), ("SEC003", "rs"), ("SEC004", "cs"), ("SEC004", "go"),
    ("SEC004", "js"), ("SEC004", "php"), ("SEC004", "py"), ("SEC004", "rb"),
    ("SEC004", "rs"), ("SEC005", "cs"), ("SEC005", "go"), ("SEC005", "js"), ("SEC005", "php"),
    ("SEC005", "py"), ("SEC005", "rb"), ("SEC005", "rs"),
    ("SEC006", "cs"), ("SEC006", "go"), ("SEC006", "js"), ("SEC006", "php"),
    ("SEC006", "py"), ("SEC006", "rb"), ("SEC006", "rs"),
    ("SEC007", "js"), ("SEC007", "py"), ("SEC007", "rb"),
    ("SES001", "php"), ("SES001", "py"),
    ("SQLI001", "js"), ("SQLI002", "py"), ("SQLI003", "go"), ("SQLI004", "php"),
    ("SQLI005", "rb"), ("SQLI006", "cs"), ("SQLI007", "rs"), ("SSH001", "py"),
    ("SSH001", "rs"), ("SSH001", "cs"),
    ("SSRF001", "go"), ("SSRF001", "js"), ("SSRF001", "php"), ("SSRF001", "py"),
    ("SSRF001", "rb"), ("SSRF001", "cs"), ("SSRF001", "rs"), ("SSTI001", "cs"), ("SSTI001", "go"), ("SSTI001", "js"), ("SSTI001", "php"),
    ("SSTI001", "py"), ("SSTI001", "rb"), ("SSTI001", "rs"), ("TF001", "tf"), ("TF002", "tf"), ("TF003", "tf"), ("TF004", "tf"),
    ("TIMEOUT001", "js"), ("TIMEOUT001", "py"), ("TIMEOUT001", "rb"), ("TIMEOUT001", "rs"), ("TLS001", "js"), ("TLS001", "php"), ("TLS001", "py"),
    ("TLS001", "rb"), ("TLS001", "rs"), ("TLS002", "cs"), ("TLS002", "go"), ("TLS002", "js"),
    ("TLS002", "php"), ("TLS002", "py"), ("TLS002", "rb"), ("TLS002", "rs"), ("TLS003", "js"),
    ("TLS003", "php"), ("TLS003", "py"), ("TLS003", "rb"), ("TLS003", "rs"),
    ("TLS004", "go"),
    ("TLS005", "cs"), ("TMO001", "go"), ("TMO001", "js"), ("UPL001", "cs"), ("UPL001", "go"), ("UPL001", "js"),
    ("UPL001", "php"), ("UPL001", "py"), ("UPL001", "rb"), ("XPATH001", "js"), ("XPATH001", "php"),
    ("XPATH001", "py"), ("XPATH001", "rb"), ("XSS001", "js"), ("XSS002", "js"), ("XSS003", "js"),
    ("XSS004", "php"), ("XSS005", "cs"), ("XSS005", "go"), ("XSS005", "js"), ("XSS005", "php"), ("XSS005", "py"), ("XSS005", "rb"), ("XSS006", "py"),
    ("XSS007", "rb"), ("XSS008", "cs"), ("XXE001", "php"), ("XXE001", "py"), ("XXE002", "js"),
    ("ZIP001", "go"), ("ZIP001", "js"), ("ZIP001", "php"), ("ZIP001", "py"),
    ("ZIP001", "rb"), ("ZIP001", "cs"),
    ("JWT002", "rs"),
    ("PATH002", "cs"),
    ("REDIR001", "cs"),
    ("NOSQL001", "rs"),
    ("JWT002", "cs"),
    ("TIMEOUT001", "cs"),
    ("XPATH001", "cs"),
    ("XPATH001", "rs"),
    ("XXE001", "cs"),
}

EXEMPT_MATRIX = {
    ("BIND001", "go"), ("BIND001", "js"), ("BIND001", "php"), ("BIND001", "py"),
    ("PERM001", "go"), ("PERM001", "js"), ("PERM001", "php"), ("PERM001", "py"),
    ("PERM001", "rb"), ("SSH001", "go"), ("SSH001", "js"), ("SSH001", "php"),
    ("SSH001", "rb"),
}



class TestFixtures(unittest.TestCase):
    @staticmethod
    def _scan_source(code, suffix):
        with tempfile.NamedTemporaryFile(suffix=suffix, mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return findings

    def test_sec006_documentation_placeholder_stays_silent(self):
        """A doc placeholder is not a live credential (issue #585)."""
        for suffix, code in (
            (".js", 'const token = "ghp_your_token_here";'),
            (".py", 'token = "ghp_your_token_here"'),
            (".go", 'var token = "ghp_your_token_here"'),
            (".php", '<?php $token = "ghp_your_token_here";'),
            (".rb", 'token = "ghp_your_token_here"'),
            (".cs", 'var token = "ghp_your_token_here";'),
        ):
            found = [f for f in self._scan_source(code, suffix)
                     if f["rule_id"] == "SEC006"]
            self.assertEqual(found, [], suffix)

    def test_sec006_fires_on_a_full_length_token(self):
        """The counterpart: the shape the fixtures now carry does fire."""
        code = 'token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"'
        found = [f for f in self._scan_source(code, ".py")
                 if f["rule_id"] == "SEC006"]
        self.assertEqual([f["severity"] for f in found], ["critical"])

    def test_python_import_lists_enable_import_gated_rules(self):
        rules = [
            ("tempfile", "tempfile.mktemp()", "PATH003"),
            ("sqlalchemy", 'sqlalchemy.text("SELECT * FROM t WHERE id = " + uid)', "SQLI002"),
            ("flask", 'send_file(request.args.get("f"))', "PATH001"),
        ]
        imports = [
            ("import {module}", True),
            ("import os, {module}", True),
            ("import os,sys,{module}", True),
            ("import os as other, {module}", True),
            ("import {module}, os", True),
            ("import os, {module}; value = 1", True),
            ("import\t os,\t{module}", True),
            ("import {module}_helper", False),
            ("import os  # {module}", False),
            ("import other as {module}", False),
            ("import os, other as {module}", False),
            ("# import os, {module}", False),
        ]
        for module, sink, rule in rules:
            for template, expected in imports:
                line = template.format(module=module)
                with self.subTest(rule=rule, statement=line):
                    findings = self._scan_source(line + "\n" + sink + "\n", ".py")
                    self.assertEqual(rule in rule_ids(findings), expected)

    def test_python_import_list_cache_rescans_old_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            source = os.path.join(directory, "imports.py")
            cache = os.path.join(directory, "cache.json")
            with open(source, "w", encoding="utf-8") as fh:
                fh.write('import os, tempfile, sqlalchemy\n'
                         'tempfile.mktemp()\n'
                         'sqlalchemy.text("SELECT * FROM t WHERE id = " + uid)\n')
            scan_json(source, "--cache", cache)
            with open(cache, encoding="utf-8") as fh:
                stored = json.load(fh)
            stored["cache_version"] = 20
            for entry in stored["entries"].values():
                entry["findings"] = []
            with open(cache, "w", encoding="utf-8") as fh:
                json.dump(stored, fh)
            _, report = scan_json(source, "--cache", cache)
            self.assertEqual(report["summary"]["cached"], 0)
            self.assertTrue({"PATH003", "SQLI002"} <= rule_ids(report["findings"]))

    def test_path003_js_predictable_temp_path(self):
        """PATH003 flags a /tmp/ path built from Math.random() /
        Date.now() / process.pid and written with fs (issue #923);
        the mkdtempSync safe pattern, crypto-random names and
        commented-out code stay silent."""
        vuln = {
            "var + writeFileSync":
                "const p = '/tmp/upload-' + Math.random();\n"
                "fs.writeFileSync(p, data);\n",
            "var + writeFile":
                "const p = '/tmp/report-' + Date.now();\n"
                "fs.writeFile(p, data, () => {});\n",
            "var + createWriteStream":
                "const p = path.join(os.tmpdir(), 'w-' + process.pid);\n"
                "fs.createWriteStream(p);\n",
            "inline writeFileSync":
                "fs.writeFileSync('/tmp/inline-' + Math.random(), data);\n",
            "template literal":
                "const p = `/tmp/tpl-${Date.now()}`;\n"
                "fs.writeFileSync(p, data);\n",
            "path.join(os.tmpdir())":
                "const p = path.join(os.tmpdir(), 'up-' + Date.now());\n"
                "fs.writeFileSync(p, data);\n",
            "fs.promises.open":
                "const p = '/tmp/fd-' + Math.random();\n"
                "await fs.promises.open(p, 'w');\n",
            "+= across statements":
                "let p = '/tmp/part-';\n"
                "p += Math.random();\n"
                "fs.writeFileSync(p, data);\n",
            "same-line build and write":
                "const p = '/tmp/x-' + Math.random(); fs.writeFileSync(p, data);\n",
        }
        for name, body in vuln.items():
            with self.subTest(case=name):
                code = ("const fs = require('fs');\n"
                        "const os = require('os');\n"
                        "const path = require('path');\n" + body)
                findings = self._scan_source(code, ".js")
                self.assertIn("PATH003", rule_ids(findings), name)
        clean = {
            "mkdtempSync":
                "const d = fs.mkdtempSync(path.join(os.tmpdir(), 'up-'));\n"
                "fs.writeFileSync(path.join(d, 'out.txt'), data);\n",
            "crypto-random suffix":
                "const p = path.join(os.tmpdir(), 'up-' + crypto.randomBytes(8).toString('hex'));\n"
                "fs.writeFileSync(p, data);\n",
            "fixed literal name":
                "fs.writeFileSync('/tmp/fixed-name.txt', data);\n",
            "no sink":
                "const p = '/tmp/upload-' + Math.random();\n",
            "non-tmp directory":
                "const p = '/var/log/app-' + Date.now();\n"
                "fs.writeFileSync(p, data);\n",
            "reassigned to mkdtempSync":
                "let p = '/tmp/stale-' + Math.random();\n"
                "p = fs.mkdtempSync(path.join(os.tmpdir(), 'up-'));\n"
                "fs.writeFileSync(path.join(p, 'out.txt'), data);\n",
            "line comment":
                "// const p = '/tmp/upload-' + Math.random(); fs.writeFileSync(p, data);\n",
            "single-line block comment":
                "/* fs.writeFileSync('/tmp/block-' + Date.now(), data); */\n",
            "multi-line block comment":
                "/*\n"
                "const q = '/tmp/multi-' + Math.random();\n"
                "fs.writeFileSync(q, data);\n"
                "*/\n",
            "sink named in a string":
                "const s = \"fs.writeFileSync('/tmp/x-' + Math.random(), data)\";\n",
        }
        for name, body in clean.items():
            with self.subTest(case=name):
                code = ("const fs = require('fs');\n"
                        "const os = require('os');\n"
                        "const path = require('path');\n"
                        "const crypto = require('crypto');\n" + body)
                findings = self._scan_source(code, ".js")
                self.assertNotIn("PATH003", rule_ids(findings), name)

    def test_vulnerable_fixtures(self):
        for name, expected in EXPECTED.items():
            with self.subTest(fixture=name):
                code, findings = scan(os.path.join(FIX, name))
                got = rule_ids(findings)
                missing = expected - got
                self.assertFalse(
                    missing,
                    f"{name}: expected rules not fired: {sorted(missing)} "
                    f"(got {sorted(got)})")
                self.assertEqual(
                    code, 1,
                    f"{name}: exit code should be 1 (critical/high present)")
                if name == "ruby_vuln.rb":
                    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
                        sha1_line = next(
                            i for i, line in enumerate(fh, 1)
                            if "Digest::SHA1" in line)
                    self.assertTrue(
                        any(f["rule_id"] == "CRY002" and f["line"] == sha1_line
                            for f in findings),
                        "the Ruby SHA-1 fixture line must report CRY002")
                    # Each REDIR001-marked line must fire on its own line,
                    # and the fixed route helper must stay silent.
                    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
                        lines = fh.read().splitlines()
                    redir_hits = {f["line"] for f in findings
                                  if f["rule_id"] == "REDIR001"}
                    for n, text in enumerate(lines, 1):
                        if "# REDIR001" in text:
                            self.assertIn(
                                n, redir_hits,
                                f"{name}:{n} marked REDIR001 but did not fire: "
                                f"{text.strip()}")
                        if "redirect_to root_path" in text:
                            self.assertNotIn(
                                n, redir_hits,
                                f"{name}:{n} fixed redirect must stay silent")
                    # Each ERR001-marked line must fire on its own line.
                    err001_hits = {f["line"] for f in findings
                                   if f["rule_id"] == "ERR001"}
                    for n, text in enumerate(lines, 1):
                        if "# ERR001" in text:
                            self.assertIn(
                                n, err001_hits,
                                f"{name}:{n} marked ERR001 but did not fire: "
                                f"{text.strip()}")
                    # Each CRLF001-marked line must fire on its own line,
                    # and literal header values must stay silent.
                    crlf_hits = {f["line"] for f in findings
                                 if f["rule_id"] == "CRLF001"}
                    for n, text in enumerate(lines, 1):
                        if "# CRLF001" in text:
                            self.assertIn(
                                n, crlf_hits,
                                f"{name}:{n} marked CRLF001 but did not fire: "
                                f"{text.strip()}")
                        if "headers['X-Static']" in text or \
                                "response.headers['Content-Type']" in text:
                            self.assertNotIn(
                                n, crlf_hits,
                                f"{name}:{n} literal header must stay silent")

    def test_fixture_matrix_pinned(self):
        """The full (rule, language) firing matrix is pinned (issue #99):
        every pinned pair must still fire on the fixture corpus, no
        exempt pair may fire without being moved to PINNED_MATRIX, and
        PINNED_MATRIX + EXEMPT_MATRIX must cover the RULES registry
        exactly, so a new rule cannot slip in uncovered."""
        sys.path.insert(0, ROOT)
        import loophole
        # Every vulnerable fixture in the directory must be listed in
        # EXPECTED, so a fixture added without an EXPECTED entry cannot
        # escape the matrix scan. (custom_rule_vuln.py is scanned by the
        # custom-rule tests, not by this matrix test.)
        vuln_files = {f for f in os.listdir(FIX)
                      if "_vuln" in f and f != "custom_rule_vuln.py"}
        self.assertFalse(
            vuln_files - set(EXPECTED),
            f"vulnerable fixtures missing from EXPECTED: "
            f"{sorted(vuln_files - set(EXPECTED))}")
        fired = set()
        for name in EXPECTED:
            path = os.path.join(FIX, name)
            lang = loophole.detect_lang(path)
            _, findings = scan(path)
            fired |= {(f["rule_id"], lang) for f in findings}
        registry = {(rid, lang) for rid, langs, _ in loophole.RULES
                    for lang in langs}
        # Every fired pair must be in the registry, so unexpected scanner
        # output cannot pass unnoticed.
        unknown = fired - registry
        self.assertFalse(
            unknown,
            f"fired pairs not in RULES: {sorted(unknown)}")
        missing = PINNED_MATRIX - fired
        self.assertFalse(
            missing,
            f"pinned (rule, language) pairs stopped firing: "
            f"{sorted(missing)}")
        newly = fired & EXEMPT_MATRIX
        self.assertFalse(
            newly,
            f"exempt pairs now fire — move them to PINNED_MATRIX: "
            f"{sorted(newly)}")
        unlisted = registry - PINNED_MATRIX - EXEMPT_MATRIX
        self.assertFalse(
            unlisted,
            f"RULES pairs not listed in PINNED_MATRIX or "
            f"EXEMPT_MATRIX: {sorted(unlisted)}")
        stale = (PINNED_MATRIX | EXEMPT_MATRIX) - registry
        self.assertFalse(
            stale,
            f"pairs listed but no longer in RULES: {sorted(stale)}")

    def test_clean_fixtures(self):
        for name in CLEAN:
            with self.subTest(fixture=name):
                code, findings = scan(os.path.join(FIX, name))
                self.assertEqual(
                    findings, [],
                    f"{name}: clean fixture produced findings: "
                    f"{[(f['rule_id'], f['line']) for f in findings]}")
                self.assertEqual(code, 0, f"{name}: exit code should be 0")

    def test_ruby_jwt002_each_vulnerable_call(self):
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        jwt_lines = {f["line"] for f in findings
                     if f["rule_id"] == "JWT002"}
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "JWT002 (" in line
        }
        self.assertTrue(expected_lines.issubset(jwt_lines),
                        f"JWT002 missing from fixture lines {sorted(expected_lines - jwt_lines)}")
        self.assertGreaterEqual(len(jwt_lines), 5,
                                "Ruby JWT checks should catch each risky form")

    def test_ruby_sec001_sec005_each_vulnerable_line(self):
        """SEC001–SEC005 (issue #281): Ruby secret assignments fire on
        their marked fixture lines — plain assignment, CONSTANT,
        hash-key (`key:`) and hash-rocket (`:key =>`) forms, a private
        key, an AKIA key and a high-entropy secret-named value."""
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        for rule in ("SEC001", "SEC002", "SEC003", "SEC004", "SEC005"):
            hits = {f["line"] for f in findings if f["rule_id"] == rule}
            expected_lines = {
                i for i, line in enumerate(lines, 1)
                if "#" in line and rule in line.split("#", 1)[1]
            }
            self.assertTrue(
                expected_lines.issubset(hits),
                f"{rule} missing from fixture lines "
                f"{sorted(expected_lines - hits)}")

    def test_ruby_sec001_sec002_env_forms(self):
        """SEC001/SEC002/SEC005 (issue #281, maintainer review on PR #350):
        quoted-key hash rockets, bracket-index assignment and or-assign
        fire; a hardcoded fallback after ENV[...] still fires SEC005;
        a bare ENV read and a long ENV.fetch name stay clean."""
        code = (
            'API_KEY = "xK7mN2pQ9rT4vW8yZ1aB3cD5eF6gH0j"\n'                    # 1 SEC001
            'opts = { :client_secret => "cs-live-8d7f6g5h4j3k2l1m0n9b" }\n'  # 2 SEC001
            'opts = { "api_key" => "ak-live-7h6g5f4d3s2a1q0w9e" }\n'         # 3 SEC001
            'config[:auth_token] = "tk-live-5r4e3w2q1a0s9d8f"\n'              # 4 SEC001
            '@api_key ||= "ak-live-3e4r5t6y7u8i9o0p1a"\n'                      # 5 SEC001
            'DB_PASSWORD = "Sup3r-S3cret-DB-Pass-99"\n'                        # 6 SEC002
            'smtp = { password: "s3cr3t-p@ssw0rd-2024" }\n'                    # 7 SEC002
            'config[:password] = "hunter2-hunter2"\n'                          # 8 SEC002
            'api_key = ENV["API_KEY"] || "Zx9kQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA"\n'  # 9 SEC005
            'api_key = ENV["API_KEY"]\n'                                       # 10 clean
            'secret_key = ENV.fetch("XK9fQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA")\n'     # 11 clean
            'api_secret = ENV.fetch("API_SECRET")\n'                            # 12 clean
            'smtp = { password: "changeme", port: 25 }\n'                       # 13 clean
        )
        findings = self._scan_source(code, ".rb")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        self.assertEqual(sorted(by_rule.get("SEC001", [])), [1, 2, 3, 4, 5])
        self.assertEqual(sorted(by_rule.get("SEC002", [])), [6, 7, 8])
        self.assertIn(9, by_rule.get("SEC005", []))
        flagged = {line for lines in by_rule.values() for line in lines}
        self.assertFalse(flagged & {10, 11, 12, 13},
                         f"clean lines flagged: {by_rule}")

    def test_ruby_path001_each_vulnerable_call(self):
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        path_lines = {f["line"] for f in findings
                      if f["rule_id"] == "PATH001"}
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# PATH001" in line
        }
        self.assertTrue(expected_lines.issubset(path_lines),
                        f"PATH001 missing from fixture lines {sorted(expected_lines - path_lines)}")
        self.assertGreaterEqual(len(path_lines), 9,
                                "Ruby PATH001 checks should catch each risky form")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "PATH001"}, {"high"})

    def test_timeout001_ruby_httpparty(self):
        """TIMEOUT001 (issue #362): Ruby HTTParty calls without timeout
        fire for every verb, a timeout: (or :timeout =>) option stays
        silent, as do commented-out calls, calls named inside a string,
        and Net::HTTP (which defaults to a 60s timeout)."""
        code = (
            "resp = HTTParty.get(params[:url])\n"                  # 1 TIMEOUT001
            "resp = HTTParty.post(url, body: {a: 1})\n"            # 2 TIMEOUT001
            "resp = HTTParty.put(url, body: data)\n"               # 3 TIMEOUT001
            "resp = HTTParty.delete(url)\n"                        # 4 TIMEOUT001
            "resp = HTTParty.head(url)\n"                          # 5 TIMEOUT001
            "resp = HTTParty.get(url, timeout: 10)\n"              # 6 silent
            "resp = HTTParty.get(url, verify: true, timeout: 5)\n" # 7 silent
            "resp = HTTParty.get(url, :timeout => 10)\n"           # 8 silent (rocket form)
            "# resp = HTTParty.get(url)\n"                         # 9 silent (comment)
            "example = 'HTTParty.get(url)'\n"                      # 10 silent (string)
            "resp = Net::HTTP.get(URI(url))\n"                     # 11 silent (Net::HTTP)
            "resp = HTTParty.get(url,\n"                           # 12 TIMEOUT001 (multiline)
            "  headers: { \"Accept\" => \"application/json\" })\n"   # 13
            "resp = HTTParty.get(url,\n"                           # 14 silent (multiline w/ timeout)
            "  timeout: 10)\n"                                     # 15
        )
        findings = self._scan_source(code, ".rb")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        self.assertEqual(sorted(by_rule.get("TIMEOUT001", [])),
                         [1, 2, 3, 4, 5, 12])
        flagged = {line for lines in by_rule.values() for line in lines}
        self.assertFalse(flagged & {6, 7, 8, 9, 10, 11, 14},
                         f"clean lines flagged: {by_rule}")
        # Fixture lines marked TIMEOUT001 must fire on their own line.
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        hits = {f["line"] for f in findings if f["rule_id"] == "TIMEOUT001"}
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# TIMEOUT001" in line
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"TIMEOUT001 missing from fixture lines {sorted(expected_lines - hits)}")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "TIMEOUT001"}, {"medium"})

    def test_timeout001_rust_reqwest(self):
        """TIMEOUT001 (issue #692): Rust reqwest calls without timeout
        fire for every sink shape — a Client::new() variable, a
        reqwest::get free function, an inline Client::new() chain, a
        builder with no .timeout(...), and a rustfmt-style multi-line
        chain — while a builder with .timeout(...), a client built
        from it, a per-request .timeout(...) (single- and multi-line),
        a commented-out call and a call named inside a string stay
        silent. The url here is a fixed literal, so SSRF001 stays
        silent on every line too."""
        code = (
            "use std::time::Duration;\n"                                  # 1
            "let url = \"https://example.com/\";\n"                       # 2
            "let client = reqwest::Client::new();\n"                      # 3
            "let _r1 = client.get(&url).send().await.unwrap();\n"        # 4 TIMEOUT001
            "let _r2 = reqwest::get(&url).await.unwrap();\n"             # 5 TIMEOUT001
            "let _r3 = reqwest::Client::new().post(&url).send().await.unwrap();\n"  # 6 TIMEOUT001
            "let _b = reqwest::Client::builder().build().unwrap();\n"    # 7 TIMEOUT001 (builder)
            "let _timed = reqwest::Client::builder()\n"                  # 8 silent
            "    .timeout(Duration::from_secs(10))\n"                    # 9
            "    .build()\n"                                             # 10
            "    .unwrap();\n"                                           # 11
            "let _r4 = _timed.get(&url).send().await.unwrap();\n"        # 12 silent (timed client)
            "let _r5 = client.get(&url).timeout(Duration::from_secs(5)).send().await.unwrap();\n"  # 13 silent (per-request)
            "let _r6 = client\n"                                         # 14 TIMEOUT001 (multiline chain)
            "    .post(&url)\n"                                          # 15
            "    .send()\n"                                              # 16
            "    .await\n"                                               # 17
            "    .unwrap();\n"                                           # 18
            "let _r7 = client.get(&url)\n"                               # 19 silent (multiline + timeout)
            "    .timeout(Duration::from_secs(5))\n"                     # 20
            "    .send()\n"                                              # 21
            "    .await\n"                                               # 22
            "    .unwrap();\n"                                           # 23
            "// let _c = reqwest::get(&url);\n"                          # 24 silent (comment)
            "let _s = \"reqwest::get(&url)\";\n"                          # 25 silent (string)
            "let _r8 = reqwest::post(&url).await.unwrap();\n"            # 26 TIMEOUT001
        )
        findings = self._scan_source(code, ".rs")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        self.assertEqual(sorted(by_rule.get("TIMEOUT001", [])),
                         [4, 5, 6, 7, 15, 26])
        flagged = {line for lines in by_rule.values() for line in lines}
        self.assertFalse(flagged & {8, 9, 10, 11, 12, 13, 19, 20, 21,
                                    22, 23, 24, 25},
                         f"clean lines flagged: {by_rule}")
        # Fixture lines marked TIMEOUT001 must fire on their own line.
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hits = {f["line"] for f in findings if f["rule_id"] == "TIMEOUT001"}
        with open(os.path.join(FIX, "rs_vuln.rs"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if line.rstrip().endswith("// TIMEOUT001")
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"TIMEOUT001 missing from fixture lines {sorted(expected_lines - hits)}")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "TIMEOUT001"}, {"medium"})

    def test_tls003_rust(self):
        """TLS003 (issue #702): Rust certificate verification disabled
        fires on openssl `set_verify(SslVerifyMode::NONE)` and on a
        rustls custom verifier whose `verify_server_cert` body is a lone
        `Ok(...)`, while `set_verify(SslVerifyMode::PEER)`, a default
        `TlsConnector`, a `dangerous()` + custom-verifier install on its
        own, a verifier whose body returns `Err`, and a verifier that
        checks the chain before returning `Ok` stay silent. The finding
        for the accept-all verifier lands on the `fn` line."""
        code = (
            "use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};\n"  # 1
            "fn main() {\n"                                                 # 2
            "    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();\n"  # 3
            "    builder.set_verify(SslVerifyMode::NONE);\n"                # 4 TLS003
            "    builder.set_verify(SslVerifyMode::PEER);\n"                # 5 silent
            "    let _ctx = builder.build();\n"                             # 6
            "    let _connector = TlsConnector::new().unwrap();\n"          # 7 silent
            "    let _danger = ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(AcceptAllVerifier));\n"  # 8 silent (install alone)
            "}\n"                                                           # 9
            "struct AcceptAllVerifier;\n"                                   # 10
            "impl ServerCertVerifier for AcceptAllVerifier {\n"            # 11
            "    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {\n"  # 12 TLS003
            "        Ok(ServerCertVerified::assertion())\n"                 # 13
            "    }\n"                                                       # 14
            "}\n"                                                           # 15
            "struct PinningVerifier;\n"                                     # 16
            "impl ServerCertVerifier for PinningVerifier {\n"              # 17
            "    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {\n"  # 18 silent (Err body)
            "        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))\n"  # 19
            "    }\n"                                                       # 20
            "}\n"                                                           # 21
            "struct CheckingVerifier;\n"                                   # 22
            "impl ServerCertVerifier for CheckingVerifier {\n"             # 23
            "    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {\n"  # 24 silent (check + Ok)
            "        verify_chain(end_entity)?;\n"                         # 25
            "        Ok(ServerCertVerified::assertion())\n"                 # 26
            "    }\n"                                                       # 27
            "}\n"                                                           # 28
        )
        findings = self._scan_source(code, ".rs")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        self.assertEqual(sorted(by_rule.get("TLS003", [])), [4, 12])
        flagged = {line for lines in by_rule.values() for line in lines}
        self.assertFalse(flagged & {1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 13,
                                    14, 15, 16, 17, 18, 19, 20, 21, 22,
                                    23, 24, 25, 26, 27, 28},
                         f"clean lines flagged: {by_rule}")
        # Fixture lines for the openssl switch and the accept-all
        # verifier must fire on their own lines.
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hits = {f["line"] for f in findings if f["rule_id"] == "TLS003"}
        with open(os.path.join(FIX, "rs_vuln.rs"), encoding="utf-8") as fh:
            lines = fh.readlines()
        vuln_lines = {
            i for i, line in enumerate(lines, 1)
            if "set_verify(SslVerifyMode::NONE)" in line
            or "fn verify_server_cert" in line
        }
        self.assertTrue(vuln_lines.issubset(hits),
                        f"TLS003 missing from fixture lines {sorted(vuln_lines - hits)}")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "TLS003"}, {"high"})

    def test_tls002_rust_version_pins(self):
        """Issue #841: TLS002 ported to Rust — openssl
        set_min/max_proto_version(Some(SslVersion::TLS1_0 | TLS1_1))
        fires, including a fully-qualified SslVersion path; TLS1_2 /
        TLS1_3 pins and a bare version mention outside a setter stay
        silent (rustls cannot negotiate TLS 1.0/1.1 at all, so there
        is no rustls pattern)."""
        code = (
            "use openssl::ssl::{SslConnector, SslMethod, SslVersion};\n"  # 1
            "fn main() {\n"                                                 # 2
            "    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();\n"  # 3
            "    builder.set_min_proto_version(Some(SslVersion::TLS1_0)).unwrap();\n"  # 4 TLS002
            "    builder.set_max_proto_version(Some(SslVersion::TLS1_1)).unwrap();\n"  # 5 TLS002
            "    builder.set_min_proto_version(Some(SslVersion::TLS1_1)).unwrap();\n"  # 6 TLS002
            "    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_0)).unwrap();\n"  # 7 TLS002
            "    builder.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();\n"  # 8 silent
            "    builder.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();\n"  # 9 silent
            "    let old = SslVersion::TLS1_0;\n"                           # 10 silent (no setter)
            "    let _ctx = builder.build();\n"                             # 11
            "}\n"                                                           # 12
        )
        findings = self._scan_source(code, ".rs")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        self.assertEqual(sorted(by_rule.get("TLS002", [])), [4, 5, 6, 7])
        flagged = {line for lines in by_rule.values() for line in lines}
        self.assertFalse(flagged & {1, 2, 3, 8, 9, 10, 11, 12},
                         f"clean lines flagged: {by_rule}")
        # Fixture lines marked TLS002 must fire on their own lines.
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hits = {f["line"] for f in findings if f["rule_id"] == "TLS002"}
        with open(os.path.join(FIX, "rs_vuln.rs"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if line.rstrip().endswith("// TLS002")
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"TLS002 missing from fixture lines {sorted(expected_lines - hits)}")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "TLS002"}, {"medium"})

    def test_clear001_rust(self):
        """CLEAR001 (issue #840): Rust plain-FTP `FtpStream::connect`
        fires — the issue's snippet, and the fully-qualified
        `suppaftp::FtpStream::connect` — while the explicit-TLS
        `connect_secure` (FTPS) and an SFTP session via ssh2 with a
        verified host key stay silent. The url here is a fixed
        literal, so SSRF001 stays silent on every line too."""
        code = (
            "use suppaftp::FtpStream;\n"                                # 1
            "fn main() {\n"                                             # 2
            "    let mut ftp = FtpStream::connect(\"ftp.example.com:21\").unwrap();\n"  # 3 CLEAR001
            "    ftp.login(\"user\", \"secret\").unwrap();\n"              # 4
            "    let mut ftp2 = suppaftp::FtpStream::connect(\"ftp.example.com:21\").unwrap();\n"  # 5 CLEAR001
            "    let mut ftps = FtpStream::connect_secure(\"ftp.example.com:21\").unwrap();\n"  # 6 silent (FTPS)
            "    ftps.login(\"user\", \"secret\").unwrap();\n"             # 7
            "    let tcp = std::net::TcpStream::connect(\"example.com:22\").unwrap();\n"  # 8
            "    let mut sess = ssh2::Session::new().unwrap();\n"      # 9 silent (SFTP)
            "    sess.handshake(&tcp).unwrap();\n"                      # 10
            "    let mut known_hosts = sess.knownhosts().unwrap();\n"   # 11
            "    known_hosts.read_file(\"known_hosts\").unwrap();\n"     # 12
            "    let (key, _) = sess.host_key().unwrap();\n"            # 13
            "    known_hosts.check(\"example.com\", key).unwrap();\n"     # 14
            "    let _ = (ftp2, ftps, sess);\n"                         # 15
            "}\n"                                                       # 16
        )
        findings = self._scan_source(code, ".rs")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        self.assertEqual(sorted(by_rule.get("CLEAR001", [])), [3, 5])
        flagged = {line for lines in by_rule.values() for line in lines}
        self.assertFalse(flagged & {1, 2, 4, 6, 7, 8, 9, 10, 11, 12, 13,
                                    14, 15, 16},
                         f"clean lines flagged: {by_rule}")
        # Fixture lines marked CLEAR001 must fire on their own line.
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hits = {f["line"] for f in findings if f["rule_id"] == "CLEAR001"}
        with open(os.path.join(FIX, "rs_vuln.rs"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if line.rstrip().endswith("// CLEAR001")
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"CLEAR001 missing from fixture lines {sorted(expected_lines - hits)}")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "CLEAR001"}, {"medium"})

    def test_ruby_path001(self):
        """PATH001 (issue #206): Ruby file sinks fire on a tainted path
        (variable, direct source, interpolation, concat, command-style
        and multi-line calls) and stay silent on fixed literals, an
        untainted variable, tainted file *contents* with a fixed path,
        single-quoted interpolation, comments, sinks named inside a
        string, '..' (PATH002's territory) and lookalike methods."""
        code = (
            "name = params[:file]\n"                            # 1
            "File.read(name)\n"                                 # 2 PATH001 high
            "File.open(params[:path], 'r').read\n"              # 3 PATH001 high
            "IO.read(params[:doc])\n"                           # 4 PATH001 high
            "send_file params[:download]\n"                     # 5 PATH001 high
            "File.write(params[:out], \"hello\")\n"              # 6 PATH001 high
            "File.foreach(params[:list]) { |l| puts l }\n"      # 7 PATH001 high
            "File.read(\"uploads/#{params[:name]}\")\n"          # 8 PATH001 high
            "File.read(\"uploads/\" + name)\n"                   # 9 PATH001 high
            "File.read(\n"                                      # 10 PATH001 high
            "  params[:path]\n"                                 # 11
            ")\n"                                               # 12
            "send_file(params[:dl], type: \"text/plain\")\n"     # 13 PATH001 high
            "File.read name\n"                                  # 14 PATH001 high
            "File.read(\"fixed/path.txt\")\n"                     # 15 silent (literal)
            "path = \"static\"\n"                                # 16
            "File.read(path)\n"                                  # 17 silent (untainted)
            "File.write(\"fixed.txt\", params[:data])\n"          # 18 silent (fixed path)
            "File.read('uploads/#{name}')\n"                    # 19 silent (single quotes)
            "File.read(\"a\" + \"b\")\n"                          # 20 silent (literals)
            "# File.read(params[:x])\n"                         # 21 silent (comment)
            "example = \"File.read(params[:x])\"\n"              # 22 silent (in string)
            "File.read(\"../\" + name)\n"                        # 23 silent (PATH002)
            "File.readable?(params[:x])\n"                      # 24 silent (predicate)
            "File.readlines(params[:x])\n"                      # 25 silent (not a sink)
        )
        findings = self._scan_source(code, ".rb")
        path_lines = {f["line"] for f in findings
                      if f["rule_id"] == "PATH001"}
        self.assertEqual(path_lines, {2, 3, 4, 5, 6, 7, 8, 9, 10, 13, 14},
                         "only tainted-path file sinks fire")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "PATH001"}, {"high"})
        self.assertEqual({f["line"] for f in findings}, path_lines,
                         "the snippet must produce no other findings")

    def test_upl001_ruby(self):
        """UPL001 (issue #296): Ruby uploads saved with no type check
        fire — File.binwrite / File.open("w") / File.write / IO.write
        / FileUtils.cp with an upload param (directly or via a local),
        and an ActiveStorage attach() of an upload param. Like the
        other UPL001 branches, the rule reports the first unvalidated
        upload in a file. A content_type check, a Marcel sniff, an
        extension allowlist, a read-mode File.open, a non-upload param
        and a commented-out upload stay silent. Fixture lines marked
        UPL001 fire too."""
        vuln = [
            # (snippet, expected UPL001 line)
            ("uploaded = params[:file]\n"
             "File.binwrite(\"public/uploads/x.bin\", uploaded.read)\n", 2),
            ("File.open(\"public/uploads/x.bin\", \"wb\") { |f| f.write(params[:file].read) }\n", 1),
            ("user.avatar.attach(params[:avatar])\n", 1),
            ("File.write(\"public/uploads/x.bin\", params[:file].read)\n", 1),
            ("uploaded = params[:file]\n"
             "IO.write(\"public/uploads/x.bin\", uploaded.read)\n", 2),
            ("uploaded = params[:file]\n"
             "FileUtils.cp(uploaded.path, \"public/uploads/x.bin\")\n", 2),
        ]
        for snippet, line in vuln:
            findings = self._scan_source(snippet, ".rb")
            upl_lines = {f["line"] for f in findings
                         if f["rule_id"] == "UPL001"}
            self.assertEqual(upl_lines, {line},
                             f"unvalidated Ruby upload must fire at "
                             f"line {line}: {snippet!r}")
            self.assertEqual({f["severity"] for f in findings
                              if f["rule_id"] == "UPL001"}, {"high"})
        silent = (
            "data = File.open(params[:file].path, \"r\").read\n"     # read mode
            "File.write(\"tmp/out.txt\", params[:data])\n"            # not an upload
            "Zip::File.open(\"uploads/a.zip\") { |z| puts z }\n"     # zip, not a save
            "# File.binwrite(\"public/uploads/x.bin\", uploaded.read)\n"  # comment
        )
        findings = self._scan_source(silent, ".rb")
        self.assertEqual([f for f in findings if f["rule_id"] == "UPL001"],
                         [], "non-upload saves must stay silent")
        # Validated uploads stay silent: each snippet carries its own
        # validation marker, so the file-wide marker gate suppresses it.
        validated = (
            "uploaded = params[:file]\n"
            "unless uploaded.content_type.in?(%w[image/jpeg image/png])\n"
            "  render plain: \"bad type\", status: :bad_request and return\n"
            "end\n"
            "File.binwrite(\"public/uploads/x.bin\", uploaded.read)\n",
            "uploaded = params[:file]\n"
            "type = Marcel::MimeType.for(uploaded)\n"
            "return head :bad_request unless %w[image/jpeg image/png].include?(type)\n"
            "File.binwrite(\"public/uploads/x.bin\", uploaded.read)\n",
            "uploaded = params[:file]\n"
            "ext = File.extname(uploaded.original_filename).downcase\n"
            "return head :bad_request unless %w[.jpg .png].include?(ext)\n"
            "File.binwrite(\"public/uploads/x.bin\", uploaded.read)\n",
        )
        for snippet in validated:
            findings = self._scan_source(snippet, ".rb")
            self.assertEqual(
                [f for f in findings if f["rule_id"] == "UPL001"], [],
                f"validated upload must stay silent: {snippet!r}")
        # Fixture lines marked UPL001 fire on their own line.
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        hits = {f["line"] for f in findings if f["rule_id"] == "UPL001"}
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# UPL001" in line
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"UPL001 missing from fixture lines {sorted(expected_lines - hits)}")

    def test_ruby_redos002_each_vulnerable_call(self):
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        redos_lines = {f["line"] for f in findings
                       if f["rule_id"] == "REDOS002"}
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# REDOS002" in line
        }
        self.assertTrue(expected_lines.issubset(redos_lines),
                        f"REDOS002 missing from fixture lines {sorted(expected_lines - redos_lines)}")
        self.assertGreaterEqual(len(redos_lines), 5,
                                "Ruby REDOS002 checks should catch each risky form")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "REDOS002"}, {"high"})

    def test_ruby_redos002(self):
        """REDOS002 (issue #294): Regexp.new / Regexp.compile built
        from user input fires (direct source, tainted variable,
        concatenation, #{...} interpolation) and stays silent on a
        fixed literal pattern, a Regexp.escape()-wrapped value,
        single-quoted '#{...}' (no interpolation), a comment, and a
        sink named inside a string."""
        code = (
            "pat = params[:q]\n"                                  # 1
            "Regexp.new(params[:q])\n"                            # 2 REDOS002 high
            "Regexp.new(pat)\n"                                   # 3 REDOS002 high
            "Regexp.compile(params[:q])\n"                        # 4 REDOS002 high
            "Regexp.new(\"prefix\" + params[:q])\n"                # 5 REDOS002 high
            "Regexp.new(\"prefix#{params[:q]}\")\n"                # 6 REDOS002 high
            "Regexp.new(\"^abc$\")\n"                             # 7 silent (literal)
            "Regexp.new(Regexp.escape(params[:q]))\n"             # 8 silent (escaped)
            "Regexp.new('prefix#{params[:q]}')\n"                 # 9 silent (single quotes)
            "# Regexp.new(params[:q])\n"                          # 10 silent (comment)
            "example = \"Regexp.new(params[:q])\"\n"              # 11 silent (in string)
        )
        findings = self._scan_source(code, ".rb")
        redos_lines = {f["line"] for f in findings
                       if f["rule_id"] == "REDOS002"}
        self.assertEqual(redos_lines, {2, 3, 4, 5, 6},
                         "only user-built Regexp.new/compile calls fire")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "REDOS002"}, {"high"})

    def test_path001_flask(self):
        """PATH001 (issue #487): Flask send_file / send_from_directory
        fire on a user-controlled path and stay silent on a fixed
        literal path, on a tainted base directory with a fixed
        filename, and without a Flask import."""
        _code, findings = scan(os.path.join(FIX, "path_py.py"))
        path_lines = {f["line"] for f in findings
                      if f["rule_id"] == "PATH001"}
        with open(os.path.join(FIX, "path_py.py"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# PATH001" in line
        }
        self.assertEqual(path_lines, expected_lines,
                         "Flask file sinks must fire exactly on the "
                         "marked lines")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "PATH001"}, {"high"})
        path2_lines = {f["line"] for f in findings
                       if f["rule_id"] == "PATH002"}
        expected2_lines = {
            i for i, line in enumerate(lines, 1)
            if "# PATH002" in line
        }
        self.assertEqual(path2_lines, expected2_lines,
                         "the '..' split must fire PATH002, not PATH001")
        # No Flask import anywhere: a local helper of the same name
        # stays silent even with a tainted argument.

        code = (
            "def send_file(path):\n"                            # 1
            "    return path\n"                                # 2
            "p = request.args.get('f')\n"                       # 3
            "send_file(p)\n"                                    # 4 silent
            "send_from_directory('/srv/files', p)\n"            # 5 silent
        )
        findings = self._scan_source(code, ".py")
        self.assertEqual(findings, [],
                         "Flask sinks without a Flask import must stay "
                         "silent")
        # With a Flask import: a tainted base directory with a fixed
        # filename stays silent, a fixed literal stays silent, and a
        # tainted filename fires.
        code = (
            "from flask import send_file, send_from_directory\n"  # 1
            "p = request.args.get('f')\n"                        # 2
            "send_from_directory(p, 'report.pdf')\n"             # 3 silent
            "send_file('static/report.pdf')\n"                   # 4 silent
            "send_from_directory('/srv/files', p)\n"             # 5 PATH001
        )
        findings = self._scan_source(code, ".py")
        path_lines = {f["line"] for f in findings
                      if f["rule_id"] == "PATH001"}
        self.assertEqual(path_lines, {5},
                         "only the tainted filename must fire")
        self.assertEqual({f["line"] for f in findings}, path_lines,
                         "the snippet must produce no other findings")

    def test_ruby_jwt002_interpolation_and_command_calls(self):
        code = (
            'plain = "JWT.decode(token, nil, false)"\n'
            'active = "#{JWT.decode(token, nil, false)}"\n'
            r'escaped = "\#{JWT.decode(token, nil, false)}"' + "\n"
            "JWT.decode token, nil, false\n"
        )
        findings = self._scan_source(code, ".rb")
        jwt_lines = {f["line"] for f in findings
                     if f["rule_id"] == "JWT002"}
        self.assertEqual(jwt_lines, {2, 4},
                         "only executable interpolations and command calls fire")

    def test_ruby_crlf001_bot_review_cases(self):
        # Bot-review follow-up on PR #338: concatenation, shorthand
        # interpolation, request-header copies, compound writes,
        # multiline/heredoc values must fire; clean concatenations,
        # validated picks, percent literals, literal words inside
        # interpolation, and sinks inside strings must stay silent.
        code = (
            'x = "clean"\n'
            '@path = params[:path]\n'
            'headers[\'A\'] = "prefix" + params[:x] + "suffix"\n'
            'headers[\'B\'] = "a" + x\n'
            'headers[\'C\'] = "a" + "b"\n'
            'headers[\'D\'] = "Hello #{ \'params\' }"\n'
            'headers[\'E\'] = "Hello #@path"\n'
            'headers[\'F\'] = %w[inline attachment].include?(params[:mode]) ? \'inline\' : \'attachment\'\n'
            'headers[\'G\'] = %(nosniff)\n'
            'headers[\'H\'] = request.headers[\'X-Orig\']\n'
            'headers[\'I\'] = "safe #{name}"\n'
            'example = "headers[\'J\'] = params[:x]"\n'
            'headers[\'K\'] ||= params[:x]\n'
            'headers[\'L\'] += params[:x]\n'
            'headers[\'M\'] =\n'
            '  params[:x]\n'
            'headers[\'N\'] = <<~NOTE\n'
            '  Hello #{params[:name]}\n'
            'NOTE\n'
            'headers[\'O\'] = "prefix" + x\n'
        )
        findings = self._scan_source(code, ".rb")
        crlf_lines = {f["line"] for f in findings
                      if f["rule_id"] == "CRLF001"}
        self.assertEqual(crlf_lines, {3, 7, 10, 13, 14, 15, 17},
                         "only tainted header values should fire")

    def test_php_crlf002_fixture_lines(self):
        """Issue #486: every CRLF002-marked line in mail_php.php fires
        CRLF002 (high), and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "mail_php.php"))
        crlf_lines = {f["line"] for f in findings
                      if f["rule_id"] == "CRLF002"}
        with open(os.path.join(FIX, "mail_php.php"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// CRLF002" in line
        }
        self.assertEqual(
            crlf_lines, expected_lines,
            "CRLF002 fixture lines mismatch: "
            f"missing {sorted(expected_lines - crlf_lines)}, "
            f"extra {sorted(crlf_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "CRLF002"}, {"high"})

    def test_php_crlf002_inline_cases(self):
        # Issue #486: tainted/concatenated/interpolated headers, a
        # direct superglobal, and CR/LF concatenated into $to must
        # fire; fixed literals, a reassignment to trusted data, a
        # source assigned after the call, literal CR/LF in $subject,
        # single-quoted '\\r\\n', method calls, longer function names,
        # and sinks named only in a comment or a string stay silent.
        code = (
            '<?php\n'
            '$from = $_GET["from"];\n'
            'mail("a@example.com", "Hi", "body", "From: " . $from);\n'
            'mail("a@example.com", "Hi", "body", $_REQUEST["h"]);\n'
            'mail("a@example.com", "Hi", "body", "Reply-To: " . $_COOKIE["rt"]);\n'
            '$to = $_GET["to"];\n'
            'mail($to . "\\r\\nBcc: x@example.com", "Hi", "body");\n'
            'mail("a@example.com", "Hi", "body", "From: noreply@example.com");\n'
            '$h = $_GET["h"];\n'
            '$h = "From: noreply@example.com";\n'
            'mail("a@example.com", "Hi", "body", $h);\n'
            'mail("a@example.com", "Hi", "body", $late);\n'
            '$late = $_GET["x"];\n'
            'mail($to, "Hi\\r\\nBcc: x@example.com", "body");\n'
            "mail($to . '\\r\\nBcc: x@example.com', \"Hi\", \"body\");\n"
            '$obj->mail("a", "b", "c", $_GET["h"]);\n'
            'send_mail("a", "b", "c", $_GET["h"]);\n'
            '// mail("a", "b", "c", $_GET["h"]);\n'
            '$note = "mail(\\"a\\", \\"b\\", \\"c\\", $_GET[\\"h\\"])";\n'
        )
        findings = self._scan_source(code, ".php")
        crlf_lines = {f["line"] for f in findings
                      if f["rule_id"] == "CRLF002"}
        self.assertEqual(crlf_lines, {3, 4, 5, 7},
                         "only user-controlled mail() arguments should fire")

    def test_ruby_jwt002_limits_options_to_key_and_algorithm_values(self):
        code = (
            "JWT.decode(token, key, true, algorithm: 'HS256', aud: 'none')\n"
            "JWT.decode(token, key, true, algorithm: 'HS256', aud: 'secret')\n"
            "JWT.decode(token, key, true, algorithms: ['HS256', 'none'])\n"
            "JWT.decode(token, key, true, algorithms: %w[HS256 none])\n"
            "JWT.decode(token, 'secret', true, algorithm: 'HS256')\n"
        )
        findings = self._scan_source(code, ".rb")
        jwt_lines = {f["line"] for f in findings
                     if f["rule_id"] == "JWT002"}
        self.assertEqual(jwt_lines, {3, 4, 5},
                         "only an insecure algorithm or key should fire")

    def test_ruby_jwt002_multiline_nested_algorithm_list(self):
        code = (
            "JWT.decode(token, key, true, algorithms: [\n"
            "  allowed[0],\n"
            "  'none'\n"
            "])\n"
        )
        findings = self._scan_source(code, ".rb")
        self.assertEqual([f["rule_id"] for f in findings], ["JWT002"])

    def test_ruby_jwt002_ignores_block_comments_and_lookup_labels(self):
        code = (
            "=begin\n"
            "JWT.decode(token, nil, false)\n"
            "JWT.decode(token, key, true, algorithms: ['none'])\n"
            "=end\n"
            "JWT.decode(token, keys['secret'], true, algorithm: 'HS256')\n"
            "JWT.decode(token, 'secret', true, algorithm: 'HS256')\n"
        )
        findings = self._scan_source(code, ".rb")
        jwt_lines = {f["line"] for f in findings
                     if f["rule_id"] == "JWT002"}
        self.assertEqual(jwt_lines, {6})

    def test_ruby_jwt002_disabled_verify_with_nested_token_expression(self):
        findings = self._scan_source(
            "JWT.decode(token.strip(), nil, false)\n", ".rb")
        self.assertEqual([f["rule_id"] for f in findings], ["JWT002"])

    def test_ruby_jwt002_does_not_scan_unbalanced_heredoc_or_regex_quotes(self):
        samples = (
            ("message = <<~TXT\n"
             "  don't JWT.decode(token, nil, false) in this body\n"
            "TXT\n"
             "JWT.decode(token, nil, false)\n", 4),
            ("value =~ /don't JWT.decode(token, nil, false) in this pattern/\n"
             "JWT.decode(token, nil, false)\n", 2),
        )
        for code, expected_line in samples:
            with self.subTest(expected_line=expected_line):
                findings = self._scan_source(code, ".rb")
                self.assertEqual([f["rule_id"] for f in findings], ["JWT002"])
                self.assertEqual(findings[0]["line"], expected_line)

    def test_ruby_jwt002_masks_complete_heredoc_bodies(self):
        samples = (
            ("message = <<~TXT\n"
             "first body line\n"
             "JWT.decode(token, nil, false)\n"
             "TXT\n", None),
            ("message = <<~'TXT'\n"
             "#{JWT.decode(token, nil, false)}\n"
             "TXT\n", None),
            ("tokens<<token\n"
             "JWT.decode(token, nil, false)\n", 2),
        )
        for code, expected_line in samples:
            with self.subTest(expected_line=expected_line):
                findings = self._scan_source(code, ".rb")
                jwt_lines = [f["line"] for f in findings
                             if f["rule_id"] == "JWT002"]
                self.assertEqual(
                    jwt_lines, [] if expected_line is None else [expected_line])

    def test_ruby_jwt002_reports_live_heredoc_interpolation_only(self):
        code = (
            "message = <<~TXT\n"
            "plain body text JWT.decode(token, nil, false)\n"
            "#{JWT.decode(token, nil, false)}\n"
            "TXT\n"
            "message = <<~'SINGLE'\n"
            "#{JWT.decode(token, nil, false)}\n"
            "SINGLE\n"
        )
        findings = self._scan_source(code, ".rb")
        self.assertEqual(
            [finding["line"] for finding in findings
             if finding["rule_id"] == "JWT002"],
            [3],
        )

    def test_ruby_jwt002_matches_constant_case_and_command_modifiers(self):
        code = (
            "jwt.decode(token, nil, false)\n"
            "JWT.decode token, nil, false if token\n"
            "JWT.decode token, nil, false unless token.nil?\n"
            "JWT.decode token, nil, false rescue nil\n"
            "JWT.decode token, key, true,\n"
            "  algorithm: 'none'\n"
            "::JWT.decode(token, nil, false)\n"
            "JWT.decode token, nil, false\n"
            "unrelated = true\n"
        )
        findings = self._scan_source(code, ".rb")
        self.assertEqual(
            [finding["line"] for finding in findings
             if finding["rule_id"] == "JWT002"],
            [2, 3, 4, 5, 7, 8],
            "match Ruby constants, strip statement modifiers, and continue "
            "command calls after a trailing comma",
        )

    def test_sarif_output(self):
        code, sarif = scan_sarif(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(code, 1)
        self.assertEqual(sarif["version"], "2.1.0")
        driver = sarif["runs"][0]["tool"]["driver"]
        rules = driver["rules"]
        results = sarif["runs"][0]["results"]
        self.assertTrue(results, "SARIF has no results")
        self.assertTrue(all("ruleId" in r for r in results))
        # every rule carries full metadata, not just the ones that fired
        self.assertEqual(len(rules), 127, "SARIF should list all 127 rules")
        self.assertEqual(len({r["id"] for r in rules}), 127,
                         "SARIF rule IDs must be unique")
        for rule in rules:
            with self.subTest(rule=rule["id"]):
                for key in ("shortDescription", "fullDescription",
                            "help", "helpUri", "defaultConfiguration"):
                    self.assertIn(key, rule,
                                  f"{rule['id']}: missing {key}")
                self.assertTrue(
                    rule["shortDescription"]["text"].strip(),
                    f"{rule['id']}: empty shortDescription")
                self.assertTrue(
                    rule["fullDescription"]["text"].strip(),
                    f"{rule['id']}: empty fullDescription")
                self.assertTrue(rule["help"]["text"].strip(),
                                f"{rule['id']}: empty help")
                self.assertEqual(
                    rule["helpUri"],
                    "https://github.com/loophalt/loophalt#rule-"
                    + rule["id"].lower())
                self.assertIn(rule["defaultConfiguration"]["level"],
                              ("error", "warning"))
                self.assertIn(rule["properties"]["severity"],
                              ("critical", "high", "medium"))
        rule_ids = {r["id"] for r in rules}
        self.assertTrue(all(r["ruleId"] in rule_ids for r in results),
                        "a result references a rule missing from rules")

    def test_annotations_output(self):
        """Issue #27: --format annotations emits one workflow command
        per finding — ::error for critical/high, ::warning for medium —
        with workflow-command escaping, and exit code unchanged."""
        code, lines = scan_annotations(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(code, 1)
        # 120 = 74 before the SEC007 fixture block (issue #571) plus
        # the five findings that block adds, plus the four MASS001
        # findings (issue #364), plus the nine findings the issue #222
        # fixture lines add: SEC001 (high) on the api_key assignment,
        # SSRF001 (high) on the tainted-URL line, three SEC007 (medium)
        # findings, four MASS001 (high) findings on the
        # **request.form.to_dict(), .update(request.json),
        # .objects.create(**request.POST) and **data lines, and eight
        # PATH001 + one SSRF001 (all high) from #222, plus the four
        # LOG002 (medium) findings from the issue #572 fixture lines
        # (two from #687, two from this PR), plus the two LIB001 (high)
        # findings from the issue #723 fixture lines, plus the seven
        # DISP001 (high) findings from the issue #359 fixture lines,
        # plus the eight high findings (four XSS005, four XSS006) from
        # the issue #849 fixture lines, plus the four DOS001 (medium)
        # findings from the issue #916 port (three new fixture lines
        # and the pre-existing request.data line), plus the two SES001
        # (medium) findings from the issue #927 Django login lines,
        # plus the CMD002 finding the issue #389 `global` fixture
        # line adds.
        self.assertEqual(len(lines), 120)
        errors = [l for l in lines if l.startswith("::error ")]
        warnings = [l for l in lines if l.startswith("::warning ")]
        self.assertEqual(len(errors), 82)
        self.assertEqual(len(warnings), 38)
        for line in lines:
            self.assertRegex(
                line,
                r"^::(error|warning) file=[^,]+,line=\d+,title=[A-Z0-9]+::.+",
                f"malformed annotation line: {line!r}")
        # exact line for a known fixture finding, including % escaping
        fixture = os.path.join(FIX, "py_vuln.py")
        self.assertIn(
            f"::error file={fixture},line=20,title=SQLI002::"
            "SQL injection via string formatting (Python) — "
            "cursor.execute(\"SELECT * FROM orders WHERE id = %25s\" %25 oid)"
            "  # SQLI002 %25 format",
            lines)
        # medium findings become ::warning, e.g. DBG001
        self.assertIn(
            f"::warning file={fixture},line=93,title=DBG001::"
            "Debug mode enabled — app.run(debug=True)  # DBG001",
            lines)
        # no unescaped % may survive: every % starts %25, %0D or %0A
        for line in lines:
            self.assertIsNone(
                re.search(r"%(?!25|0D|0A)", line),
                f"unescaped % in annotation line: {line!r}")
        # annotations replace the human report, not duplicate it
        self.assertFalse(any("Loophalt found" in l for l in lines))

    def test_annotations_severity_filter(self):
        """Issue #27: --severity filters annotations like the human
        report, and the exit code still reflects critical/high."""
        code, lines = scan_annotations(os.path.join(FIX, "py_vuln.py"),
                                       "--severity", "high")
        self.assertEqual(code, 1)
        # 82: 49 before either block plus two high findings from the
        # SEC007 block (SEC001 on the api_key assignment, SSRF001 on the
        # tainted-URL line), four high MASS001 findings (issue #364),
        # nine high findings from the issue #222 lines (eight
        # PATH001, one SSRF001), two high LIB001 findings from the
        # issue #723 lines, seven high DISP001 findings
        # (issue #359), plus eight high findings from the issue #849
        # lines (four XSS005, four XSS006), plus one critical
        # CMD002 finding from the issue #389 `global` fixture line.
        self.assertEqual(len(lines), 82)
        self.assertFalse(any(l.startswith("::warning ") for l in lines))

    def test_severity_filters_whole_run(self):
        """Issue #71: --severity is the minimum severity for the whole
        run — console, JSON/SARIF reports, summary counts, baseline
        records and the exit code all see the same filtered findings,
        so they can never contradict each other. (The same single
        filter also covers #199: --write-baseline records only what
        survives the filter.)"""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"\n'
                         "app.run(debug=True)\n")
            # --severity critical: nothing survives (SEC001 is high,
            # DBG001 medium), so the console says clean, the JSON
            # report is empty, the summary is all zeros and the exit
            # code is 0 — before the fix the exit code was 1.
            proc, data = run_scan_full(d, "--severity", "critical")
            self.assertEqual(proc.returncode, 0,
                             "console said clean but the exit code was 1")
            self.assertIn("No loophalts found", proc.stdout)
            self.assertEqual(data["findings"], [],
                             "JSON still listed sub-critical findings")
            self.assertEqual(data["summary"]["high"], 0)
            self.assertEqual(data["summary"]["medium"], 0)
            # SARIF agrees: no results at --severity critical.
            with tempfile.NamedTemporaryFile(suffix=".sarif",
                                            delete=False) as tmp:
                sarif_path = tmp.name
            try:
                run_scan_full(d, "--severity", "critical",
                              "--sarif", sarif_path)
                with open(sarif_path) as fh:
                    sarif = json.load(fh)
                self.assertEqual(sarif["runs"][0]["results"], [],
                                 "SARIF still listed sub-critical findings")
            finally:
                os.unlink(sarif_path)
            # --severity high: only SEC001 survives, everywhere.
            proc, data = run_scan_full(d, "--severity", "high")
            self.assertEqual(proc.returncode, 1,
                             "SEC001 is high, so the exit code must be 1")
            self.assertEqual(rule_ids(data["findings"]), {"SEC001"},
                             "JSON kept the medium DBG001 finding")
            self.assertEqual(data["summary"]["high"], 1)
            self.assertEqual(data["summary"]["medium"], 0)
            # --write-baseline records only what survives the filter.
            baseline_path = os.path.join(d, "bl.json")
            proc, _data = run_scan_full(
                d, "--severity", "high", "--write-baseline", baseline_path)
            self.assertEqual(proc.returncode, 0)
            with open(baseline_path) as fh:
                baseline = json.load(fh)
            self.assertEqual(
                [e["rule_id"] for e in baseline["entries"]], ["SEC001"],
                "--write-baseline recorded findings below --severity")

    def test_annotations_flag_alias(self):
        """Issue #27: --annotations is shorthand for --format annotations."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan",
             os.path.join(FIX, "py_vuln.py"),
             "--annotations", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        _code, lines = scan_annotations(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout.splitlines(), lines)

    def test_annotation_escaping(self):
        """Issue #27: workflow-command escaping escapes % first, so the
        % introduced by later steps is not double-escaped."""
        sys.path.insert(0, ROOT)
        import loophalt
        self.assertEqual(
            loophalt._escape_workflow_data("100% sure\r\nnext"),
            "100%25 sure%0D%0Anext")
        self.assertEqual(
            loophalt._escape_workflow_property("a:b,c%d"),
            "a%3Ab%2Cc%25d")
        self.assertEqual(
            loophalt._escape_workflow_property("%3A"), "%253A")
        finding = loophalt.Finding(
            "SEC002", "high", "Hardcoded password", "we,ird:path.py", 3,
            "x = 100% ok", "why", "fix")
        self.assertEqual(
            loophalt.annotation_line(finding),
            "::error file=we%2Cird%3Apath.py,line=3,title=SEC002::"
            "Hardcoded password — x = 100%25 ok")

    def test_sarif_structure_validation(self):
        """Issue #50: write_sarif output is structurally valid SARIF
        2.1.0 — driver metadata, unique rules covering every firing
        rule, valid levels and messages, and regions inside the scanned
        files' bounds — checked over a multi-language fixture scan."""
        fixtures = ["py_vuln.py", "js_vuln.js", "ts_vuln.ts",
                    "go_vuln.go", "php_vuln.php"]
        all_fired = set()
        for name in fixtures:
            with self.subTest(fixture=name):
                code, sarif = scan_sarif(os.path.join(FIX, name))
                self.assertEqual(code, 1,
                                 f"{name}: SARIF scan should exit 1")
                all_fired |= validate_sarif(sarif, self)
        families = {rid.rstrip("0123456789") for rid in all_fired}
        self.assertGreaterEqual(
            len(all_fired), 40,
            "multi-language SARIF scan fired too few rules: "
            f"{sorted(all_fired)}")
        self.assertGreaterEqual(
            len(families), 10,
            "multi-language SARIF scan covered too few rule families: "
            f"{sorted(families)}")

    def test_sarif_structure_validation_rejects_broken(self):
        """Issue #50: the structural validator is load-bearing — it must
        reject a SARIF document with a required field removed."""
        _code, sarif = scan_sarif(os.path.join(FIX, "py_vuln.py"))
        fired = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        first_fired = sorted(fired)[0]

        bad_docs = []

        doc = copy.deepcopy(sarif)
        doc.pop("$schema")
        bad_docs.append(("missing $schema", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["message"] = {"text": ""}
        bad_docs.append(("empty result message", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["level"] = "fatal"
        bad_docs.append(("invalid result level", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["startLine"] = 99999
        bad_docs.append(("startLine past end of file", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["tool"]["driver"]["rules"] = [
            r for r in doc["runs"][0]["tool"]["driver"]["rules"]
            if r["id"] != first_fired]
        bad_docs.append(("driver rules missing a firing rule", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["tool"]["driver"]["rules"].append(
            copy.deepcopy(doc["runs"][0]["tool"]["driver"]["rules"][0]))
        bad_docs.append(("duplicate rule id in driver rules", doc))

        # Sourcery follow-up to PRs #65/#67: bool is an int subclass,
        # so True/1.5 coordinates must be rejected by a strict type
        # check, and endColumn must be bounded like startColumn.
        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["startLine"] = True
        bad_docs.append(("startLine is a bool", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["startColumn"] = 1.5
        bad_docs.append(("startColumn is a float", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["endLine"] = True
        bad_docs.append(("endLine is a bool", doc))

        doc = copy.deepcopy(sarif)
        doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]["endColumn"] = True
        bad_docs.append(("endColumn is a bool", doc))

        doc = copy.deepcopy(sarif)
        region = doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]
        region["startColumn"] = 5
        region["endLine"] = region["startLine"]
        region["endColumn"] = 2
        bad_docs.append(("endColumn before startColumn", doc))

        doc = copy.deepcopy(sarif)
        region = doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]
        region["endLine"] = region["startLine"]
        region["endColumn"] = 99999
        bad_docs.append(("endColumn past end of line", doc))

        for label, doc in bad_docs:
            with self.subTest(case=label):
                with self.assertRaises(AssertionError):
                    validate_sarif(doc, self)

        # a well-formed region carrying all four coordinates validates
        doc = copy.deepcopy(sarif)
        region = doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["region"]
        uri = doc["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"]["artifactLocation"]["uri"]
        with open(uri, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        start_line = region["startLine"]
        region["startColumn"] = 1
        region["endLine"] = start_line
        region["endColumn"] = len(lines[start_line - 1]) + 1
        validate_sarif(doc, self)

    def test_sarif_zero_findings_full_rules(self):
        """A clean scan (0 results) still lists all 127 rules with full        descriptions and help links (issue #7), and the empty document
        validates — zero results is a valid SARIF document, not a
        defect (Sourcery follow-up to PRs #65/#67)."""
        code, sarif = scan_sarif(os.path.join(FIX, "py_clean.py"))
        self.assertEqual(code, 0)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(sarif["runs"][0]["results"], [])
        validate_sarif(sarif, self)
        self.assertEqual(len(rules), 127)
        self.assertTrue(all(
            r.get("fullDescription", {}).get("text", "").strip()
            and r.get("help", {}).get("text", "").strip()
            and r.get("helpUri", "").startswith(
                "https://github.com/loophalt/loophalt#rule-")
            for r in rules),
            "0-finding SARIF must still carry full rule metadata")

    def test_sarif_uri_percent_encodes_spaces(self):
        """Sourcery follow-up to PRs #65/#67: a finding in a path with
        spaces gets a percent-encoded SARIF uri (%20, no literal
        space), and the validator still opens the file it names."""
        with tempfile.TemporaryDirectory() as d:
            spaced = os.path.join(d, "dir with spaces")
            os.mkdir(spaced)
            with open(os.path.join(spaced, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"\n')
            code, sarif = scan_sarif(spaced)
            self.assertEqual(code, 1)
            uris = [loc["physicalLocation"]["artifactLocation"]["uri"]
                    for r in sarif["runs"][0]["results"]
                    for loc in r["locations"]]
            self.assertTrue(uris, "SARIF has no result locations")
            for uri in uris:
                self.assertIn("%20", uri,
                              f"uri is not percent-encoded: {uri}")
                self.assertNotIn(" ", uri,
                                 f"uri has a literal space: {uri}")
            validate_sarif(sarif, self)

    def test_sarif_validates_long_line_snippet(self):
        """Sourcery follow-up to PRs #65/#67: a finding on a line over
        100 chars still validates — the emitted snippet is truncated
        by snippet_of, so the validator must compare against the
        truncated form, not the raw source line."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                # a realistic secret value, padded with a comment so
                # the finding's line runs past 100 chars
                fh.write('API_KEY = "xK7mN2pQ9rT4vW8yZ1aB3cD5eF6gH0j"'
                         "  # padding to push this line well past one "
                         "hundred characters in total length\n")
            code, sarif = scan_sarif(os.path.join(d, "app.py"))
            self.assertEqual(code, 1)
            self.assertTrue(sarif["runs"][0]["results"])
            snippet = sarif["runs"][0]["results"][0]["locations"][0][
                "physicalLocation"]["region"]["snippet"]["text"]
            self.assertTrue(snippet.endswith("..."),
                            "long-line snippet was not truncated")
            validate_sarif(sarif, self)

    def test_sarif_help_uris_match_readme(self):
        """Every SARIF helpUri fragment has a matching named anchor in
        the README rules table, so the links actually land on the rule."""
        _code, sarif = scan_sarif(os.path.join(FIX, "py_clean.py"))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        with open(os.path.join(ROOT, "README.md")) as fh:
            readme = fh.read()
        anchors = set(re.findall(r'<a name="(rule-[a-z0-9]+)">', readme))
        missing = [r["id"] for r in rules
                   if "rule-" + r["id"].lower() not in anchors]
        self.assertFalse(missing,
                         f"README has no anchor for: {missing}")

    def test_sarif_custom_rule_has_no_dead_help_uri(self):
        """Issue #379: a custom rule has no README anchor, so its
        SARIF card must not carry a helpUri pointing at one, and its
        JSON finding must not carry an empty-string cwe; built-in
        rules in the same report keep their helpUri."""
        cfg = {"custom_rules": [{
            "id": "ACME001", "severity": "high",
            "languages": ["py"],
            "pattern": r"acme_(exec|eval)\s*\(",
            "title": "Banned acme exec helper",
            "why": "acme_exec runs its argument as code.",
            "fix": "Use the safe acme.run() helper instead."}]}
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(FIX, "custom_rule_vuln.py"),
                        os.path.join(d, "app.py"))
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump(cfg, fh)
            _code, findings = scan(d)
            acme = [f for f in findings if f["rule_id"] == "ACME001"]
            self.assertEqual(len(acme), 1,
                             f"ACME001 should fire once: {findings}")
            self.assertNotIn(
                "cwe", acme[0],
                "custom-rule JSON finding must not carry an empty cwe")
            _code, sarif = scan_sarif(d)
            rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            card = [r for r in rules if r["id"] == "ACME001"]
            self.assertEqual(len(card), 1,
                             "SARIF should carry one ACME001 rule card")
            self.assertTrue(card[0]["properties"]["custom"])
            self.assertNotIn(
                "helpUri", card[0],
                "custom-rule SARIF card must not link at a dead "
                "README anchor")
            builtin = [r for r in rules if r["id"] != "ACME001"]
            self.assertTrue(all("helpUri" in r for r in builtin),
                            "built-in rules must keep their helpUri")
            with open(os.path.join(ROOT, "README.md")) as fh:
                readme = fh.read()
            anchors = set(re.findall(r'<a name="(rule-[a-z0-9]+)">',
                                     readme))
            dead = [r["id"] for r in rules
                    if "helpUri" in r
                    and "rule-" + r["id"].lower() not in anchors]
            self.assertFalse(dead, f"dead helpUri anchors: {dead}")

    def test_readme_rule_severities_match_explain(self):
        """README rule-table severities match `--explain` for every rule
        (issue #169), so the table cannot drift from the scanner again."""
        with open(os.path.join(ROOT, "README.md")) as fh:
            readme = fh.read()
        table = dict(re.findall(
            r'\| <a name="rule-[a-z0-9]+"></a>([A-Z]+\d{3}) \| (\w+) \|',
            readme))
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        ids = sorted(set(re.findall(r"\b[A-Z]+\d{3}\b", proc.stdout)))
        self.assertEqual(sorted(table), ids,
                         "README rule table and --rules disagree on rule IDs")
        mismatches = []
        for rid in ids:
            exp = subprocess.run(
                [sys.executable, SCANNER, "scan", "--explain", rid],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(exp.returncode, 0,
                             f"--explain {rid} must exit 0")
            sev = re.search(r"Severity:\s*(\w+)", exp.stdout)
            self.assertIsNotNone(sev,
                                 f"--explain {rid} printed no Severity line")
            if table[rid].lower() != sev.group(1).lower():
                mismatches.append(
                    f"{rid}: README says {table[rid]}, "
                    f"--explain says {sev.group(1)}")
        self.assertFalse(
            mismatches,
            "README severities drifted from --explain:\n"
            + "\n".join(mismatches))

    def test_fix_dry_does_not_modify(self):
        target = os.path.join(FIX, "py_vuln.py")
        with open(target, "rb") as fh:
            before = fh.read()
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", target,
             "--fix-dry", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(target, "rb") as fh:
            after = fh.read()
        self.assertEqual(before, after, "--fix-dry modified the file!")
        self.assertIn("---", proc.stdout,
                      "--fix-dry printed no diff suggestions")

    def test_fix_dry_cry001_keeps_variable_name(self):
        src = ("import hashlib\n"
               "md5_hash = hashlib.md5(password.encode()).hexdigest()\n"
               "store_user(username, md5_hash)\n")
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "a.py")
            with open(target, "w") as fh:
                fh.write(src)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--fix-dry", "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
        self.assertNotIn("sha256_hash", proc.stdout,
                         "--fix-dry renamed the hash variable:\n" + proc.stdout)
        self.assertIn("md5_hash = hashlib.sha256(password.encode())",
                      proc.stdout,
                      "--fix-dry did not suggest hashlib.md5 -> hashlib.sha256")

    def test_fix_dry_cry001_renames_only_function_refs(self):
        cases = {
            "a.py": ("import hashlib\n"
                     "self.md5 = hashlib.md5(password)\n"
                     "use(self.md5)\n",
                     "self.md5 = hashlib.sha256(password)"),
            "a.go": ("package main\n"
                     "func f() {\n"
                     "\th := md5.New(); h.Write([]byte(password))\n"
                     "}\n",
                     "h := sha256.New(); h.Write([]byte(password))"),
        }
        for name, (src, expected) in cases.items():
            with tempfile.TemporaryDirectory() as tmpdir:
                target = os.path.join(tmpdir, name)
                with open(target, "w") as fh:
                    fh.write(src)
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", target,
                     "--fix-dry", "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
            self.assertIn(expected, proc.stdout,
                          f"--fix-dry did not rewrite {name} correctly:\n"
                          + proc.stdout)

    def test_fix_dry_cry001_cry002_aliased_hashlib_and_no_empty_section(self):
        # #575: aliased hashlib imports (import hashlib as h) rewrite cleanly,
        # and unrewritable method calls (helper.md5) never emit empty ### headers.
        cases = [
            ("alias_md5.py",
             "import hashlib as h\n"
             'h.md5(b"pw:" + password.encode()).hexdigest()\n',
             'h.sha256(b"pw:" + password.encode()).hexdigest()',
             True),
            ("alias_sha1.py",
             "import hashlib as hl\n"
             'hl.sha1(b"pw:" + password.encode()).hexdigest()\n',
             'hl.sha256(b"pw:" + password.encode()).hexdigest()',
             True),
            ("unaliased_attr.py",
             'helper.md5(b"pw:" + password.encode())\n',
             None,
             False),
        ]
        for name, src, expected_line, expects_section in cases:
            with tempfile.TemporaryDirectory() as tmpdir:
                target = os.path.join(tmpdir, name)
                with open(target, "w") as fh:
                    fh.write(src)
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", target,
                     "--fix-dry", "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
            if expects_section:
                self.assertIn(expected_line, proc.stdout, proc.stdout)
                self.assertIn("+++", proc.stdout, proc.stdout)
            else:
                self.assertIn("No safe mechanical fixes suggested",
                              proc.stdout, proc.stdout)
                self.assertNotIn("### CRY", proc.stdout, proc.stdout)

    def test_fix_dry_iac_and_more(self):
        """Wave C (giants study): --fix-dry suggestions for the IaC
        rules, TLS002 version pins and PERM001 mode tightening."""
        cases = {
            "a.tf": ('storage_encrypted = false\n',
                     "storage_encrypted = true"),
            "b.tf": ('  acl    = "public-read"\n',
                     'acl    = "private"'),
            "a.yaml": ("            privileged: true\n",
                       "privileged: false"),
            "b.yaml": ("            allowPrivilegeEscalation: true\n",
                       "allowPrivilegeEscalation: false"),
            "c.yaml": ("      hostNetwork: true\n",
                       "hostNetwork: false"),
            "a.go": ("package main\n"
                     "var cfg = &tls.Config{MinVersion: tls.VersionTLS10}\n",
                     "MinVersion: tls.VersionTLS12"),
            "a.cs": ("ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;\n",
                     "SecurityProtocolType.Tls12"),
            "a.py": ("import os\nos.chmod('f', 0o777)\n",
                     "os.chmod('f', 0o755)"),
        }
        for name, (src, expected) in cases.items():
            with tempfile.TemporaryDirectory() as tmpdir:
                target = os.path.join(tmpdir, name)
                with open(target, "w") as fh:
                    fh.write(src)
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", target,
                     "--fix-dry", "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
            self.assertIn(expected, proc.stdout,
                          f"--fix-dry missing suggestion for {name}:\n"
                          + proc.stdout)

    def test_fix_dry_issue_145(self):
        """#145: --fix-dry suggestions for RAND004, TLS003, COOKIE001
        and JWT002 — each case asserts the exact suggested line."""
        cases = {
            "a.php": ("$token = mt_rand(0, 999999);\n",
                      "$token = random_int(0, 999999);"),
            "b.php": ("$otp = rand(100000, 999999);\n",
                      "$otp = random_int(100000, 999999);"),
            "c.py": ("ctx.verify_mode = ssl.CERT_NONE\n",
                     "ctx.verify_mode = ssl.CERT_REQUIRED"),
            "d.py": ("ctx.check_hostname = False\n",
                     "ctx.check_hostname = True"),
            "e.py": ("ctx = ssl._create_unverified_context()\n",
                     "ctx = ssl.create_default_context()"),
            "f.js": ("const opts = { strictSSL: false };\n",
                     "const opts = { strictSSL: true };"),
            "g.js": ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
                     "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';"),
            "h.php": ("curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);\n",
                      "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);"),
            "i.php": ("$opts = ['verify' => false];\n",
                      "$opts = ['verify' => true];"),
            "j.py": ("SESSION_COOKIE_HTTPONLY = False\n",
                     "SESSION_COOKIE_HTTPONLY = True"),
            "k.php": ("setcookie('session', $sid, ['httponly' => false]);\n",
                      "setcookie('session', $sid, ['httponly' => true]);"),
            "l.php": ("setcookie('session', $sid, ['httponly' => true, "
                      "'secure' => false]);\n",
                      "setcookie('session', $sid, ['httponly' => true, "
                      "'secure' => true]);"),
            "m.py": ('resp.set_cookie("session", "abc123")\n',
                     'resp.set_cookie("session", "abc123", httponly=True)'),
            "r.py": ('resp.set_cookie("session", "abc123", httponly=True, '
                     'secure=False)\n',
                     'resp.set_cookie("session", "abc123", httponly=True, '
                     'secure=True)'),
            "n.py": ('payload = jwt.decode(tok, "secret", '
                     'algorithms=["none"])\n',
                     'payload = jwt.decode(tok, os.environ["JWT_SECRET"], '
                     'algorithms=["HS256"])'),
            "o.js": ("const t = jwt.verify(token, 'secret', "
                     "{ algorithms: ['HS256'] });\n",
                     "const t = jwt.verify(token, process.env.JWT_SECRET, "
                     "{ algorithms: ['HS256'] });"),
            "p.php": ("$t = JWT::encode($payload, 'secret', 'HS256');\n",
                      "$t = JWT::encode($payload, getenv('JWT_SECRET'), "
                      "'HS256');"),
            "q.py": ('data = jwt.decode(tok, key, '
                     'options={"verify_signature": False})\n',
                     'data = jwt.decode(tok, key, '
                     'options={"verify_signature": True})'),
            "s.rb": ("resp = HTTParty.get(url, verify: false)\n",
                     "resp = HTTParty.get(url, verify: true)"),
            "t.rb": ("body = URI.open(url, ssl_verify_mode: "
                     "OpenSSL::SSL::VERIFY_NONE).read\n",
                     "body = URI.open(url, ssl_verify_mode: "
                     "OpenSSL::SSL::VERIFY_PEER).read"),
        }
        for name, (src, expected) in cases.items():
            with tempfile.TemporaryDirectory() as tmpdir:
                target = os.path.join(tmpdir, name)
                with open(target, "w") as fh:
                    fh.write(src)
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", target,
                     "--fix-dry", "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
            self.assertIn(expected, proc.stdout,
                          f"--fix-dry missing suggestion for {name}:\n"
                          + proc.stdout)

    def test_fix_dry_issue_145_no_arg_rand(self):
        # random_int() with no arguments is a fatal error, so a bare
        # rand() for a token must get no suggestion at all. (The
        # finding's own "fix:" text mentions random_int, so assert on
        # the dry-run summary line instead of the word itself.)
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "a.php")
            with open(target, "w") as fh:
                fh.write("$token = rand();\n")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--fix-dry", "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
        self.assertIn("No safe mechanical fixes suggested",
                      proc.stdout,
                      "--fix-dry suggested a fix for bare rand():\n"
                      + proc.stdout)

    def test_fix_dry_issue_145_fixtures(self):
        """#145: the same four rules produce correct diffs on the
        shipped vulnerable fixtures."""
        cases = {
            "v2_vuln.php": [
                "$otp = random_int(100000, 999999);",
                "curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);",
                "setcookie('session', $sid, ['httponly' => true]);",
                "setcookie('session', $sid, ['httponly' => true, "
                "'secure' => true]);",
            ],
            "v2_vuln.py": [
                "ctx.verify_mode = ssl.CERT_REQUIRED",
                "ctx.check_hostname = True",
                'resp.set_cookie("session", "abc123", httponly=True)',
                'resp.set_cookie("session", "abc123", httponly=True, '
                'secure=True)',
            ],
            "v2_vuln.js": [
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
            ],
            "php_vuln.php": [
                "$token = random_int(0, 999999);",
                "$weakToken = JWT::encode($payload, "
                "getenv('JWT_SECRET'), 'HS256');",
            ],
            "py_vuln.py": [
                'payload = jwt.decode(tok, os.environ["JWT_SECRET"], '
                'algorithms=["HS256"])',
            ],
        }
        for name, expected_lines in cases.items():
            target = os.path.join(FIX, name)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--fix-dry", "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            for expected in expected_lines:
                self.assertIn(expected, proc.stdout,
                              f"--fix-dry missing suggestion in {name} "
                              f"for: {expected}\n" + proc.stdout)

    def test_rules_list(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("127 rules total", proc.stdout)
        total = re.search(r"\b(\d+) rules total\b", proc.stdout)
        self.assertIsNotNone(total, "--rules output has no rule count")
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        description = re.search(r"^description:.*$", action, re.MULTILINE)
        self.assertIsNotNone(description, "action.yml has no description")
        listing_count = re.search(r"\b(\d+) rules\b", description.group())
        self.assertIsNotNone(listing_count,
                             "action.yml description has no rule count")
        self.assertEqual(listing_count.group(1), total.group(1),
                         "action.yml rule count differs from --rules")

    def test_pyproject_rule_count(self):
        """pyproject.toml's description count equals the scanner's rule
        count (issue #501), so the next rule addition cannot drift the
        published package description again."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        total = re.search(r"\b(\d+) rules total\b", proc.stdout)
        self.assertIsNotNone(total, "--rules output has no rule count")
        with open(os.path.join(ROOT, "pyproject.toml"),
                  encoding="utf-8") as fh:
            pyproject = fh.read()
        description = re.search(r"^description\s*=\s*\"(.*)\"$",
                                pyproject, re.MULTILINE)
        self.assertIsNotNone(description,
                             "pyproject.toml has no description")
        stated = re.search(r"\b(\d+) rules\b", description.group(1))
        self.assertIsNotNone(stated,
                             "pyproject.toml description has no rule count")
        self.assertEqual(stated.group(1), total.group(1),
                         "pyproject.toml rule count differs from --rules")

    def test_rules_json_schema(self):
        """`scan --rules --json` emits a valid JSON catalogue (issue
        #149): one object per rule with id, languages, severity, title,
        cwe and help_uri, in the same order as the plain --rules list,
        with the CWE matching the plain listing (issue #378)."""
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "rules.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "--rules",
                 "--json", out_path, "."],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0,
                             f"--rules --json failed: {proc.stderr}")
            with open(out_path, encoding="utf-8") as fh:
                catalogue = json.load(fh)
        plain = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(plain.returncode, 0)
        ids = re.findall(r"^([A-Z]+\d{3}) ", plain.stdout, re.MULTILINE)
        plain_cwe = dict(re.findall(r"^([A-Z]+\d{3})\s+(CWE-\d+)\s",
                                     plain.stdout, re.MULTILINE))
        self.assertIsInstance(catalogue, list)
        self.assertEqual(len(catalogue), len(ids),
                         "JSON catalogue does not cover every --rules rule")
        self.assertEqual([entry["id"] for entry in catalogue], ids,
                         "JSON catalogue order differs from --rules")
        for entry in catalogue:
            with self.subTest(rule=entry.get("id")):
                self.assertEqual(set(entry),
                                 {"id", "languages", "severity", "title",
                                  "cwe", "help_uri"})
                self.assertIsInstance(entry["languages"], list)
                self.assertTrue(entry["languages"])
                self.assertIn(entry["severity"],
                              ("critical", "high", "medium"))
                self.assertTrue(entry["title"])
                self.assertEqual(entry["cwe"], plain_cwe.get(entry["id"]),
                                 "JSON catalogue CWE differs from --rules")
                self.assertEqual(
                    entry["help_uri"],
                    "https://github.com/loophalt/loophalt#rule-"
                    + entry["id"].lower())

    def test_skill_reference_rule_table_matches_the_scanner(self):
        """Issue #376: the skill's REFERENCE.md rule table is generated.

        The file says so in its own header, but it had drifted to a `## Rules
        (90)` heading over 98 rows while the scanner listed 101 - three rules
        missing and eight language lists stale. A generated file with no
        generator check drifts exactly like that, so this compares every row
        against the registry and the heading against the count.
        """
        sys.path.insert(0, ROOT)
        import loophalt
        ref = os.path.join(ROOT, "skills", "loophalt-security-scan",
                           "REFERENCE.md")
        with open(ref, encoding="utf-8") as fh:
            text = fh.read()
        heading = re.search(r"^## Rules \((\d+)\)$", text, re.MULTILINE)
        self.assertIsNotNone(heading, "REFERENCE.md has no `## Rules (N)` heading")
        rows = re.findall(r"^\| ([A-Z][A-Z0-9]+) \| ([^|]*) \| ([^|]*) \|$",
                          text, re.MULTILINE)
        registered = {rid: langs for rid, langs, _fn in loophalt.RULES}
        self.assertEqual(int(heading.group(1)), len(registered),
                         "the `## Rules (N)` heading is stale")
        self.assertEqual(len(rows), len(registered),
                         "the table has a different number of rows than the registry")
        documented = {rid: [l.strip() for l in langs.split(",") if l.strip()]
                      for rid, _cwe, langs in rows}
        self.assertEqual(sorted(documented), sorted(registered),
                         "the table lists different rule ids than the registry")
        for rid, langs in registered.items():
            self.assertEqual(documented[rid], list(langs),
                             f"{rid}: REFERENCE.md languages differ from RULES")
        for rid, cwe, _langs in rows:
            self.assertEqual(cwe.strip() or "—", loophalt.rule_cwe(rid) or "—",
                             f"{rid}: REFERENCE.md CWE differs from rule_cwe()")

    def test_action_inputs(self):
        """action.yml exposes config/baseline inputs (issue #148) plus
        jobs/max-size/cache/diff/write-baseline/html/junit/gitlab
        (issue #383), and passes each to the scanner only when set."""
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--help"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        # CLI help text per flag, with wrapped lines joined. The
        # metavar varies (FILE / N / KB / REF) and some help text
        # starts on the following line (--write-baseline).
        help_lines = proc.stdout.splitlines()
        cli_help = {}
        for i, line in enumerate(help_lines):
            m = re.match(r"  (--[a-z-]+) (?:FILE|N|KB|REF)\s*(.*)$", line)
            if not m:
                continue
            parts = [m.group(2)]
            for cont in help_lines[i + 1:]:
                if re.match(r"  --", cont) or not cont.strip():
                    break
                parts.append(cont.strip())
            cli_help[m.group(1)] = " ".join(parts)
        for name, flag in (("config", "--config"),
                           ("baseline", "--baseline"),
                           ("jobs", "--jobs"),
                           ("max-size", "--max-size"),
                           ("cache", "--cache"),
                           ("diff", "--diff"),
                           ("write-baseline", "--write-baseline"),
                           ("html", "--html"),
                           ("junit", "--junit"),
                           ("gitlab", "--gitlab")):
            # Input declared with an empty-string default ("not passed").
            block = re.search(rf"^  {name}:\n((?:    .*\n)+)", action,
                              re.MULTILINE)
            self.assertIsNotNone(block, f"action.yml has no {name} input")
            self.assertIn('default: ""', block.group(1),
                          f"{name} input must default to empty string")
            desc = re.search(r'description: "(.*)"', block.group(1))
            self.assertIsNotNone(desc, f"{name} input has no description")
            # Description matches the CLI help text for the flag (the
            # baseline description extends it with the pass/fail
            # semantics the issue asks to document).
            self.assertIn(flag, cli_help, f"no --help text for {flag}")
            cli_words = cli_help[flag].split()
            self.assertTrue(desc.group(1).lower().startswith(
                " ".join(cli_words[:6]).lower()),
                f"{name} description does not match CLI help")
            # Env-var indirection, passed through only when non-empty.
            env_name = "SCAN_" + name.upper().replace("-", "_")
            env = f"{env_name}: ${{{{ inputs.{name} }}}}"
            self.assertIn(env, action,
                          f"action.yml does not wire inputs.{name} to an env var")
            self.assertIn(f'if [ -n "${env_name}" ]; then',
                          action,
                          f"{name} is not passed only when non-empty")
            self.assertIn(f'args+=({flag} "${env_name}")', action,
                          f"{name} is not appended to the scanner args")
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        for name in ("config", "baseline", "jobs", "max-size", "cache",
                     "diff", "write-baseline", "html", "junit", "gitlab"):
            self.assertIn(f"`{name}`", readme,
                          f"README does not document the {name} input")
        self.assertIn("baseline: loophalt-baseline.json", readme,
                      "README has no baseline-adoption example")
        self.assertIn("diff: origin/main", readme,
                      "README has no diff-only PR scan example")
        self.assertIn('jobs: "4"', readme,
                      "README has no parallel cached scan example")

    def test_action_history_input(self):
        """Issue #587: the Action can run a git-history scan.

        `--history` is documented as a first-class mode but the composite
        action could only ever scan the working tree, so a repository adopting
        Loophalt through the Action could not run its secrets audit at all.
        It is a boolean input, so it does not fit the value-input loop in
        test_action_inputs.
        """
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        block = re.search(r"^  history:\n((?:    .*\n)+)", action, re.MULTILINE)
        self.assertIsNotNone(block, "action.yml has no history input")
        self.assertIn('default: "false"', block.group(1),
                      "history must default to false so behaviour is unchanged")
        desc = re.search(r'description: "(.*)"', block.group(1))
        self.assertIsNotNone(desc)
        self.assertIn("history", desc.group(1).lower())
        self.assertIn("SCAN_HISTORY: ${{ inputs.history }}", action,
                      "action.yml does not wire inputs.history to SCAN_HISTORY")
        self.assertIn('if [ "$SCAN_HISTORY" = "true" ]; then', action,
                      "history is not gated on the boolean value")
        self.assertIn("args+=(--history)", action,
                      "history is not appended to the scanner args")
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn("`history`", readme, "README does not document the history input")

    @unittest.skipUnless(shutil.which("bash"), "GitHub Action requires bash")
    def test_action_history_flag_is_built_from_the_input(self):
        """Run the composite script with a stub scanner and inspect argv.

        Asserting the YAML text alone would still pass if the flag were built
        in the wrong branch, so the script is executed for both values.
        """
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        block = re.search(r"(?m)^      run: \|\n((?:        .*\n|\n)+)", action)
        self.assertIsNotNone(block)
        script = "\n".join(line[8:] for line in block.group(1).splitlines())
        script = script.replace("${{ github.action_path }}", "$LOOPHALT_ACTION_PATH")
        with tempfile.TemporaryDirectory() as tmp:
            stub_dir = os.path.join(tmp, "bin")
            os.mkdir(stub_dir)
            argv_file = os.path.join(tmp, "argv")
            stub = os.path.join(stub_dir, "python3")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write('#!/bin/bash\nprintf "%s\\n" "$@" > ' + argv_file + "\nexit 0\n")
            os.chmod(stub, 0o755)
            for index, (value, expected) in enumerate((
                    ("false", False), ("true", True),
                    ("", False), ("TRUE", False))):
                with self.subTest(history=value):
                    if os.path.exists(argv_file):
                        os.unlink(argv_file)
                    work = os.path.join(tmp, f"run{index}")
                    os.mkdir(work)
                    env = dict(os.environ)
                    env.update({key: "" for key in re.findall(
                        r"(?m)^        (SCAN_[A-Z_]+):", action)})
                    env.update(SCAN_PATH=".", SCAN_SEVERITY="medium",
                               SCAN_FAIL_ON="high", SCAN_HISTORY=value,
                               GITHUB_OUTPUT=os.path.join(work, "out"),
                               LOOPHALT_ACTION_PATH=ROOT,
                               PATH=stub_dir + os.pathsep + env["PATH"])
                    proc = subprocess.run(
                        [shutil.which("bash"), "--noprofile", "--norc", "-e",
                         "-o", "pipefail", "-c", script],
                        cwd=work, env=env, capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    with open(argv_file, encoding="utf-8") as fh:
                        argv = fh.read().split()
                    self.assertEqual("--history" in argv, expected,
                                     f"history={value!r} produced {argv}")

    @unittest.skipUnless(shutil.which("bash"), "GitHub Action requires bash")
    def test_action_scan_distinguishes_errors_from_findings(self):
        """Execute the action's scan script: usage errors stop it, findings do not."""
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        block = re.search(r"(?m)^      run: \|\n((?:        .*\n|\n)+)", action)
        self.assertIsNotNone(block)
        script = "\n".join(line[8:] for line in block.group(1).splitlines())
        script = script.replace("${{ github.action_path }}", "$LOOPHALT_ACTION_PATH")
        with tempfile.TemporaryDirectory() as tmp:
            clean = os.path.join(tmp, "clean with spaces $(touch injected).py")
            with open(clean, "w", encoding="utf-8") as fh:
                fh.write("value = 1\n")
            rows = (("missing", os.path.join(tmp, "missing"), 2),
                    ("clean", clean, 0),
                    ("findings", os.path.join(FIX, "py_vuln.py"), 1),
                    ("no-python", clean, 127))
            bash = shutil.which("bash")
            for name, path, scanner_code in rows:
                with self.subTest(name=name):
                    work = os.path.join(tmp, name + "-run")
                    os.mkdir(work)
                    output = os.path.join(work, "outputs")
                    env = dict(os.environ)
                    env.update({key: "" for key in re.findall(
                        r"(?m)^        (SCAN_[A-Z_]+):", action)})
                    env.update(SCAN_PATH=path, SCAN_SEVERITY="medium",
                               SCAN_FAIL_ON="high", GITHUB_OUTPUT=output,
                               LOOPHALT_ACTION_PATH=ROOT)
                    if name == "no-python":
                        env["PATH"] = work
                    proc = subprocess.run(
                        [bash, "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
                        cwd=work, env=env, capture_output=True, text=True)
                    self.assertEqual(proc.returncode, scanner_code if scanner_code > 1 else 0,
                                     proc.stdout + proc.stderr)
                    with open(output, encoding="utf-8") as fh:
                        outputs = fh.read()
                    self.assertIn(f"exit_code={scanner_code}\n", outputs)
                    self.assertEqual(os.path.isfile(os.path.join(work, "loophalt-results.sarif")),
                                     scanner_code in (0, 1))
                    self.assertFalse(os.path.exists(os.path.join(work, "injected")))
                    if scanner_code > 1:
                        self.assertIn(f"::error::Loophalt scan failed (exit {scanner_code})", proc.stdout)
                        self.assertTrue(proc.stderr)
                        self.assertNotIn("found security issues", proc.stdout)
                    if scanner_code == 2:
                        self.assertIn("no such file or directory", proc.stderr)

    def test_skill_docs_rule_count_matches_the_scanner(self):
        """Issue #375: the rule count is stated in the docs and drifts.

        SKILL.md said "90 rules" in the frontmatter description and again in
        the opening paragraph while the scanner had 117. The number appears in
        README.md and SKILL.md independently, so both are checked here rather
        than one standing in for the other.
        """
        sys.path.insert(0, ROOT)
        import loophalt
        expected = len(loophalt.RULES)
        for name in (os.path.join("skills", "loophalt-security-scan", "SKILL.md"),
                     "README.md"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
                text = fh.read()
            stated = set(re.findall(r"(\d+) rules", text))
            self.assertTrue(stated, f"{name} states no rule count")
            self.assertEqual(stated, {str(expected)},
                             f"{name} rule counts {sorted(stated)} != {expected}")

    def test_explain_every_rule(self):
        """--explain works for every ID from --rules: non-empty
        description and fix text for each, exit 0."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        ids = sorted(set(re.findall(r"\b[A-Z]+\d{3}\b", proc.stdout)))
        self.assertEqual(len(ids), 127,
                         "--rules should list 127 rule IDs")
        for rid in ids:
            with self.subTest(rule=rid):
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", "--explain", rid],
                    capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(
                    proc.returncode, 0,
                    f"--explain {rid} failed: {proc.stderr}")
                self.assertIn(rid, proc.stdout)
                self.assertIn("Languages:", proc.stdout)
                self.assertIn("Severity:", proc.stdout)
                why = [ln for ln in proc.stdout.splitlines()
                       if ln.strip().startswith("Why:")]
                fix = [ln for ln in proc.stdout.splitlines()
                       if ln.strip().startswith("Fix:")]
                self.assertTrue(why,
                                f"--explain {rid} printed no Why line")
                self.assertTrue(fix,
                                f"--explain {rid} printed no Fix line")
                self.assertTrue(
                    all(ln.split("Why:", 1)[1].strip() for ln in why),
                    f"--explain {rid} has an empty description")
                self.assertTrue(
                    all(ln.split("Fix:", 1)[1].strip() for ln in fix),
                    f"--explain {rid} has empty fix guidance")

    def test_explain_unknown_rule(self):
        """An unknown rule ID fails with exit 2 and a clean stderr
        message (no traceback)."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "NOPE123"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown rule", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_rule_id_warnings_escape_control_characters(self):
        """Sourcery follow-up to PRs #65/#67: a user-supplied rule id
        containing ANSI escapes or newlines is printed escaped on
        stderr — it must not inject terminal control sequences, in
        --explain or in a config severity override."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "NOPE\x1b[2J999"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unknown rule", proc.stderr)
        self.assertNotIn("\x1b[2J", proc.stderr,
                         "--explain printed a raw ANSI escape")
        self.assertIn(r"NOPE\x1b[2J999", proc.stderr,
                      "--explain did not escape the rule id")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"\n')
            cfg = os.path.join(d, ".loophalt.json")
            with open(cfg, "w") as fh:
                json.dump({"severity": {"NOPE\n999": "medium"}}, fh)
            proc, data = run_scan_full(os.path.join(d, "app.py"))
            self.assertIsNotNone(data)
            self.assertIn("unknown rule NOPE\\n999", proc.stderr,
                          "severity warning did not escape the rule id")
            self.assertNotIn("Traceback", proc.stderr)

    def test_explain_close_match_and_case(self):
        """Rule IDs match case-insensitively, and a near-miss suggests
        the closest valid IDs."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "sec001"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0,
                         "IDs should match case-insensitively")
        self.assertIn("SEC001", proc.stdout)
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "SEC01"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("SEC001", proc.stderr,
                      "close matches should be suggested")

    def test_iac_secret_rules_ignore_variable_references(self):
        """Issue #485 follow-up: a reference is not a literal secret.

        `ENV DB_PASSWORD=$DB_PASSWORD`, `ENV API_KEY=${API_KEY}` and a
        Terraform `password = var.db_password` all resolve at deploy time; none
        of them is a credential in the repository. The first version of the IaC
        coverage reported the `$VAR` form, because the value filter saw a bare
        token that was not a placeholder.
        """
        cases = [
            ("Dockerfile", "FROM alpine\nENV DB_PASSWORD=$DB_PASSWORD\n"),
            ("Dockerfile", "FROM alpine\nENV API_KEY=${API_KEY}\n"),
            ("x.tf", 'resource "a" "b" {\n  password = var.db_password\n}\n'),
        ]
        for name, source in cases:
            with self.subTest(case=source.strip()):
                with tempfile.TemporaryDirectory() as d:
                    target = os.path.join(d, name)
                    with open(target, "w") as fh:
                        fh.write(source)
                    _code, findings = scan(target)
                    secrets = [f for f in findings
                               if f["rule_id"].startswith("SEC")]
                    self.assertEqual(secrets, [],
                                     f"reported a variable reference: {secrets}")
        # and a real literal in the same shape still fires
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "Dockerfile")
            with open(target, "w") as fh:
                fh.write("FROM alpine\nENV OTHER_PASSWORD=Sk9qm2Lp8Zr4Tv\n")
            _code, findings = scan(target)
            self.assertIn("SEC002", [f["rule_id"] for f in findings])

    def test_no_rule_crashes(self):
        """Every rule function must run without raising (regression net for
        bad-regex crashes that scan_file would otherwise swallow)."""
        sys.path.insert(0, ROOT)
        import loophalt
        bad = []
        for rule_id, langs, func in loophalt.RULES:
            for lang in langs:
                ctx = loophalt.Ctx("t." + lang, lang, ["x = 1"])
                try:
                    func(ctx)
                except Exception as exc:  # noqa: BLE001
                    bad.append((rule_id, lang, repr(exc)))
        self.assertFalse(bad, f"rules crashed: {bad}")

    def test_inline_suppression(self):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write('API_KEY = "sk-live-abcdef1234567890"  '
                      '# loophalt: skip=SEC001\n')
            # issue #144: the skip comment above now silences the
            # next line too, so the control line sits two lines below it
            tmp.write('\n')
            tmp.write('SECRET_KEY = "sk-live-abcdef1234567890"\n')
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            line1 = {f.rule_id for f in findings if f.line == 1}
            line2 = {f.rule_id for f in findings if f.line == 3}
            self.assertNotIn("SEC001", line1,
                             "suppression comment did not silence line 1")
            self.assertIn("SEC001", line2,
                          "unsuppressed twin line should still fire")
        finally:
            os.unlink(path)

    def test_issue265_app_config_entrypoint_only(self):
        """Issue #265: HDR001/CSRF001 are app-level heuristics — they
        must stay silent on a bare Express/Flask snippet or routes file
        that only creates the app and defines routes, and fire once the
        file looks like a served app entrypoint (the app is started, or
        the file is named app/server/index/...). The same gate applies
        to the Go branch of CSRF001 (issue #79) and the Rust branch
        (issue #773)."""
        sys.path.insert(0, ROOT)
        import loophalt
        js_bare = ("const express = require('express');\n"
                   "const app = express();\n"
                   "app.get('/', (req, res) => res.send('ok'));\n"
                   "app.post('/login', (req, res) => res.send('ok'));\n")
        py_bare = ("from flask import Flask\n"
                   "app = Flask(__name__)\n"
                   "@app.route('/login', methods=['POST'])\n"
                   "def login():\n"
                   "    return 'ok'\n")
        go_bare = ("package main\n"
                   "import (\n"
                   "\t\"fmt\"\n"
                   "\t\"log\"\n"
                   "\t\"net/http\"\n"
                   ")\n"
                   "func submitForm(w http.ResponseWriter, "
                   "r *http.Request) {\n"
                   "\tfmt.Fprint(w, \"saved\")\n"
                   "}\n"
                   "func main() {\n"
                   "\thttp.HandleFunc(\"/submit\", submitForm)\n"
                   "}\n")
        go_started = go_bare.replace(
            "\thttp.HandleFunc(\"/submit\", submitForm)\n",
            "\thttp.HandleFunc(\"/submit\", submitForm)\n"
            "\tlog.Fatal(http.ListenAndServe(\":8080\", nil))\n")
        rs_bare = ("use axum::{Router, routing::{get, post}};\n"
                   "async fn submit() {}\n"
                   "async fn show() {}\n"
                   "fn routes() {\n"
                   "\tlet app = Router::new().route(\"/submit\", "
                   "post(submit));\n"
                   "}\n")
        rs_started = rs_bare + ("\n#[tokio::main]\nasync fn main() {\n"
                                "\tlet listener = "
                                "tokio::net::TcpListener::bind("
                                "\"127.0.0.1:3000\").await.unwrap();\n"
                                "\taxum::serve(listener, app).await.unwrap();\n"
                                "}\n")
        # (suffix, source, entrypoint file name or None, rules expected)
        cases = [
            (".js", js_bare, None, set()),
            (".js", js_bare + "app.listen(3000);\n", None,
             {"HDR001", "CSRF001"}),
            (".js", js_bare, "app.js", {"HDR001", "CSRF001"}),
            (".py", py_bare, None, set()),
            (".py", py_bare + "app.run()\n", None,
             {"HDR001", "CSRF001"}),
            (".py", py_bare, "app.py", {"HDR001", "CSRF001"}),
            # subprocess.run() is not the app being served
            (".py", py_bare + "import subprocess\n"
             "subprocess.run(['true'])\n", None, set()),
            # Go: a bare net/http registration fires HDR001 (any Go
            # server setup does) but CSRF001 needs a served entrypoint
            (".go", go_bare, None, {"HDR001"}),
            (".go", go_started, None, {"HDR001", "CSRF001"}),
            (".go", go_bare, "main.go", {"HDR001", "CSRF001"}),
            # Rust: like Go, a bare axum registration fires nothing
            # until the app is served — but CSRF001 follows the Go
            # entrypoint rule, so a file named main.rs fires CSRF001
            # even without a serve call, while HDR001 stays silent
            # there (its Rust branch needs a server start).
            (".rs", rs_bare, None, set()),
            (".rs", rs_started, None, {"HDR001", "CSRF001"}),
            (".rs", rs_bare, "main.rs", {"CSRF001"}),
        ]
        for suffix, source, name, want in cases:
            if name is None:
                with tempfile.NamedTemporaryFile(
                        suffix=suffix, mode="w", delete=False) as tmp:
                    tmp.write(source)
                    path = tmp.name
            else:
                tmpdir = tempfile.mkdtemp()
                path = os.path.join(tmpdir, name)
                with open(path, "w") as fh:
                    fh.write(source)
            try:
                got = {f.rule_id for f in loophalt.scan_file(path)
                       if f.rule_id in ("HDR001", "CSRF001")}
                self.assertEqual(
                    got, want,
                    f"{suffix} name={name or '(random)'}: expected "
                    f"{sorted(want)}, got {sorted(got)}:\n{source}")
            finally:
                os.unlink(path)
                if name is not None:
                    os.rmdir(os.path.dirname(path))

    def test_issue300_hdr001_php(self):
        """Issue #300: HDR001 ports to PHP — a file that handles
        requests (superglobal use, a redirect, or output) with no
        security headers anywhere fires HDR001 exactly once, at the
        first request-handling line; a file that sends the baseline
        headers, or that handles no requests at all, stays silent."""
        sys.path.insert(0, ROOT)
        import loophalt

        def hdr001(source):
            with tempfile.NamedTemporaryFile(
                    suffix=".php", mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "HDR001"]
            finally:
                os.unlink(path)

        headers = (
            "header(\"Content-Security-Policy: default-src 'self'\");\n"
            "header(\"X-Frame-Options: DENY\");\n"
            "header(\"X-Content-Type-Options: nosniff\");\n"
            "header(\"Strict-Transport-Security: max-age=31536000\");\n")
        bare = ("<?php\n"
                "$id = $_GET['id'];\n"
                "echo \"Hello, \" . $id;\n")
        hits = hdr001(bare)
        self.assertEqual(len(hits), 1,
                         "bare PHP handler must fire HDR001 exactly once")
        self.assertEqual(hits[0].line, 2,
                         "HDR001 must report at the request-handling line")
        self.assertEqual(hits[0].severity, "medium")
        # Baseline headers anywhere in the file silence the rule.
        self.assertEqual(hdr001("<?php\n" + headers + bare[6:]), [],
                         "PHP handler sending the baseline headers must "
                         "stay silent")
        # A redirect alone counts as handling requests.
        hits = hdr001("<?php\nheader('Location: /dashboard');\n")
        self.assertEqual(len(hits), 1,
                         "redirect-only PHP file must fire HDR001 once")
        # Pure code with no request handling stays silent.
        self.assertEqual(hdr001("<?php\n"
                                "function add($a, $b) {\n"
                                "    return $a + $b;\n"
                                "}\n"), [],
                         "PHP file handling no requests must stay silent")

    def test_issue467_hdr001_cs(self):
        """Issue #467: HDR001 ports to C# — a minimal-API Program.cs
        that builds the app (WebApplication.CreateBuilder / Create /
        new WebApplicationBuilder) and starts it (app.Run / RunAsync)
        with no security-header protection anywhere fires HDR001
        exactly once, at the builder line. app.UseHsts(), NWebsec's
        UseSecurityHeaders, or middleware setting a baseline header
        silences it, as does a file that only defines controllers or
        never starts the app."""
        sys.path.insert(0, ROOT)
        import loophalt

        def hdr001(source):
            with tempfile.NamedTemporaryFile(
                    suffix=".cs", mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "HDR001"]
            finally:
                os.unlink(path)

        bare = ("var builder = WebApplication.CreateBuilder(args);\n"
                "var app = builder.Build();\n"
                "app.MapGet(\"/\", () => \"Hello World\");\n"
                "app.Run();\n")
        hits = hdr001(bare)
        self.assertEqual(len(hits), 1,
                         "bare ASP.NET Core app must fire HDR001 exactly once")
        self.assertEqual(hits[0].line, 1,
                         "HDR001 must report at the builder line")
        self.assertEqual(hits[0].severity, "medium")
        # WebApplication.Create / RunAsync and new WebApplicationBuilder
        # are the same entrypoint shape.
        self.assertEqual(len(hdr001(
            "var app = WebApplication.Create(args);\n"
            "await app.RunAsync();\n")), 1,
            "WebApplication.Create + RunAsync must fire HDR001 once")
        self.assertEqual(len(hdr001(
            "var builder = new WebApplicationBuilder();\n"
            "var app = builder.Build();\n"
            "app.Run();\n")), 1,
            "new WebApplicationBuilder + Run must fire HDR001 once")
        # app.UseHsts() plus a CSP-setting middleware silences the rule.
        self.assertEqual(hdr001(
            "var builder = WebApplication.CreateBuilder(args);\n"
            "var app = builder.Build();\n"
            "app.UseHsts();\n"
            "app.Use(async (context, next) =>\n"
            "{\n"
            "    context.Response.Headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self'\";\n"
            "    await next();\n"
            "});\n"
            "app.Run();\n"), [],
            "ASP.NET app with UseHsts and CSP middleware must stay silent")
        # NWebsec's UseSecurityHeaders counts as protection too.
        self.assertEqual(hdr001(
            "var builder = WebApplication.CreateBuilder(args);\n"
            "var app = builder.Build();\n"
            "app.UseSecurityHeaders();\n"
            "app.Run();\n"), [],
            "ASP.NET app using NWebsec must stay silent")
        # A file that only defines controllers is not a served app.
        self.assertEqual(hdr001(
            "using Microsoft.AspNetCore.Mvc;\n"
            "[ApiController]\n"
            "public class UsersController : ControllerBase\n"
            "{\n"
            "    [HttpGet]\n"
            "    public IActionResult Get() => Ok(\"hi\");\n"
            "}\n"), [],
            "controllers-only C# file must stay silent")
        # An app that is built but never started is not served either.
        self.assertEqual(hdr001(
            "var builder = WebApplication.CreateBuilder(args);\n"
            "var app = builder.Build();\n"
            "app.MapGet(\"/\", () => \"Hello World\");\n"), [],
            "ASP.NET app that never starts must stay silent")

    def test_issue598_hdr001_rust(self):
        """Issue #598: HDR001 ports to Rust — an axum or actix-web app
        that starts a server with no security-header protection
        anywhere fires HDR001 exactly once, at the server setup line.
        Header middleware silences it, as do routes-only files,
        unstarted apps, test-module servers and mentions in comments
        or strings."""
        sys.path.insert(0, ROOT)
        import loophalt

        def hdr001(source):
            with tempfile.NamedTemporaryFile(
                    suffix=".rs", mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "HDR001"]
            finally:
                os.unlink(path)

        axum = (
            "use axum::{routing::get, Router};\n"
            "#[tokio::main]\n"
            "async fn main() {\n"
            "    let app = Router::new().route(\"/\", get(index));\n"
            "    let l = tokio::net::TcpListener::bind(\"127.0.0.1:3000\")"
            ".await.unwrap();\n"
            "    axum::serve(l, app).await.unwrap();\n"
            "}\n")
        actix = (
            "use actix_web::{web, App, HttpServer};\n"
            "#[actix_web::main]\n"
            "async fn main() -> std::io::Result<()> {\n"
            "    HttpServer::new(|| App::new()"
            ".route(\"/\", web::get().to(index)))\n"
            "        .bind((\"127.0.0.1\", 8080))?\n"
            "        .run()\n"
            "        .await\n"
            "}\n")
        for source, line, name in ((axum, 6, "axum"),
                                   (actix, 4, "actix-web")):
            hits = hdr001(source)
            self.assertEqual(len(hits), 1,
                             f"bare {name} app must fire HDR001 once")
            self.assertEqual(hits[0].line, line)
            self.assertEqual(hits[0].severity, "medium")
            self.assertIn(name, hits[0].title)
        # axum 0.6 and axum-server start the app too.
        for start in ("axum::Server::bind(&addr)",
                      "axum_server::bind(addr)"):
            self.assertEqual(len(hdr001(axum.replace(
                "axum::serve(l, app)", start))), 1, start)
        # A lifetime or raw string earlier in the file must not hide
        # the server start from the masker.
        self.assertEqual(len(hdr001(
            "fn name<'a>(s: &'a str) -> &'a str { s }\n"
            "const Q: &str = r#\"a \" quote\"#;\n" + axum)), 1)

        # Header middleware silences the rule.
        for layer in (
                "SetResponseHeaderLayer::overriding(name, value)",
                "SetResponseHeader::overriding(svc, name, value)",
                "axum::middleware::from_fn(security_headers)",
                "helmet_layer()"):
            self.assertEqual(hdr001(axum.replace(
                "get(index));", "get(index)).layer(%s);" % layer)), [], layer)
        self.assertEqual(hdr001(actix.replace(
            "App::new()",
            "App::new().wrap(middleware::DefaultHeaders::new())")), [],
            "actix DefaultHeaders must stay silent")
        for name in ("header::CONTENT_SECURITY_POLICY",
                     "header::STRICT_TRANSPORT_SECURITY",
                     "\"x-content-type-options\""):
            self.assertEqual(hdr001(
                axum + "fn set(h: &mut HeaderMap) { h.insert(%s, v()); }\n"
                % name), [], name)

        # Not a served app: routes only, or a server named only in a
        # comment, a string, or a #[cfg(test)] module.
        for source in (
                "pub fn routes() -> Router {\n"
                "    Router::new().route(\"/\", get(index))\n"
                "}\n",
                "// axum::serve(listener, app) starts the server\n",
                "/* outer /* nested */ HttpServer::new(|| a) */\n"
                "use actix_web::App;\n",
                "const HELP: &str = \"call axum::serve(l, app)\";\n",
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    async fn spawn() { axum::serve(l, app()).await; }\n"
                "}\n",
                # HttpServer::new from a crate other than actix-web.
                "fn main() { let s = HttpServer::new(config); }\n"):
            self.assertEqual(hdr001(source), [], source)

    def test_issue478_hdr002_weak_header_values(self):
        """Issue #478: HDR002 — a security header that is set but
        misconfigured fires (medium): an HSTS max-age below one year
        (or missing entirely), a CSP containing 'unsafe-inline' /
        'unsafe-eval', and an X-Frame-Options value other than DENY /
        SAMEORIGIN. Strong values, a weak value named only in a
        comment, a dynamic (variable) value, and a file that is not a
        served app entrypoint stay silent. Same entrypoint gating as
        HDR001 (js/py/go)."""
        sys.path.insert(0, ROOT)
        import loophalt

        def hdr002(source, suffix):
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "HDR002"]
            finally:
                os.unlink(path)

        # The issue's acceptance fixture: exactly two findings, one
        # per weak header — and HDR001 stays silent, since headers
        # are present.
        weak_py = (
            "from flask import Flask\n\n"
            "app = Flask(__name__)\n\n\n"
            "@app.after_request\n"
            "def headers(resp):\n"
            "    resp.headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self' 'unsafe-inline' 'unsafe-eval'\"\n"
            "    resp.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=60\"\n"
            "    return resp\n\n\n"
            "if __name__ == \"__main__\":\n"
            "    app.run()\n")
        hits = hdr002(weak_py, ".py")
        self.assertEqual(len(hits), 2,
                         "the issue fixture must fire HDR002 twice")
        self.assertEqual({h.line for h in hits}, {8, 9},
                         "HDR002 must report on the weak-header lines")
        self.assertTrue(all(h.severity == "medium" for h in hits))
        # Strong values stay silent.
        strong_py = (
            "from flask import Flask\n\n"
            "app = Flask(__name__)\n\n\n"
            "@app.after_request\n"
            "def headers(resp):\n"
            "    resp.headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self'\"\n"
            "    resp.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=31536000; includeSubDomains\"\n"
            "    resp.headers[\"X-Frame-Options\"] = \"DENY\"\n"
            "    return resp\n\n\n"
            "if __name__ == \"__main__\":\n"
            "    app.run()\n")
        self.assertEqual(hdr002(strong_py, ".py"), [],
                         "strong header values must stay silent")
        # X-Frame-Options: ALLOWALL fires; a missing max-age fires;
        # a commented-out weak value and a variable value stay silent.
        self.assertEqual(len(hdr002(
            "from flask import Flask\n\n"
            "app = Flask(__name__)\n\n\n"
            "@app.after_request\n"
            "def headers(resp):\n"
            "    resp.headers[\"X-Frame-Options\"] = \"ALLOWALL\"\n"
            "    resp.headers[\"Strict-Transport-Security\"] = "
            "\"includeSubDomains\"\n"
            "    return resp\n\n\n"
            "if __name__ == \"__main__\":\n"
            "    app.run()\n", ".py")), 2,
            "ALLOWALL and a missing max-age must each fire HDR002")
        self.assertEqual(hdr002(
            "from flask import Flask\n\n"
            "app = Flask(__name__)\n\n\n"
            "@app.after_request\n"
            "def headers(resp):\n"
            "    # resp.headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self' 'unsafe-inline'\"\n"
            "    resp.headers[\"Strict-Transport-Security\"] = hsts\n"
            "    return resp\n\n\n"
            "if __name__ == \"__main__\":\n"
            "    app.run()\n", ".py"), [],
            "a commented-out weak value and a variable value must "
            "stay silent")
        # Not a served app entrypoint: no app.run() stays silent.
        self.assertEqual(hdr002(
            "from flask import Flask\n\n"
            "app = Flask(__name__)\n\n\n"
            "@app.after_request\n"
            "def headers(resp):\n"
            "    resp.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=60\"\n"
            "    return resp\n", ".py"), [],
            "a Flask file that never runs must stay silent")
        # JavaScript (Express + listen) and Go (handler registration)
        # fire the same three checks.
        self.assertEqual(len(hdr002(
            "const express = require('express');\n"
            "const app = express();\n"
            "app.use((req, res, next) => {\n"
            "  res.setHeader('Strict-Transport-Security', 'max-age=60');\n"
            "  res.setHeader('Content-Security-Policy', "
            "\"default-src 'self' 'unsafe-eval'\");\n"
            "  res.setHeader('X-Frame-Options', 'SAMEORIGIN');\n"
            "  next();\n"
            "});\n"
            "app.listen(3000);\n", ".js")), 2,
            "Express app must fire HDR002 for HSTS and CSP, "
            "not for SAMEORIGIN")
        self.assertEqual(len(hdr002(
            "package main\n\n"
            "import \"net/http\"\n\n"
            "func secureHeaders(w http.ResponseWriter, r *http.Request) {\n"
            "\tw.Header().Set(\"Strict-Transport-Security\", "
            "\"max-age=31536000; includeSubDomains\")\n"
            "\tw.Header().Set(\"X-Frame-Options\", \"ALLOWALL\")\n"
            "}\n\n"
            "func main() {\n"
            "\thttp.HandleFunc(\"/\", secureHeaders)\n"
            "}\n", ".go")), 1,
            "Go app must fire HDR002 for ALLOWALL, not for a "
            "one-year max-age")

    def test_issue853_hdr002_php_weak_header_values(self):
        """Issue #853: HDR002 ported to PHP — a header() call setting
        a security header with a weak value fires (medium): an HSTS
        max-age below one year (or missing entirely), a CSP containing
        'unsafe-inline' / 'unsafe-eval', and an X-Frame-Options value
        other than DENY / SAMEORIGIN. Strong values, a Location:
        redirect on its own, a weak value named only in a comment, and
        a value held in a variable stay silent. PHP has no framework
        entrypoint to gate on, so a file counts when it sends one of
        the three headers with header()."""
        sys.path.insert(0, ROOT)
        import loophalt

        def hdr002(source):
            with tempfile.NamedTemporaryFile(
                    suffix=".php", mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "HDR002"]
            finally:
                os.unlink(path)

        # The issue's acceptance fixture: exactly three findings, one
        # per weak header — and HDR001 stays silent, since headers
        # are present.
        weak_php = (
            "<?php\n"
            "header('Strict-Transport-Security: max-age=60');\n"
            "header(\"Content-Security-Policy: default-src 'self' "
            "'unsafe-inline'\");\n"
            "header(\"X-Frame-Options: ALLOWALL\");\n")
        hits = hdr002(weak_php)
        self.assertEqual(len(hits), 3,
                         "the issue fixture must fire HDR002 three times")
        self.assertEqual({h.line for h in hits}, {2, 3, 4},
                         "HDR002 must report on the weak-header lines")
        self.assertTrue(all(h.severity == "medium" for h in hits))
        # Strong values stay silent.
        self.assertEqual(hdr002(
            "<?php\n"
            "header('Strict-Transport-Security: "
            "max-age=31536000; includeSubDomains');\n"
            "header(\"Content-Security-Policy: default-src 'self'\");\n"
            "header(\"X-Frame-Options: DENY\");\n"), [],
            "strong header values must stay silent")
        # X-Frame-Options SAMEORIGIN is strong; an HSTS value with no
        # max-age fires; a commented-out weak value and a variable
        # value stay silent.
        self.assertEqual(len(hdr002(
            "<?php\n"
            "header(\"X-Frame-Options: SAMEORIGIN\");\n"
            "header('Strict-Transport-Security: includeSubDomains');\n"
            )), 1,
            "SAMEORIGIN must stay silent and a missing max-age must fire")
        self.assertEqual(hdr002(
            "<?php\n"
            "// header(\"Content-Security-Policy: default-src 'self' "
            "'unsafe-inline'\");\n"
            "$header = \"Strict-Transport-Security: max-age=60\";\n"
            "header($header);\n"), [],
            "a commented-out weak value and a variable value must "
            "stay silent")
        # A Location: redirect on its own is not a security header.
        self.assertEqual(hdr002(
            "<?php\n"
            "header('Location: /dashboard');\n"), [],
            "a Location: redirect alone must stay silent")

    def test_issue854_hdr002_ruby_weak_header_values(self):
        """Issue #854: HDR002 ported to Ruby — a Rails controller
        setting a security header with a weak value fires (medium):
        an HSTS max-age below one year (or missing entirely), a CSP
        containing 'unsafe-inline' / 'unsafe-eval', and an
        X-Frame-Options value other than DENY / SAMEORIGIN. Strong
        values, a weak value named only in a comment, a value held in
        a variable, and a headers[...] assignment in a file that is
        not a Rails controller stay silent. Ruby gates on a class
        inheriting ApplicationController / ActionController::Base /
        ActionController::API."""
        sys.path.insert(0, ROOT)
        import loophalt

        def hdr002(source):
            with tempfile.NamedTemporaryFile(
                    suffix=".rb", mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "HDR002"]
            finally:
                os.unlink(path)

        # The issue's acceptance fixture: exactly three findings, one
        # per weak header.
        weak_rb = (
            "class ApplicationController < ActionController::Base\n"
            "  before_action :set_headers\n"
            "\n"
            "  def set_headers\n"
            "    response.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=60\"\n"
            "    response.headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self' 'unsafe-inline'\"\n"
            "    headers[\"X-Frame-Options\"] = \"ALLOWALL\"\n"
            "  end\n"
            "end\n")
        hits = hdr002(weak_rb)
        self.assertEqual(len(hits), 3,
                         "the issue fixture must fire HDR002 three times")
        self.assertEqual({h.line for h in hits}, {5, 6, 7},
                         "HDR002 must report on the weak-header lines")
        self.assertTrue(all(h.severity == "medium" for h in hits))
        # Strong values stay silent.
        self.assertEqual(hdr002(
            "class ApplicationController < ActionController::Base\n"
            "  before_action :set_headers\n"
            "\n"
            "  def set_headers\n"
            "    response.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=31536000; includeSubDomains\"\n"
            "    response.headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self'\"\n"
            "    headers[\"X-Frame-Options\"] = \"DENY\"\n"
            "  end\n"
            "end\n"), [],
            "strong header values must stay silent")
        # X-Frame-Options SAMEORIGIN is strong; an HSTS value with no
        # max-age fires; a commented-out weak value and a variable
        # value stay silent.
        self.assertEqual(len(hdr002(
            "class HeadersController < ApplicationController\n"
            "  def set_headers\n"
            "    response.headers[\"X-Frame-Options\"] = \"SAMEORIGIN\"\n"
            "    response.headers[\"Strict-Transport-Security\"] = "
            "\"includeSubDomains\"\n"
            "  end\n"
            "end\n")), 1,
            "SAMEORIGIN must stay silent and a missing max-age must fire")
        self.assertEqual(hdr002(
            "class HeadersController < ApplicationController\n"
            "  def set_headers\n"
            "    # response.headers[\"Content-Security-Policy\"] = "
            "\"default-src 'self' 'unsafe-inline'\"\n"
            "    response.headers[\"Strict-Transport-Security\"] = hsts\n"
            "  end\n"
            "end\n"), [],
            "a commented-out weak value and a variable value must "
            "stay silent")
        # Not a Rails controller: the same weak headers stay silent.
        self.assertEqual(hdr002(
            "module HeaderHelper\n"
            "  def set_headers\n"
            "    response.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=60\"\n"
            "  end\n"
            "end\n"), [],
            "a headers assignment outside a Rails controller must "
            "stay silent")
        # ActionController::API controllers serve responses too:
        # weak values fire, strong values stay silent.
        self.assertEqual(len(hdr002(
            "class ApiHeadersController < ActionController::API\n"
            "  def set_headers\n"
            "    response.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=60\"\n"
            "    response.headers[\"X-Frame-Options\"] = \"ALLOWALL\"\n"
            "  end\n"
            "end\n")), 2,
            "weak headers in an ActionController::API controller "
            "must fire HDR002")
        self.assertEqual(hdr002(
            "class ApiHeadersController < ActionController::API\n"
            "  def set_headers\n"
            "    response.headers[\"Strict-Transport-Security\"] = "
            "\"max-age=31536000; includeSubDomains\"\n"
            "    response.headers[\"X-Frame-Options\"] = \"DENY\"\n"
            "  end\n"
            "end\n"), [],
            "strong headers in an ActionController::API controller "
            "must stay silent")

    def test_issue368_dos001_unbounded_body_read(self):
        """Issue #368: DOS001 — io.ReadAll / ioutil.ReadAll on a
        request body (r.Body, req.Body, c.Request.Body) fires, while
        the two bounded idioms (http.MaxBytesReader / io.LimitReader
        wrapping the read, or the body reassigned to a bounded reader)
        and ReadAll of a non-body value stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt

        def dos_findings(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".go", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "DOS001"]
            finally:
                os.unlink(path)

        header = ("package main\n\nimport (\n\t\"io\"\n"
                  "\t\"io/ioutil\"\n\t\"net/http\"\n\t\"os\"\n)\n\n")
        # (source fragment, expected DOS001 hit count)
        cases = [
            ("func h(w http.ResponseWriter, r *http.Request) {\n"
             "\tbody, _ := io.ReadAll(r.Body)\n\t_ = body\n}\n", 1),
            ("func h(w http.ResponseWriter, req *http.Request) {\n"
             "\tbody, _ := io.ReadAll(req.Body)\n\t_ = body\n}\n", 1),
            ("func h(c *ginContext) {\n"
             "\tbody, _ := io.ReadAll(c.Request.Body)\n\t_ = body\n}\n", 1),
            ("func h(w http.ResponseWriter, r *http.Request) {\n"
             "\tbody, _ := ioutil.ReadAll(r.Body)\n\t_ = body\n}\n", 1),
            # bounded inline: both safe idioms from the issue
            ("func h(w http.ResponseWriter, r *http.Request) {\n"
             "\tbody, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))\n"
             "\t_ = body\n}\n", 0),
            ("func h(w http.ResponseWriter, r *http.Request) {\n"
             "\tbody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))\n"
             "\t_ = body\n}\n", 0),
            # body reassigned to a bounded reader before the read
            ("func h(w http.ResponseWriter, r *http.Request) {\n"
             "\tr.Body = http.MaxBytesReader(w, r.Body, 1<<20)\n"
             "\tbody, _ := io.ReadAll(r.Body)\n\t_ = body\n}\n", 0),
            # not a request body: reading a file stays silent
            ("func f() {\n"
             "\tf, _ := os.Open(\"data.txt\")\n"
             "\tbody, _ := io.ReadAll(f)\n\t_ = body\n}\n", 0),
        ]
        for src, want in cases:
            found = dos_findings(header + src)
            self.assertEqual(
                len(found), want,
                f"DOS001 expected {want} hit(s), got {len(found)} for:\n{src}")
            if want:
                self.assertEqual(found[0].severity, "medium",
                                 "DOS001 must be medium")

    def test_dos001_python_flask_body_read(self):
        """DOS001 (issue #916): Flask request.get_data(),
        request.stream.read() with no length and request.data fire
        when no MAX_CONTENT_LENGTH is configured, while a configured
        cap (config dict, config.update, config class), a bounded
        read(n), commented-out or quoted sink text and lookalike
        attributes stay silent. A cap set to None is Flask's
        no-limit default and still fires."""
        cases = [
            # the issue's snippet
            ("from flask import request\n"
             "def up():\n"
             "    data = request.get_data()\n"
             "    return str(len(data))\n", 1),
            ("def up(request):\n"
             "    return request.stream.read()\n", 1),
            ("def up(request):\n"
             "    return request.stream.read(-1)\n", 1),
            ("def up(request):\n"
             "    return request.data\n", 1),
            ("def up(request):\n"
             "    return request.get_data(cache=False)\n", 1),
            # None is the no-limit default, not a cap
            ("app.config['MAX_CONTENT_LENGTH'] = None\n"
             "def up(request):\n"
             "    return request.get_data()\n", 1),
            # a commented-out cap configures nothing
            ("# app.config['MAX_CONTENT_LENGTH'] = 1024\n"
             "def up(request):\n"
             "    return request.get_data()\n", 1),
            # configured caps, in the three common spellings
            ("app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024\n"
             "def up(request):\n"
             "    return request.get_data(), request.data, "
             "request.stream.read()\n", 0),
            ("app.config.update(MAX_CONTENT_LENGTH=1024)\n"
             "def up(request):\n"
             "    return request.get_data()\n", 0),
            ("class Config:\n"
             "    MAX_CONTENT_LENGTH = 1024\n"
             "def up(request):\n"
             "    return request.data\n", 0),
            # bounded stream reads
            ("def up(request):\n"
             "    return request.stream.read(8192)\n", 0),
            ("def up(request, n):\n"
             "    return request.stream.read(n)\n", 0),
            ("def up(request):\n"
             "    return request.stream.read(size=8192)\n", 0),
            # commented-out and quoted sink text is inert
            ("def up(request):\n"
             "    # return request.get_data()\n"
             "    return 'request.data'\n", 0),
            # lookalikes are not body reads
            ("def up(request):\n"
             "    return request.dataframe, request.args.get('q')\n",
             0),
        ]
        for src, want in cases:
            findings = self._scan_source(src, ".py")
            found = [f for f in findings if f["rule_id"] == "DOS001"]
            self.assertEqual(
                len(found), want,
                f"DOS001 expected {want} hit(s), got {len(found)} "
                f"for:\n{src}")
            if want:
                self.assertEqual(found[0]["severity"], "medium",
                                 "DOS001 must be medium")
        # Fixture lines marked DOS001 must fire on their own line.
        _code, findings = scan(os.path.join(FIX, "py_vuln.py"))
        hits = {f["line"] for f in findings if f["rule_id"] == "DOS001"}
        with open(os.path.join(FIX, "py_vuln.py"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if line.rstrip().endswith("# DOS001")
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"DOS001 missing from fixture lines "
                        f"{sorted(expected_lines - hits)}")

    def test_dos001_csharp_request_body(self):
        """DOS001 (issue #920): ASP.NET Core Request.Body.CopyToAsync /
        CopyTo and StreamReader(Request.Body).ReadToEndAsync /
        ReadToEnd fire when no size limit is configured, while the
        same reads under [RequestSizeLimit(n)], a MaxRequestBodySize
        assignment or a Request.ContentLength byte-count guard stay
        silent. A MaxRequestBodySize of null (no limit),
        [DisableRequestSizeLimit], a ContentLength > 0 emptiness
        check, commented-out or quoted sink text, Response.Body and
        non-body streams stay silent too."""
        cases = [
            # the issue's snippet
            ("class C { async Task M(HttpRequest req){ using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 1),
            ("class C { async Task M(HttpRequest req){ var t = await new StreamReader(req.Body).ReadToEndAsync(); } }", 1),
            ("class C { async Task M(HttpRequest Request){ using var ms = new MemoryStream(); Request.Body.CopyTo(ms); } }", 1),
            ("class C { async Task M(HttpRequest req){ var t = new StreamReader(req.Body).ReadToEnd(); } }", 1),
            ("class C { async Task M(HttpContext context){ using var ms = new MemoryStream(); await context.Request.Body.CopyToAsync(ms); } }", 1),
            ("class C { async Task M(HttpRequest req){ using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms, System.Threading.CancellationToken.None); } }", 1),
            ("class C { async Task M(HttpRequest req){ var t = await new StreamReader(req.Body, System.Text.Encoding.UTF8).ReadToEndAsync(); } }", 1),
            # configured size limits
            ("[RequestSizeLimit(1048576)]\nclass C { async Task M(HttpRequest req){ using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 0),
            ("class C { void S(){ MaxRequestBodySize = 1048576; } async Task M(HttpRequest req){ using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 0),
            ("class C { async Task M(HttpRequest req){ if (req.ContentLength > 1048576) return; using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 0),
            ("class C { async Task M(HttpRequest req){ if (req.ContentLength is > 1048576) return; using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 0),
            ("class C { async Task M(HttpRequest req){ if (req.ContentLength > maxBytes) return; using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 0),
            # null is the no-limit default, not a cap
            ("class C { void S(){ MaxRequestBodySize = null; } async Task M(HttpRequest req){ using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 1),
            # removing the limit is not a limit
            ("[DisableRequestSizeLimit]\nclass C { async Task M(HttpRequest req){ using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } }", 1),
            # ContentLength > 0 only checks the body is non-empty
            ("class C { async Task M(HttpRequest req){ if (req.ContentLength > 0) { using var ms = new MemoryStream(); await req.Body.CopyToAsync(ms); } } }", 1),
            # commented-out and quoted sink text is inert
            ("class C { async Task M(HttpRequest req){ // await req.Body.CopyToAsync(ms);\n var s = \"req.Body.CopyToAsync(ms)\"; } }", 0),
            # not a request body: response stream, file reader, plain stream
            ("class C { async Task M(HttpResponse Response){ using var ms = new MemoryStream(); await Response.Body.CopyToAsync(ms); } }", 0),
            ("class C { async Task M(){ var t = await new StreamReader(File.OpenRead(\"x\")).ReadToEndAsync(); } }", 0),
            ("class C { async Task M(Stream s){ using var ms = new MemoryStream(); await s.CopyToAsync(ms); } }", 0),
        ]
        for src, want in cases:
            findings = self._scan_source(src, ".cs")
    def test_dos001_js_body_accumulation(self):
        """DOS001 (issue #917): a req.on('data') handler that
        accumulates chunks into a string/Buffer/array with no
        byte-length guard, and express/bodyParser middleware with
        limit: Infinity, fire; a length check that destroys the
        request, a finite limit: option, a bare express.json()
        (body-parser's 100kb default), a streamed (not buffered)
        chunk, and commented-out or quoted sink text stay silent."""
        cases = [
            # the issue's snippet
            ("app.post('/up', (req, res) => { let b=''; "
             "req.on('data', c => b += c); "
             "req.on('end', () => res.send(b)); });\n", 1),
            ("const chunks = [];\n"
             "request.on('data', (chunk) => { "
             "chunks.push(chunk); });\n", 1),
            ("let body = Buffer.alloc(0);\n"
             "req.on('data', function (chunk) { "
             "body = body + chunk; });\n", 1),
            ("app.use(express.json({ limit: Infinity }));\n", 1),
            ("app.use(bodyParser.urlencoded({ extended: true, "
             "limit: Number.POSITIVE_INFINITY }));\n", 1),
            # a length check with no abort still buffers everything
            ("req.on('data', (c) => { b += c; "
             "if (b.length > 1024) { console.log('big'); } });\n", 1),
            # guarded accumulation: length check destroys the request
            ("app.post('/up', (req, res) => { let b=''; "
             "req.on('data', c => { b += c; "
             "if (b.length > 1048576) { req.destroy(); } }); });\n",
             0),
            # finite limit, and the bare call's 100kb default
            ("app.use(express.json({ limit: '100kb' }));\n", 0),
            ("app.use(express.json());\n", 0),
            ("app.use(bodyParser.json({ limit: '10kb' }));\n", 0),
            # streamed onward, not buffered whole
            ("req.on('data', (c) => { out.write(c); });\n", 0),
            # commented-out and quoted sink text is inert
            ("// req.on('data', c => b += c);\n"
             "const note = \"req.on('data', c => b += c)\";\n", 0),
            ("/* app.use(express.json({ limit: Infinity })); */\n", 0),
        ]
        for src, want in cases:
            findings = self._scan_source(src, ".js")
            found = [f for f in findings if f["rule_id"] == "DOS001"]
            self.assertEqual(
                len(found), want,
                f"DOS001 expected {want} hit(s), got {len(found)} "
                f"for:\n{src}")
            if want:
                self.assertEqual(found[0]["severity"], "medium",
                                 "DOS001 must be medium")
        # Fixture lines marked DOS001 must fire on their own line.
        _code, findings = scan(os.path.join(FIX, "js_vuln.js"))
        hits = {f["line"] for f in findings if f["rule_id"] == "DOS001"}
        with open(os.path.join(FIX, "js_vuln.js"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if line.rstrip().endswith("// DOS001")
        }
        self.assertTrue(expected_lines.issubset(hits),
                        f"DOS001 missing from fixture lines "
                        f"{sorted(expected_lines - hits)}")

    def test_csrf001_go(self):
        """Issue #79: CSRF001 Go port — a served Go app that registers
        state-changing handlers fires once, at the first registration;
        gin/chi POST, chi .Method("PUT"/"DELETE"), mux HandleFunc, Go
        1.22 "POST /..." patterns and bare registrations with no method
        restriction all count, while GET-only routes, a token-middleware
        marker, a strict same-site cookie marker, and a routes file
        that is never served stay silent."""
        served = ("package main\n\nimport (\n\t\"fmt\"\n\t\"log\"\n"
                  "\t\"net/http\"\n\t\"os\"\n)\n\n"
                  "func submitForm(w http.ResponseWriter, "
                  "r *http.Request) {\n\tfmt.Fprint(w, \"saved\")\n}\n\n")
        serve = ("\nfunc main() {\n"
                 "\tlog.Fatal(http.ListenAndServe(\":8080\", nil))\n}\n")
        # (source, text the single hit must land on, or None = silent)
        cases = [
            (served + "func routes(r *gin.Engine) {\n"
             "\tr.POST(\"/submit\", submitForm)\n}\n" + serve,
             "r.POST(\"/submit\", submitForm)"),
            (served + "func routes(r chi.Router) {\n"
             "\tr.Post(\"/submit\", submitForm)\n"
             "\tr.Method(\"PUT\", \"/update\", submitForm)\n}\n" + serve,
             "r.Post(\"/submit\", submitForm)"),
            (served + "func routes(r chi.Router) {\n"
             "\tr.Method(\"DELETE\", \"/remove\", submitForm)\n}\n" + serve,
             "r.Method(\"DELETE\", \"/remove\", submitForm)"),
            (served + "func routes(mux *mux.Router) {\n"
             "\tmux.HandleFunc(\"/update\", submitForm)\n"
             "\thttp.HandleFunc(\"POST /api/delete\", submitForm)\n}\n"
             + serve,
             "mux.HandleFunc(\"/update\", submitForm)"),
            (served + "func routes() {\n"
             "\thttp.Handle(\"/submit\", submitForm)\n}\n" + serve,
             "http.Handle(\"/submit\", submitForm)"),
            (served + "func routes(mux *mux.Router) {\n"
             "\tmux.HandleFunc(\"/submit\", submitForm)"
             ".Methods(\"GET\", \"POST\")\n}\n" + serve,
             ".Methods(\"GET\", \"POST\")"),
            # GET-only routes stay silent
            (served + "func routes(r *gin.Engine, mux *mux.Router) {\n"
             "\tr.GET(\"/info\", submitForm)\n"
             "\tr.Get(\"/users\", submitForm)\n"
             "\tr.Method(\"GET\", \"/info\", submitForm)\n"
             "\thttp.HandleFunc(\"GET /ok\", submitForm)\n"
             "\tmux.HandleFunc(\"/info\", submitForm).Methods(\"GET\")\n"
             "}\n" + serve,
             None),
            # token middleware marker covers the whole file
            (served + "func routes(r *gin.Engine) {\n"
             "\ttokenMiddleware := csrf.Protect("
             "[]byte(os.Getenv(\"CSRF_KEY\")))\n"
             "\tr.Use(tokenMiddleware)\n"
             "\tr.POST(\"/submit\", submitForm)\n}\n" + serve,
             None),
            # strict same-site session cookie marker covers the file
            (served + "func setSession(w http.ResponseWriter) {\n"
             "\thttp.SetCookie(w, &http.Cookie{Name: \"session\", "
             "Value: \"abc\", SameSite: http.SameSiteStrictMode, "
             "Secure: true, HttpOnly: true})\n}\n\n"
             "func routes(r *gin.Engine) {\n"
             "\tr.POST(\"/submit\", submitForm)\n}\n" + serve,
             None),
            # routes file that is never served: no entrypoint
            ("package main\n\n"
             "func routes(r *gin.Engine) {\n"
             "\tr.POST(\"/submit\", submitForm)\n}\n",
             None),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".go")
            hits = [f for f in findings if f["rule_id"] == "CSRF001"]
            lines = source.splitlines()
            if want is None:
                self.assertEqual(
                    hits, [],
                    "CSRF001 must stay silent, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
            else:
                self.assertEqual(
                    len(hits), 1,
                    "CSRF001 must fire exactly once, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
                hit_line = lines[hits[0]["line"] - 1]
                self.assertIn(
                    want, hit_line,
                    "CSRF001 hit the wrong line "
                    f"(want {want!r} on {hit_line!r}):\n{source}")

    def test_csrf001_rs(self):
        """Issue #773: CSRF001 Rust port — a served axum/actix-web app
        that registers state-changing handlers fires once, at the first
        registration; axum post/put/delete, a bare handler, a multi-line
        .route( and actix web::post/web::delete all count, while
        GET-only routes, a token-middleware marker, a strict same-site
        cookie marker, a reqwest client call, a registration named only
        in a comment, and a routes file that is never served stay
        silent."""
        served = ("use axum::{Router, routing::{get, post, put, delete}};\n"
                  "use actix_web::{web, App, HttpServer};\n\n"
                  "async fn submit() {}\n"
                  "async fn show() {}\n"
                  "async fn update() {}\n"
                  "async fn remove() {}\n\n")
        axum_serve = ("\n#[tokio::main]\nasync fn main() {\n"
                      "\tlet listener = tokio::net::TcpListener::bind("
                      "\"127.0.0.1:3000\").await.unwrap();\n"
                      "\taxum::serve(listener, app).await.unwrap();\n}\n")
        actix_serve = ("\n#[actix_web::main]\nasync fn main() -> "
                       "std::io::Result<()> {\n"
                       "\tHttpServer::new(|| App::new())\n"
                       "\t\t.bind(\"127.0.0.1:8080\")?\n"
                       "\t\t.run()\n"
                       "\t\t.await\n}\n")
        # (source, text the single hit must land on, or None = silent)
        cases = [
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/submit\", post(submit));\n"
             "}\n" + axum_serve,
             ".route(\"/submit\", post(submit))"),
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/update\", "
             "get(show).put(update));\n}\n" + axum_serve,
             ".route(\"/update\", get(show).put(update))"),
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/legacy\", submit);\n}\n"
             + axum_serve,
             ".route(\"/legacy\", submit)"),
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\n"
             "\t\t\"/multi\",\n"
             "\t\tpost(submit),\n"
             "\t);\n}\n" + axum_serve,
             ".route("),
            (served + "fn routes() {\n"
             "\tlet app = App::new().route(\"/submit\", "
             "web::post().to(submit));\n}\n" + actix_serve,
             ".route(\"/submit\", web::post().to(submit))"),
            (served + "fn routes() {\n"
             "\tlet app = web::resource(\"/remove\")"
             ".route(web::delete().to(remove));\n}\n" + actix_serve,
             ".route(web::delete().to(remove))"),
            # a chained GET route before a POST route does not mask it
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/info\", get(show))"
             ".route(\"/submit\", post(submit));\n}\n" + axum_serve,
             ".route(\"/submit\", post(submit))"),
            # GET-only routes stay silent
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/info\", get(show));\n"
             "\tlet actix = App::new().route(\"/info\", "
             "web::get().to(show));\n}\n" + axum_serve,
             None),
            # token middleware marker covers the whole file
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/submit\", post(submit))"
             ".layer(CsrfConfig::new());\n}\n" + axum_serve,
             None),
            # strict same-site session cookie marker covers the file
            (served + "fn session() {\n"
             "\tlet cookie = Cookie::build(\"session\", \"abc\")\n"
             "\t\t.same_site(SameSite::Strict)\n"
             "\t\t.http_only(true).secure(true).finish();\n}\n\n"
             "fn routes() {\n"
             "\tlet app = Router::new().route(\"/submit\", post(submit));\n"
             "}\n" + axum_serve,
             None),
            # a reqwest client call is not a route registration
            (served + "async fn fetch() {\n"
             "\tlet client = reqwest::Client::new();\n"
             "\tlet _r = client.post(\"https://example.com/submit\")"
             ".send().await.unwrap();\n}\n\n"
             "fn routes() {\n"
             "\tlet app = Router::new().route(\"/\", get(show));\n}\n"
             + axum_serve,
             None),
            # a registration named only in a comment stays silent
            (served + "fn routes() {\n"
             "\t// .route(\"/submit\", post(submit)) is planned, "
             "not wired yet\n"
             "\tlet app = Router::new().route(\"/\", get(show));\n}\n"
             + axum_serve,
             None),
            # routes file that is never served: no entrypoint
            (served + "fn routes() {\n"
             "\tlet app = Router::new().route(\"/submit\", post(submit));\n"
             "}\n",
             None),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".rs")
            hits = [f for f in findings if f["rule_id"] == "CSRF001"]
            lines = source.splitlines()
            if want is None:
                self.assertEqual(
                    hits, [],
                    "CSRF001 must stay silent, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
            else:
                self.assertEqual(
                    len(hits), 1,
                    "CSRF001 must fire exactly once, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
                hit_line = lines[hits[0]["line"] - 1]
                self.assertIn(
                    want, hit_line,
                    "CSRF001 hit the wrong line "
                    f"(want {want!r} on {hit_line!r}):\n{source}")
        # Fixture lines: CSRF001 fires exactly once on rs_vuln.rs, at
        # the first new registration, and never on rs_clean.rs.
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hits = [f for f in findings if f["rule_id"] == "CSRF001"]
        self.assertEqual([f["line"] for f in hits], [296],
                         "CSRF001 must fire exactly once on rs_vuln.rs")
        _code, findings = scan(os.path.join(FIX, "rs_clean.rs"))
        self.assertEqual([f for f in findings if f["rule_id"] == "CSRF001"],
                         [],
                         "CSRF001 must stay silent on rs_clean.rs")

    def test_csrf001_php(self):
        """Issue #165: CSRF001 PHP port — a PHP POST handler with no
        token check fires once, at the first $_POST line; the
        hash_equals session-token control stays silent. Both snippets
        send the baseline security headers so the HDR001 PHP branch
        (issue #300, landed after PR #179) does not fire on them."""
        headers = (
            "<?php\n"
            "header(\"Content-Security-Policy: default-src 'self'\");\n"
            "header(\"X-Frame-Options: DENY\");\n"
            "header(\"X-Content-Type-Options: nosniff\");\n"
            "header(\"Strict-Transport-Security: "
            "max-age=31536000; includeSubDomains\");\n"
        )
        vuln = (
            headers +
            "session_start();\n"
            "if ($_SERVER[\"REQUEST_METHOD\"] === \"POST\") {\n"
            "    $email = $_POST[\"email\"];\n"
            "    update_profile($email);\n"
            "    echo \"saved\";\n"
            "}\n"
        )
        safe = (
            headers +
            "session_start();\n"
            "if ($_SERVER[\"REQUEST_METHOD\"] === \"POST\") {\n"
            "    if (!hash_equals($_SESSION[\"csrf_token\"],\n"
            "            $_POST[\"csrf_token\"])) {\n"
            "        http_response_code(403);\n"
            "        exit;\n"
            "    }\n"
            "    $email = $_POST[\"email\"];\n"
            "    update_profile($email);\n"
            "    echo \"saved\";\n"
            "}\n"
        )
        for src, should_fire in ((vuln, True), (safe, False)):
            findings = self._scan_source(src, ".php")
            fired = {f["rule_id"] for f in findings}
            if should_fire:
                self.assertEqual(fired, {"CSRF001"},
                                 "PHP POST handler without a token "
                                 "check should fire only CSRF001")
                lines = [f["line"] for f in findings
                         if f["rule_id"] == "CSRF001"]
                self.assertEqual(lines, [8],
                                 "CSRF001 should fire once at the "
                                 "first $_POST line")
            else:
                self.assertEqual(fired, set(),
                                 "hash_equals session-token control "
                                 "should stay silent")

    def test_auth001_php(self):
        """Issue #164: AUTH001 PHP port — Laravel ``Route::`` routes and
        Symfony ``#[Route]`` attributes under a sensitive path fire
        (medium) when no auth middleware / ``#[IsGranted]`` covers them:
        chain and group middleware (fluent and group-array forms),
        prefix groups, class-level prefixes, named ``path:`` arguments
        and invokable controllers all resolve, while commented-out or
        quoted route text, non-auth middleware, and plain PHP files
        stay silent."""
        # (source, AUTH001 hit lines; [] = silent)
        cases = [
            # the issue's reproduction: two unprotected routes fire,
            # the ->middleware("auth") control stays silent
            ("<?php\n"
             "Route::get(\"/admin/users\", [AdminController::class, \"users\"]);\n"
             "Route::post(\"/admin/settings\", [AdminController::class, \"updateSettings\"]);\n"
             "Route::get(\"/admin/reports\", [AdminController::class, \"reports\"])->middleware(\"auth\");\n",
             [2, 3]),
            # multiline chain and array middleware forms stay silent
            ("<?php\n"
             "Route::get('/admin/users', [C::class, 'u'])\n"
             "    ->middleware('auth');\n"
             "Route::get('/admin/audit', [C::class, 'a'])->middleware(['auth:sanctum', 'verified']);\n"
             "Route::middleware('auth')->get('/admin/logs', [C::class, 'l']);\n",
             []),
            # non-auth middleware does not cover the route
            ("<?php\n"
             "Route::get('/admin/users', [C::class, 'u'])->middleware('throttle:60,1');\n",
             [2]),
            # prefix group fires; middleware groups (fluent and
            # group-array) cover their routes
            ("<?php\n"
             "Route::prefix('admin')->group(function () {\n"
             "    Route::get('/users', [C::class, 'u']);\n"
             "});\n"
             "Route::middleware('auth')->group(function () {\n"
             "    Route::get('/admin/audit', [C::class, 'a']);\n"
             "});\n"
             "Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {\n"
             "    Route::get('/logs', [C::class, 'l']);\n"
             "});\n",
             [3]),
            # no leading slash, resource and match registrations fire;
            # a public route stays silent
            ("<?php\n"
             "Route::get('admin/users', [C::class, 'u']);\n"
             "Route::resource('/admin/posts', C::class);\n"
             "Route::match(['get', 'post'], '/admin/search', [C::class, 's']);\n"
             "Route::get('/home', [C::class, 'h']);\n",
             [2, 3, 4]),
            # commented-out and quoted route text is not a route; a
            # trailing comment naming auth is not middleware
            ("<?php\n"
             "// Route::get('/admin/users', [C::class, 'u']);\n"
             "$s = \"Route::get('/admin/audit', x)\";\n"
             "Route::get('/admin/logs', [C::class, 'l']); // AUTH001 auth\n",
             [4]),
            # plain PHP with no Route:: / #[Route] is never swept in
            ("<?php\n$x = $_GET['a'];\necho $x;\n",
             []),
            # Symfony: unprotected method fires; method-level
            # IsGranted covers it
            ("<?php\n"
             "class C {\n"
             "    #[Route('/admin/users')]\n"
             "    public function users() {}\n"
             "    #[Route('/admin/audit')]\n"
             "    #[IsGranted('ROLE_ADMIN')]\n"
             "    public function audit() {}\n"
             "}\n",
             [3]),
            # Symfony: class prefix joins the method path; class-level
            # IsGranted covers the whole controller
            ("<?php\n"
             "#[Route('/admin')]\n"
             "class C {\n"
             "    #[Route('/users')]\n"
             "    public function users() {}\n"
             "}\n"
             "#[Route('/admin')]\n"
             "#[IsGranted('ROLE_ADMIN')]\n"
             "class D {\n"
             "    #[Route('/users')]\n"
             "    public function users() {}\n"
             "}\n",
             [4]),
            # Symfony: named path: argument and invokable controller
            # routed by the class attribute alone
            ("<?php\n"
             "class C {\n"
             "    #[Route(path: '/admin/users', name: 'u')]\n"
             "    public function users() {}\n"
             "}\n"
             "#[Route('/admin')]\n"
             "class D {\n"
             "    public function __invoke() {}\n"
             "}\n",
             [3, 6]),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".php")
            hits = [f for f in findings if f["rule_id"] == "AUTH001"]
            got = [f["line"] for f in hits]
            self.assertEqual(
                got, want,
                f"AUTH001 hit lines {got}, want {want}:\n{source}")
            for hit in hits:
                self.assertEqual(hit["severity"], "medium")

    def test_auth001_rb(self):
        """Issue #355: AUTH001 Ruby port — a Rails admin controller
        with no authentication fires (medium) once per public action,
        while an authenticated controller, a non-sensitive controller,
        private helpers, `initialize`, and a comment-only auth line
        stay silent. A `skip_before_action` naming an auth callback
        is not authentication."""
        # (source, AUTH001 hit lines; [] = silent)
        cases = [
            # the issue's reproduction: the unprotected action fires
            ("class Admin::UsersController < ApplicationController\n"
             "  def index\n"
             "    @users = User.all\n"
             "    render json: @users\n"
             "  end\n"
             "end\n",
             [2]),
            # the issue's clean example: before_action covers it
            ("class Admin::UsersController < ApplicationController\n"
             "  before_action :authenticate_user!\n"
             "  before_action :require_admin!\n"
             "  def index\n"
             "    @users = User.all\n"
             "  end\n"
             "end\n",
             []),
            # module-nested controller: the namespace is sensitive
            ("module Admin\n"
             "  class UsersController < ApplicationController\n"
             "    def index\n"
             "      @users = User.all\n"
             "    end\n"
             "  end\n"
             "end\n",
             [3]),
            # skip_before_action is an opt-out, not authentication
            ("class Admin::UsersController < ApplicationController\n"
             "  skip_before_action :authenticate_user!\n"
             "  def index\n"
             "    @users = User.all\n"
             "  end\n"
             "end\n",
             [3]),
            # http_basic_authenticate_with covers the controller
            ("class Admin::SettingsController < ApplicationController\n"
             "  http_basic_authenticate_with name: 'a', password: 'b'\n"
             "  def show\n"
             "    render json: {}\n"
             "  end\n"
             "end\n",
             []),
            # authenticate_or_request_with_http_token covers it
            ("class Admin::UsersController < ApplicationController\n"
             "  before_action :authenticate_or_request_with_http_token\n"
             "  def index\n"
             "    @users = User.all\n"
             "  end\n"
             "end\n",
             []),
            # a non-sensitive controller is never swept in
            ("class UsersController < ApplicationController\n"
             "  def index\n"
             "    @users = User.all\n"
             "  end\n"
             "end\n",
             []),
            # auth named only in a comment does not count; private
            # helpers and initialize are not actions
            ("class Admin::DashboardController < ApplicationController\n"
             "  # before_action :authenticate_user!\n"
             "  def index\n"
             "    render json: {}\n"
             "  end\n"
             "  def initialize\n"
             "    @x = 1\n"
             "  end\n"
             "  private\n"
             "  def helper\n"
             "    1\n"
             "  end\n"
             "end\n",
             [3]),
            # parenthesised before_action and :require_login count
            ("class Admin::UsersController < ApplicationController\n"
             "  before_action(:require_login)\n"
             "  def index\n"
             "    @users = User.all\n"
             "  end\n"
             "end\n",
             []),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".rb")
            hits = [f for f in findings if f["rule_id"] == "AUTH001"]
            got = [f["line"] for f in hits]
            self.assertEqual(
                got, want,
                f"AUTH001 hit lines {got}, want {want}:\n{source}")
            for hit in hits:
                self.assertEqual(hit["severity"], "medium")

    def test_auth001_rs(self):
        """Issue #775: AUTH001 Rust port — an axum / actix-web route
        under a sensitive path fires (medium) when no auth middleware
        covers it: the issue's ``Router::route`` case, chained
        ``.route`` calls, a nested router mounted under /admin, an
        actix scope and a ``web::resource``. The same route stays
        silent under an auth layer (chained after or before the route,
        on the method router, on the router variable, or as a trailing
        router layer), under an actix ``.wrap``, and on a public path;
        a trailing comment naming auth is not middleware."""
        # (source, AUTH001 hit lines; [] = silent)
        cases = [
            # the issue's reproduction: unprotected route fires, the
            # same route under an auth layer stays silent
            ("use axum::{Router, routing::get};\n"
             "async fn list_users() {}\n"
             "fn main() {\n"
             "    let _a = Router::new().route(\"/admin/users\", get(list_users));\n"
             "    let _b = Router::new().route(\"/admin/users\", get(list_users)).layer(AuthLayer);\n"
             "}\n",
             [4]),
            # layer before the route, on the method router, and on the
            # router variable all cover the route
            ("use axum::{Router, routing::get};\n"
             "async fn list_users() {}\n"
             "fn main() {\n"
             "    let _a = Router::new().layer(AuthLayer).route(\"/admin/users\", get(list_users));\n"
             "    let _b = Router::new().route(\"/admin/users\", get(list_users).layer(AuthLayer));\n"
             "    let app = Router::new().route(\"/admin/users\", get(list_users));\n"
             "    let _c = app.layer(AuthLayer);\n"
             "}\n",
             []),
            # multi-line chain: a trailing router layer covers every
            # route, a per-route layer covers only its own route
            ("use axum::{Router, routing::get};\n"
             "async fn list_users() {}\n"
             "async fn settings() {}\n"
             "async fn audit() {}\n"
             "fn main() {\n"
             "    let _a = Router::new()\n"
             "        .route(\"/admin/users\", get(list_users))\n"
             "        .route(\"/admin/settings\", get(settings))\n"
             "        .layer(AuthLayer);\n"
             "    let _b = Router::new()\n"
             "        .route(\"/admin/users\", get(list_users))\n"
             "        .route(\"/admin/audit\", get(audit).layer(AuthLayer));\n"
             "}\n",
             [11]),
            # a nested router mounted under /admin: the inner route
            # fires on its own line; a public route stays silent
            ("use axum::{Router, routing::get};\n"
             "async fn list_users() {}\n"
             "fn main() {\n"
             "    let admin_routes = Router::new().route(\"/users\", get(list_users));\n"
             "    let _a = Router::new().nest(\"/admin\", admin_routes);\n"
             "    let _b = Router::new().route(\"/home\", get(list_users));\n"
             "}\n",
             [4]),
            # actix: a scope route fires, a wrapped scope stays silent
            ("async fn list_users() {}\n"
             "fn main() {\n"
             "    let _a = web::scope(\"/admin\").route(\"/users\", web::get().to(list_users));\n"
             "    let _b = web::scope(\"/admin\").wrap(AuthMiddleware).route(\"/users\", web::get().to(list_users));\n"
             "    let _c = web::resource(\"/admin/reports\").route(web::get().to(list_users));\n"
             "}\n",
             [3, 5]),
            # a trailing comment naming auth is not middleware; the
            # static Router::route form fires too
            ("use axum::{Router, routing::get};\n"
             "async fn list_users() {}\n"
             "fn main() {\n"
             "    let _a = Router::new().route(\"/admin/logs\", get(list_users)); // auth\n"
             "    let _b = Router::route(\"/admin/users\", get(list_users));\n"
             "}\n",
             [4, 5]),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".rs")
            hits = [f for f in findings if f["rule_id"] == "AUTH001"]
            got = [f["line"] for f in hits]
            self.assertEqual(
                got, want,
                f"AUTH001 hit lines {got}, want {want}:\n{source}")
            for hit in hits:
                self.assertEqual(hit["severity"], "medium")
        # Fixture lines marked AUTH001 must fire on their own line.
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hits = {f["line"] for f in findings if f["rule_id"] == "AUTH001"}
        with open(os.path.join(FIX, "rs_vuln.rs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if line.rstrip().endswith("// AUTH001")
        }
        self.assertEqual(
            hits, expected_lines,
            "AUTH001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hits)}, "
            f"extra {sorted(hits - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "AUTH001"}, {"medium"})

    def test_zip001_go(self):
        """Issue #158: ZIP001 Go port — os.Create / os.OpenFile /
        os.WriteFile whose path is built from a zip/tar member name
        (f.Name, hdr.Name, or a variable assigned from one) fires
        once per sink when the file uses archive/zip or archive/tar;
        a guarded extraction (filepath.Clean + destination-prefix
        check), a fixed output path, a file with no archive import,
        and a member name named only in a comment stay silent."""
        head = ("package main\n\nimport (\n\t\"archive/tar\"\n"
                "\t\"archive/zip\"\n\t\"fmt\"\n\t\"io\"\n\t\"os\"\n"
                "\t\"path/filepath\"\n\t\"strings\"\n)\n\n")
        # (source, text the single hit must land on, or None = silent)
        cases = [
            (head + "func extractZip(archive, dest string) {\n"
             "\tzr, _ := zip.OpenReader(archive)\n"
             "\tdefer zr.Close()\n"
             "\tfor _, f := range zr.File {\n"
             "\t\trc, _ := f.Open()\n"
             "\t\tout, _ := os.Create(filepath.Join(dest, f.Name))\n"
             "\t\tio.Copy(out, rc)\n\t}\n}\n",
             "os.Create(filepath.Join(dest, f.Name))"),
            (head + "func extractTar(archive, dest string) {\n"
             "\ttf, _ := os.Open(archive)\n"
             "\tdefer tf.Close()\n"
             "\ttr := tar.NewReader(tf)\n"
             "\tfor {\n"
             "\t\thdr, err := tr.Next()\n"
             "\t\tif err == io.EOF {\n\t\t\tbreak\n\t\t}\n"
             "\t\tout, _ := os.OpenFile(filepath.Join(dest, hdr.Name), "
             "os.O_CREATE|os.O_WRONLY, 0644)\n"
             "\t\tio.Copy(out, tr)\n\t}\n}\n",
             "os.OpenFile(filepath.Join(dest, hdr.Name)"),
            (head + "func extractZipNamed(archive, dest string) {\n"
             "\tzr, _ := zip.OpenReader(archive)\n"
             "\tdefer zr.Close()\n"
             "\tfor _, f := range zr.File {\n"
             "\t\tname := f.Name\n"
             "\t\trc, _ := f.Open()\n"
             "\t\tdata, _ := io.ReadAll(rc)\n"
             "\t\t_ = os.WriteFile(filepath.Join(dest, name), data, 0644)\n"
             "\t}\n}\n",
             "os.WriteFile(filepath.Join(dest, name)"),
            # path built with fmt.Sprintf from a member name
            (head + "func extractZipFmt(archive, dest string) {\n"
             "\tzr, _ := zip.OpenReader(archive)\n"
             "\tdefer zr.Close()\n"
             "\tfor _, f := range zr.File {\n"
             "\t\tout, _ := os.Create(fmt.Sprintf(\"%s/%s\", dest, f.Name))\n"
             "\t\t_ = out\n\t}\n}\n",
             "os.Create(fmt.Sprintf("),
            # sink call split across lines still fires on its first line
            (head + "func extractZipSplit(archive, dest string) {\n"
             "\tzr, _ := zip.OpenReader(archive)\n"
             "\tdefer zr.Close()\n"
             "\tfor _, f := range zr.File {\n"
             "\t\tout, _ := os.Create(\n"
             "\t\t\tfilepath.Join(dest, f.Name))\n"
             "\t\t_ = out\n\t}\n}\n",
             "out, _ := os.Create("),
            # guarded extraction: Clean + prefix check stays silent
            (head + "func extractZipGuarded(archive, dest string) error {\n"
             "\tr, err := zip.OpenReader(archive)\n"
             "\tif err != nil {\n\t\treturn err\n\t}\n"
             "\tdefer r.Close()\n"
             "\tfor _, f := range r.File {\n"
             "\t\tpath := filepath.Join(dest, f.Name)\n"
             "\t\tif !strings.HasPrefix(filepath.Clean(path), "
             "filepath.Clean(dest)+string(os.PathSeparator)) {\n"
             "\t\t\treturn fmt.Errorf(\"illegal path\")\n\t\t}\n"
             "\t\tout, err := os.Create(path)\n"
             "\t\t_ = out\n\t\t_ = err\n\t}\n\treturn nil\n}\n",
             None),
            # fixed output path in a zip-using file stays silent
            (head + "func extractZipFixed(archive, dest string) {\n"
             "\tzr, _ := zip.OpenReader(archive)\n"
             "\tdefer zr.Close()\n"
             "\tfor _, f := range zr.File {\n"
             "\t\t_ = f\n"
             "\t\tout, _ := os.Create(filepath.Join(dest, \"fixed.txt\"))\n"
             "\t\t_ = out\n\t}\n}\n",
             None),
            # no archive import: member-shaped code is not an extraction
            ("package main\n\nimport (\n\t\"os\"\n"
             "\t\"path/filepath\"\n)\n\n"
             "func writeNamed(dest, name string) {\n"
             "\t_ = os.Create(filepath.Join(dest, name))\n}\n",
             None),
            # member name named only in a comment stays silent
            (head + "func extractZipComment(archive, dest string) {\n"
             "\t// f.Name is validated by the caller before this runs\n"
             "\tout, _ := os.Create(filepath.Join(dest, \"fixed.txt\"))\n"
             "\t_ = out\n}\n",
             None),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".go")
            hits = [f for f in findings if f["rule_id"] == "ZIP001"]
            lines = source.splitlines()
            if want is None:
                self.assertEqual(
                    hits, [],
                    "ZIP001 must stay silent, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
            else:
                self.assertEqual(
                    len(hits), 1,
                    "ZIP001 must fire exactly once, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
                hit_line = lines[hits[0]["line"] - 1]
                self.assertIn(
                    want, hit_line,
                    "ZIP001 hit the wrong line "
                    f"(want {want!r} on {hit_line!r}):\n{source}")

    def test_zip001_ruby(self):
        """Issue #213: ZIP001 Ruby port — entry.extract / zip.extract
        inside a Zip::File.open block fires once per sink when the
        target path is built from the entry name (directly, through a
        variable, via interpolation, or bare — the destination then
        defaults to the entry name); a guarded extraction (resolved
        path verified to stay inside the destination, or an entry-name
        '..' check), a fixed destination, read-only entry access, a
        sink named only in a comment or a string, and a file with no
        rubyzip use stay silent."""
        head = "require 'zip'\n"
        # (source, text the single hit must land on, or None = silent)
        cases = [
            (head + "Zip::File.open(params[:archive]) do |zip|\n"
             "  zip.each do |entry|\n"
             "    entry.extract(File.join('/tmp/unpacked', entry.name))\n"
             "  end\nend\n",
             "entry.extract(File.join('/tmp/unpacked', entry.name))"),
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    zip.extract(entry, File.join('/tmp/out', entry.name))\n"
             "  end\nend\n",
             "zip.extract(entry, File.join("),
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    name = entry.name\n"
             "    entry.extract(File.join('/tmp/out', name))\n"
             "  end\nend\n",
             "entry.extract(File.join('/tmp/out', name))"),
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    target = File.join('/tmp/out', entry.name)\n"
             "    entry.extract(target)\n"
             "  end\nend\n",
             "entry.extract(target)"),
            # bare entry.extract: dest defaults to the entry name
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    entry.extract\n"
             "  end\nend\n",
             "entry.extract"),
            # sink call split across lines still fires on its first line
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    entry.extract(\n"
             "      File.join('/tmp/out', entry.name))\n"
             "  end\nend\n",
             "entry.extract("),
            # brace form
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each { |entry| "
             "entry.extract(File.join('/tmp/out', entry.name)) }\n"
             "end\n",
             "entry.extract(File.join("),
            # interpolated entry name in the destination
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    entry.extract(File.join('/tmp/out', \"#{entry.name}\"))\n"
             "  end\nend\n",
             "entry.extract(File.join("),
            # guarded extraction: expand_path + start_with? stays silent
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    target = File.expand_path(File.join('/tmp/out', entry.name))\n"
             "    next unless target.start_with?(File.expand_path('/tmp/out') + File::SEPARATOR)\n"
             "    entry.extract(target)\n"
             "  end\nend\n",
             None),
            # entry-name traversal check stays silent
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    next if entry.name.include?('..')\n"
             "    entry.extract(File.join('/tmp/out', entry.name))\n"
             "  end\nend\n",
             None),
            # fixed destination stays silent
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    entry.extract('/tmp/fixed.txt')\n"
             "  end\nend\n",
             None),
            # read-only entry access stays silent
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    content = entry.get_input_stream.read\n"
             "    puts content\n"
             "  end\nend\n",
             None),
            # sink named only in a comment stays silent
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    # entry.extract(File.join('/tmp/out', entry.name))\n"
             "  end\nend\n",
             None),
            # sink named only in a string stays silent
            (head + "Zip::File.open('a.zip') do |zip|\n"
             "  zip.each do |entry|\n"
             "    example = \"entry.extract(File.join('/tmp/out', entry.name))\"\n"
             "    puts example\n"
             "  end\nend\n",
             None),
            # no rubyzip use: an .extract call elsewhere is not an extraction
            ("entries.each do |entry|\n"
             "  entry.extract(File.join('/tmp/out', entry.name))\n"
             "end\n",
             None),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".rb")
            hits = [f for f in findings if f["rule_id"] == "ZIP001"]
            lines = source.splitlines()
            if want is None:
                self.assertEqual(
                    hits, [],
                    "ZIP001 must stay silent, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
            else:
                self.assertEqual(
                    len(hits), 1,
                    "ZIP001 must fire exactly once, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
                hit_line = lines[hits[0]["line"] - 1]
                self.assertIn(
                    want, hit_line,
                    "ZIP001 hit the wrong line "
                    f"(want {want!r} on {hit_line!r}):\n{source}")

    def test_vue_svelte_script_block_lines(self):
        """Issue #146: EVAL001 in a .vue/.svelte <script> block fires at
        the real line in the component file; template/markup lines that
        merely mention the same sink stay silent."""
        for name, expected_lines in (
                ("vue_vuln.vue", {10, 11, 16}),
                ("svelte_vuln.svelte", {3, 4})):
            _code, findings = scan(os.path.join(FIX, name))
            eval_lines = {f["line"] for f in findings
                          if f["rule_id"] == "EVAL001"}
            self.assertEqual(
                eval_lines, expected_lines,
                f"{name}: EVAL001 lines mismatch: "
                f"missing {sorted(expected_lines - eval_lines)}, "
                f"extra {sorted(eval_lines - expected_lines)}")

    def test_ruby_zip001_fixture_lines(self):
        """Issue #213: every ZIP001-marked line in ruby_vuln.rb fires
        ZIP001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        zip_lines = {f["line"] for f in findings
                     if f["rule_id"] == "ZIP001"}
        with open(os.path.join(FIX, "ruby_vuln.rb"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# ZIP001" in line
        }
        self.assertEqual(
            zip_lines, expected_lines,
            "ZIP001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - zip_lines)}, "
            f"extra {sorted(zip_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "ZIP001"}, {"high"})

    def test_zip001_cs(self):
        """Issue #474: ZIP001 C# port — ZipFile.ExtractToDirectory
        fires once, and ZipArchiveEntry.ExtractToFile fires once when
        its target path is built from the entry name (entry.FullName,
        directly, through a variable, via interpolation, or from a
        ZipArchiveEntry parameter); a guarded extraction (resolved
        path verified to stay inside the destination, or an
        entry-name '..' check), a fixed destination, an entry.Name
        target, read-only entry access, a sink named only in a
        comment, and a file with no zip use stay silent."""
        head = ("using System.IO.Compression;\nusing System.IO;\n")
        # (source, text the single hit must land on, or None = silent)
        cases = [
            (head + "ZipFile.ExtractToDirectory(uploadPath, destDir);\n",
             "ZipFile.ExtractToDirectory(uploadPath, destDir)"),
            (head + "using (var archive = ZipFile.OpenRead(uploadPath))\n"
             "{\n"
             "    foreach (var entry in archive.Entries)\n"
             "    {\n"
             "        entry.ExtractToFile(Path.Combine(destDir, entry.FullName));\n"
             "    }\n"
             "}\n",
             "entry.ExtractToFile(Path.Combine("),
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    var target = Path.Combine(destDir, entry.FullName);\n"
             "    entry.ExtractToFile(target);\n"
             "}\n",
             "entry.ExtractToFile(target)"),
            (head + "var archive = ZipFile.OpenRead(uploadPath);\n"
             "var entry = archive.GetEntry(\"file.txt\");\n"
             "entry.ExtractToFile(Path.Combine(destDir, entry.FullName));\n",
             "entry.ExtractToFile(Path.Combine("),
            (head + "public void Extract(ZipArchiveEntry entry, string destDir)\n"
             "{\n"
             "    entry.ExtractToFile(Path.Combine(destDir, entry.FullName));\n"
             "}\n",
             "entry.ExtractToFile(Path.Combine("),
            # sink call split across lines still fires on its first line
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    entry.ExtractToFile(\n"
             "        Path.Combine(destDir, entry.FullName));\n"
             "}\n",
             "entry.ExtractToFile("),
            # interpolated entry name in the destination
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    entry.ExtractToFile($\"{destDir}/{entry.FullName}\");\n"
             "}\n",
             "entry.ExtractToFile($\""),
            # guarded extraction: GetFullPath + StartsWith stays silent
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    var target = Path.GetFullPath(Path.Combine(destDir, entry.FullName));\n"
             "    if (!target.StartsWith(Path.GetFullPath(destDir))) continue;\n"
             "    entry.ExtractToFile(target);\n"
             "}\n",
             None),
            # entry-name traversal check stays silent
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    if (entry.FullName.Contains(\"..\")) continue;\n"
             "    entry.ExtractToFile(Path.Combine(destDir, entry.FullName));\n"
             "}\n",
             None),
            # fixed destination stays silent
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    entry.ExtractToFile(\"/tmp/fixed.txt\");\n"
             "}\n",
             None),
            # entry.Name alone cannot traverse, so it stays silent
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    entry.ExtractToFile(Path.Combine(destDir, entry.Name));\n"
             "}\n",
             None),
            # read-only entry access stays silent
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    var name = entry.FullName;\n"
             "    Console.WriteLine(name);\n"
             "}\n",
             None),
            # sink named only in a comment stays silent
            (head + "foreach (var entry in archive.Entries)\n"
             "{\n"
             "    // entry.ExtractToFile(Path.Combine(destDir, entry.FullName))\n"
             "}\n",
             None),
            # no zip use: an .ExtractToFile call elsewhere is not an extraction
            ("foreach (var entry in archive.Entries)\n"
             "{\n"
             "    entry.ExtractToFile(Path.Combine(destDir, entry.FullName));\n"
             "}\n",
             None),
        ]
        for source, want in cases:
            findings = self._scan_source(source, ".cs")
            hits = [f for f in findings if f["rule_id"] == "ZIP001"]
            lines = source.splitlines()
            if want is None:
                self.assertEqual(
                    hits, [],
                    "ZIP001 must stay silent, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
            else:
                self.assertEqual(
                    len(hits), 1,
                    "ZIP001 must fire exactly once, got "
                    f"{[(f['rule_id'], f['line']) for f in hits]}:\n{source}")
                hit_line = lines[hits[0]["line"] - 1]
                self.assertIn(
                    want, hit_line,
                    "ZIP001 hit the wrong line "
                    f"(want {want!r} on {hit_line!r}):\n{source}")

    def test_csharp_deser001_fixture_lines(self):
        """Issue #842: every DESER001-marked line in cs_vuln.cs fires
        DESER001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "cs_vuln.cs"))
        deser_lines = {f["line"] for f in findings
                       if f["rule_id"] == "DESER001"}
        with open(os.path.join(FIX, "cs_vuln.cs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// DESER001" in line
        }
        self.assertEqual(
            deser_lines, expected_lines,
            "DESER001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - deser_lines)}, "
            f"extra {sorted(deser_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "DESER001"}, {"high", "medium"})

    def test_deser001_cs(self):
        """DESER001 (C#): JsonConvert calls fire only when the call runs
        under dangerous settings — a tracked settings variable, an
        inline settings object, or a later property assignment.
        Default settings, None, a constant payload and a sink named
        only in a comment stay silent (issue #842)."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "using Newtonsoft.Json;\n"                                  # 1
            "var userJson = Request.Query[\"json\"];\n"                  # 2
            "var settings = new JsonSerializerSettings "                # 3
            "{ TypeNameHandling = TypeNameHandling.All };\n"
            "var a = JsonConvert.DeserializeObject<object>(userJson, settings);\n"  # 4
            "var b = JsonConvert.DeserializeObject<object>(\n"          # 5
            "    Request.Query[\"p\"], settings);\n"                     # 6
            "var c = JsonConvert.DeserializeObject<object>(\n"          # 7
            "    \"{\\\"x\\\": 1}\", settings);\n"                       # 8
            "var d = JsonConvert.DeserializeObject<object>(userJson);\n"  # 9
            "// JsonConvert.DeserializeObject<object>(userJson, settings);\n"  # 10
            "var auto = new JsonSerializerSettings "                    # 11
            "{ TypeNameHandling = TypeNameHandling.Auto };\n"
            "var e = JsonConvert.DeserializeObject<object>(userJson, auto);\n"  # 12
            "var none = new JsonSerializerSettings "                    # 13
            "{ TypeNameHandling = TypeNameHandling.None };\n"
            "var f = JsonConvert.DeserializeObject<object>(userJson, none);\n"  # 14
            "var g = JsonConvert.DeserializeObject<object>(userJson,\n"  # 15
            "    new JsonSerializerSettings\n"                         # 16
            "    { TypeNameHandling = TypeNameHandling.Arrays });\n"   # 17
            "var late = new JsonSerializerSettings();\n"               # 18
            "late.TypeNameHandling = TypeNameHandling.Objects;\n"      # 19
            "var h = JsonConvert.DeserializeObject<object>(userJson, late);\n"  # 20
        )
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "DESER001"]
            by_line = {f.line: f for f in findings}
            # Lines 4 (tainted, high), 5 (multi-line, high),
            # 12 (Auto setting, high), 15 (inline Arrays settings,
            # high) and 20 (late Objects assignment, high) fire.
            # Lines 7-8 (constant payload), 9 (no settings argument —
            # default settings), 10 (comment) and 14 (None settings)
            # stay silent.
            self.assertEqual(sorted(by_line), [4, 5, 12, 15, 20],
                             "DESER001 C# lines mismatch: "
                             f"{sorted(by_line)}")
            for ln in (4, 5, 12, 15, 20):
                self.assertEqual(by_line[ln].severity, "high",
                                 f"line {ln}: tainted DeserializeObject "
                                 "should be high")
            self.assertTrue(by_line[4].taint,
                            "line 4: finding should carry a taint note")
        finally:
            os.unlink(path)

    def test_deser001_cs_default_settings_silent(self):
        """DESER001 (C#): with no dangerous TypeNameHandling in the
        file, plain JsonConvert calls stay silent — including a
        TypeNameHandling.None settings object (issue #842)."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "using Newtonsoft.Json;\n"
            "var userJson = Request.Query[\"json\"];\n"
            "var a = JsonConvert.DeserializeObject<User>(userJson);\n"
            "var none = new JsonSerializerSettings "
            "{ TypeNameHandling = TypeNameHandling.None };\n"
            "var b = JsonConvert.DeserializeObject<object>(userJson, none);\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "DESER001"]
            self.assertEqual(findings, [],
                             "DESER001 must stay silent without a "
                             "dangerous TypeNameHandling setting")
        finally:
            os.unlink(path)

    def test_csharp_zip001_fixture_lines(self):
        """Issue #474: every ZIP001-marked line in cs_vuln.cs fires
        ZIP001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "cs_vuln.cs"))
        zip_lines = {f["line"] for f in findings
                     if f["rule_id"] == "ZIP001"}
        with open(os.path.join(FIX, "cs_vuln.cs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// ZIP001" in line
        }
        self.assertEqual(
            zip_lines, expected_lines,
            "ZIP001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - zip_lines)}, "
            f"extra {sorted(zip_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "ZIP001"}, {"high"})

    def test_ruby_xss007_fixture_lines(self):
        """Issue #216: every XSS007-marked line in ruby_vuln.rb and
        ruby_vuln.erb fires XSS007, and no other line in either
        fixture does."""
        for name in ("ruby_vuln.rb", "ruby_vuln.erb"):
            with self.subTest(fixture=name):
                _code, findings = scan(os.path.join(FIX, name))
                hit_lines = {f["line"] for f in findings
                             if f["rule_id"] == "XSS007"}
                with open(os.path.join(FIX, name),
                          encoding="utf-8") as fh:
                    lines = fh.readlines()
                expected_lines = {
                    i for i, line in enumerate(lines, 1)
                    if "# XSS007" in line
                }
                self.assertEqual(
                    hit_lines, expected_lines,
                    f"{name}: XSS007 fixture lines mismatch: "
                    f"missing {sorted(expected_lines - hit_lines)}, "
                    f"extra {sorted(hit_lines - expected_lines)}")
                self.assertEqual(
                    {f["severity"] for f in findings
                     if f["rule_id"] == "XSS007"}, {"high"})

    def test_ruby_xss007_silent_idioms(self):
        """Issue #216: a literal string, an escape()-wrapped value,
        and plain <%= ... %> output (default-escaped) stay silent, as
        does sink-shaped text in a comment or a string."""
        rb = (
            'raw("<b>hi</b>")\n'
            '"<b>hi</b>".html_safe\n'
            'raw("a" + "b")\n'
            'raw(escape(params[:name]))\n'
            'escape(params[:name]).html_safe\n'
            '# raw(params[:x])\n'
            'example = "raw(params[:x])"\n'
        )
        self.assertEqual(self._scan_source(rb, ".rb"), [],
                         "XSS007 silent idioms must not fire in .rb")
        erb = (
            '<%= raw("<b>hi</b>") %>\n'
            '<%= "<b>hi</b>".html_safe %>\n'
            '<%= raw(escape(params[:name])) %>\n'
            '<%= params[:name] %>\n'
        )
        self.assertEqual(self._scan_source(erb, ".erb"), [],
                         "XSS007 silent idioms must not fire in .erb")

    def test_ruby_cors002_fixture_lines(self):
        """Issue #283: every CORS002-marked line in ruby_vuln.rb fires
        CORS002, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        hit_lines = {f["line"] for f in findings
                     if f["rule_id"] == "CORS002"}
        with open(os.path.join(FIX, "ruby_vuln.rb"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# CORS002" in line
        }
        self.assertEqual(
            hit_lines, expected_lines,
            "ruby_vuln.rb: CORS002 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hit_lines)}, "
            f"extra {sorted(hit_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "CORS002"}, {"high"})

    def test_ruby_cors002_silent_idioms(self):
        """Issue #283: an explicit origin (not a reflected Origin) and
        a rack-cors block with an explicit origin list plus credentials
        stay silent, while a reflected Origin and credentials combined
        with a wildcard origin both fire."""
        clean = (
            "headers['Access-Control-Allow-Origin'] = 'https://app.example.com'\n"
            "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n"
            "  allow do\n"
            "    origins 'https://app.example.com', 'https://admin.example.com'\n"
            "    resource '*', headers: :any, methods: [:get, :post], credentials: true\n"
            "  end\n"
            "end\n"
        )
        self.assertEqual(self._scan_source(clean, ".rb"), [],
                         "CORS002 clean idioms must not fire in .rb")
        vuln = (
            "headers['Access-Control-Allow-Origin'] = request.headers['Origin']\n"
            "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n"
            "  allow do\n"
            "    origins '*'\n"
            "    resource '*', headers: :any, methods: [:get, :post], credentials: true\n"
            "  end\n"
            "end\n"
        )
        findings = self._scan_source(vuln, ".rb")
        cors = [f for f in findings if f["rule_id"] == "CORS002"]
        self.assertEqual({f["line"] for f in cors}, {1, 5},
                         "reflected Origin (line 1) and credentials with "
                         "wildcard (line 5) must each fire CORS002 once")
        self.assertEqual(len(cors), 2,
                         "reflected Origin + credentials/wildcard = 2 findings")
        # CRLF001 also fires on line 1: a request value written into a
        # response header is its own (correct) finding, not a CORS002
        # false positive, so it is allowed here.

    def test_rust_cors002_fixture_lines(self):
        """Issue #782: every CORS002-marked line in rs_vuln.rs fires
        CORS002, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hit_lines = {f["line"] for f in findings
                     if f["rule_id"] == "CORS002"}
        with open(os.path.join(FIX, "rs_vuln.rs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// CORS002" in line
        }
        self.assertEqual(
            hit_lines, expected_lines,
            "rs_vuln.rs: CORS002 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hit_lines)}, "
            f"extra {sorted(hit_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "CORS002"}, {"high"})

    def test_rust_cors002_silent_idioms(self):
        """Issue #782: an explicit origin list (not a reflected Origin)
        stays silent even with credentials, while a permissive layer,
        a mirrored origin and credentials combined with a wildcard
        origin all fire."""
        clean = (
            "let _cors = CorsLayer::new()\n"
            "    .allow_origin([\"https://app.example.com\".parse().unwrap()])\n"
            "    .allow_credentials(true);\n"
        )
        self.assertEqual(self._scan_source(clean, ".rs"), [],
                         "CORS002 clean idioms must not fire in .rs")
        vuln = (
            "let _cors = CorsLayer::permissive();\n"
            "let _cors = CorsLayer::new().allow_origin(AllowOrigin::mirror());\n"
            "let _cors = CorsLayer::new()\n"
            "    .allow_origin(Any)\n"
            "    .allow_credentials(true);\n"
        )
        findings = self._scan_source(vuln, ".rs")
        cors = [f for f in findings if f["rule_id"] == "CORS002"]
        self.assertEqual({f["line"] for f in cors}, {1, 2, 4, 5},
                         "permissive layer (line 1), mirrored Origin "
                         "(line 2) and credentials with wildcard "
                         "(lines 4-5) must each fire CORS002 once")
        self.assertEqual(len(cors), 4,
                         "permissive + mirror + credentials/wildcard "
                         "= 4 findings")
        # CORS001 also fires on line 4: allow_origin(Any) is a wildcard
        # origin in its own right, so it is allowed here.

    def test_issue781_cors002_cs(self):
        """Issue #781: CORS002 C# port — AllowAnyOrigin().AllowCredentials()
        and SetIsOriginAllowed(_ => true) fire, while an explicit origin
        allowlist and AllowAnyOrigin() without credentials stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt

        def cors_cs(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".cs", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "CORS002"]
            finally:
                os.unlink(path)

        self.assertEqual(len(cors_cs(
            "policy.AllowAnyOrigin().AllowCredentials();\n")), 1)
        self.assertEqual(len(cors_cs(
            "policy.SetIsOriginAllowed(_ => true);\n")), 1)
        self.assertEqual(len(cors_cs(
            "policy.SetIsOriginAllowed(origin => true);\n")), 1)
        self.assertEqual(len(cors_cs(
            'policy.WithOrigins("https://app.example.com").AllowCredentials();\n')), 0)
        self.assertEqual(len(cors_cs(
            "policy.AllowAnyOrigin();\n")), 0)

    def test_ruby_csrf002_fixture_lines(self):
        """Issue #309: every CSRF002-marked line in ruby_vuln.rb fires
        CSRF002, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        hit_lines = {f["line"] for f in findings
                     if f["rule_id"] == "CSRF002"}
        with open(os.path.join(FIX, "ruby_vuln.rb"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# CSRF002" in line
        }
        self.assertEqual(
            hit_lines, expected_lines,
            "ruby_vuln.rb: CSRF002 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hit_lines)}, "
            f"extra {sorted(hit_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "CSRF002"}, {"medium"})

    def test_ruby_csrf002_silent_idioms(self):
        """Issue #309: the default :exception strategy stays clean, and
        :null_session stays clean in an API-only controller (it renders
        JSON, never HTML) — but the same :null_session fires in a
        controller that renders a form view, as do both skip spellings
        in any controller."""
        clean = (
            "class SessionsController < ApplicationController\n"
            "  protect_from_forgery with: :exception\n"
            "end\n"
            "class Api::V1::UsersController < ApplicationController\n"
            "  protect_from_forgery with: :null_session\n"
            "\n"
            "  def index\n"
            "    render json: User.all\n"
            "  end\n"
            "end\n"
        )
        self.assertEqual(self._scan_source(clean, ".rb"), [],
                         "CSRF002 clean idioms must not fire in .rb")
        vuln = (
            "class UsersController < ApplicationController\n"
            "  protect_from_forgery with: :null_session\n"
            "\n"
            "  def new\n"
            "    render :new\n"
            "  end\n"
            "end\n"
            "class SessionsController < ApplicationController\n"
            "  skip_before_action :verify_authenticity_token\n"
            "end\n"
            "class PasswordsController < ApplicationController\n"
            "  skip_forgery_protection\n"
            "end\n"
        )
        findings = self._scan_source(vuln, ".rb")
        csrf = [f for f in findings if f["rule_id"] == "CSRF002"]
        self.assertEqual({f["line"] for f in csrf}, {2, 9, 12},
                         ":null_session in an HTML controller (line 2), "
                         "skip_before_action (line 9) and "
                         "skip_forgery_protection (line 12) must each fire "
                         "CSRF002 once")
        self.assertEqual(len(csrf), 3,
                         "HTML :null_session + both skips = 3 findings")
        # A :null_session with no class and no render anywhere is
        # out of scope: nothing shows the controller renders HTML.
        bare = "protect_from_forgery with: :null_session\n"
        self.assertEqual(self._scan_source(bare, ".rb"), [],
                         "bare :null_session with no HTML render must stay "
                         "silent")

    def test_dedupe_identical_findings(self):
        """Issue #55: a rule double-emitting the same finding on one
        line must be reported once across text, JSON and SARIF outputs,
        while genuinely different messages from the same rule on the
        same line stay separate."""
        sys.path.insert(0, ROOT)
        import loophalt
        # --- unit level: the dedupe helper itself ---------------------
        def mk(**kw):
            return loophalt.Finding(
                kw.get("rule_id", "SEC001"), kw.get("severity", "high"),
                kw.get("title", "Hardcoded API key / token / secret"),
                kw.get("path", "app.py"), kw.get("line", 3),
                kw.get("snippet", 'API_KEY = "sk-live-" + "abcdef1234567890"'),
                kw.get("why", "why"), kw.get("fix", "fix"),
                kw.get("taint"), kw.get("cwe"))
        dup = mk()
        less_severe = mk(severity="medium")
        more_severe = mk(severity="critical")
        merged = loophalt._dedupe_findings([less_severe, more_severe])
        self.assertEqual(len(merged), 1,
                         "overlapping roots should still report one finding")
        self.assertIs(merged[0], less_severe)
        self.assertEqual(merged[0].severity, "medium",
                         "deduplication must preserve the first displayed severity")
        self.assertEqual(merged[0]._threshold_severity, "medium",
                         "threshold evaluation must agree with the displayed severity (issue #198)")
        deduped = loophalt._dedupe_findings([
            dup,
            mk(rule_id="SEC002"),            # different rule: kept
            mk(),                             # exact duplicate: dropped
            mk(line=4),                       # different line: kept
            mk(title="Different title"),      # different message: kept
            mk(taint="req.query.q -> query"),  # different taint: kept
        ])
        self.assertEqual(len(deduped), 5,
                         f"dedupe collapsed the wrong findings: "
                         f"{[(f.rule_id, f.line, f.title, f.taint) for f in deduped]}")
        self.assertIs(deduped[0], dup, "first occurrence must be kept")
        # --- same rule/line/message, different CWE: kept separate -----
        # CRY004 reports a CBC IV as CWE-329 and a GCM nonce as
        # CWE-323; without the CWE in the key the second finding on
        # the same line collapses into the first.
        cbc = mk(rule_id="CRY004", title="Hardcoded IV",
                 snippet="createCipheriv('aes-256-cbc', k, iv)",
                 cwe="CWE-329")
        gcm = mk(rule_id="CRY004", title="Hardcoded IV",
                 snippet="createCipheriv('aes-256-cbc', k, iv)",
                 cwe="CWE-323")
        cwe_split = loophalt._dedupe_findings([
            cbc, gcm,
            mk(rule_id="CRY004", title="Hardcoded IV",
               snippet="createCipheriv('aes-256-cbc', k, iv)",
               cwe="CWE-329"),  # exact duplicate of cbc: dropped
        ])
        self.assertEqual(len(cwe_split), 2,
                         "findings with different CWEs must not collapse")
        self.assertEqual([f.cwe for f in cwe_split],
                         ["CWE-329", "CWE-323"])
        # --- integration: scan_path collapses a double-emit ----------
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "vuln.py")
            with open(target, "w") as fh:
                # Built at runtime so this test file itself carries no
                # literal secret for the scanner to flag.
                fh.write('API_KEY = "' + "sk-live-" + "abcdef1234567890"
                         + '"\n')
            baseline, _ = loophalt.scan_path(tmp, [])
            self.assertTrue(
                any(f.rule_id == "SEC001" for f in baseline),
                "fixture did not trigger SEC001 as expected")
            orig_scan_file = loophalt.scan_file

            def double_emit(path, config=None, max_size_kb=None):
                # Simulate a rule double-emitting the same finding.
                return orig_scan_file(path, config, max_size_kb) * 2

            loophalt.scan_file = double_emit
            try:
                doubled, _ = loophalt.scan_path(tmp, [])
            finally:
                loophalt.scan_file = orig_scan_file
            self.assertEqual(
                [(f.rule_id, f.path, f.line) for f in doubled],
                [(f.rule_id, f.path, f.line) for f in baseline],
                "scan_path must report a double-emitted finding once")
            self.assertEqual(
                {loophalt._baseline_key(f) for f in doubled},
                {loophalt._baseline_key(f) for f in baseline},
                "baseline keys must be unchanged by dedupe")
            # --- end to end: CBC + GCM on one line stay separate -----
            with tempfile.TemporaryDirectory() as tmp2:
                target2 = os.path.join(tmp2, "cry.js")
                with open(target2, "w") as fh:
                    fh.write(
                        "const a = crypto.createCipheriv('aes-256-cbc', k, "
                        "'0011223344556677'); const b = "
                        "crypto.createCipheriv('aes-256-gcm', k, "
                        "'0011223344556677');\n")
                found, _ = loophalt.scan_path(tmp2, [])
                cry = [f for f in found if f.rule_id == "CRY004"]
                self.assertEqual(
                    sorted(f.cwe for f in cry), ["CWE-323", "CWE-329"],
                    "CBC and GCM findings on one line must both survive dedupe")
            # --- every output format sees the finding once -----------
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                loophalt.print_report(doubled, loophalt.Color(False))
            self.assertEqual(buf.getvalue().count("SEC001"), 1,
                             "text report repeated the finding")
            json_path = os.path.join(tmp, "out.json")
            loophalt.write_json(doubled, json_path)
            with open(json_path) as fh:
                data = json.load(fh)
            self.assertEqual(
                [f["rule_id"] for f in data["findings"]].count("SEC001"),
                1, "JSON report repeated the finding")
            sarif_path = os.path.join(tmp, "out.sarif")
            loophalt.write_sarif(doubled, sarif_path)
            with open(sarif_path) as fh:
                sarif = json.load(fh)
            results = sarif["runs"][0]["results"]
            self.assertEqual(
                [r["ruleId"] for r in results].count("SEC001"), 1,
                "SARIF report repeated the finding")

    def test_sarif_fingerprints_distinct_for_cwe_pair(self):
        """Follow-up to #337: two CRY004 findings with different CWEs
        on one line must get distinct SARIF partialFingerprints, while
        a lone finding keeps the plain rule|path|snippet hash and
        fingerprints stay stable across scans."""
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "cry.js")
            with open(target, "w") as fh:
                fh.write(
                    "const a = crypto.createCipheriv('aes-256-cbc', k, "
                    "'0011223344556677'); const b = "
                    "crypto.createCipheriv('aes-256-gcm', k, "
                    "'0011223344556677');\n")
            found, _ = loophalt.scan_path(tmp, [])
            cry = [f for f in found if f.rule_id == "CRY004"]
            self.assertEqual(sorted(f.cwe for f in cry),
                             ["CWE-323", "CWE-329"])
            sarif_path = os.path.join(tmp, "out.sarif")

            def fingerprints(findings):
                loophalt.write_sarif(findings, sarif_path)
                with open(sarif_path) as fh:
                    sarif = json.load(fh)
                return [r["partialFingerprints"]["loophalt/v1"]
                        for r in sarif["runs"][0]["results"]]

            fps = fingerprints(cry)
            self.assertEqual(len(set(fps)), 2,
                             "CWE-differing findings share a SARIF "
                             "fingerprint")
            by_cwe = {f.cwe: fp for f, fp in zip(cry, fps)}
            cbc = [f for f in cry if f.cwe == "CWE-329"][0]
            gcm = [f for f in cry if f.cwe == "CWE-323"][0]
            plain = hashlib.sha1(
                ("CRY004|%s|%s" % (cbc.path, cbc.snippet.strip()))
                .encode("utf-8", "replace")).hexdigest()
            self.assertEqual(
                by_cwe["CWE-329"], plain,
                "the earliest CWE partition must keep the plain "
                "fingerprint")
            self.assertEqual(
                by_cwe["CWE-323"],
                hashlib.sha1(
                    ("CRY004|%s|%s|CWE-323"
                     % (gcm.path, gcm.snippet.strip()))
                    .encode("utf-8", "replace")).hexdigest(),
                "the later CWE partition must hash with its CWE")
            # a lone finding keeps the plain fingerprint, and the
            # pair's fingerprints are stable across scans
            self.assertEqual(fingerprints([cbc]), [plain])
            self.assertEqual(fingerprints(cry), fps)

    def test_gitlab_ids_distinct_for_cwe_pair(self):
        """Follow-up to #337 (CodeRabbit): the CRY004 pair — same
        rule, path and snippet, different CWEs on one line — must get
        distinct GitLab ids. This is the fixture the uniqueness test
        did not cover; the first occurrence keeps the plain baseline
        hash (occurrence-rank disambiguation, unchanged)."""
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "cry.js")
            with open(target, "w") as fh:
                fh.write(
                    "const a = crypto.createCipheriv('aes-256-cbc', k, "
                    "'0011223344556677'); const b = "
                    "crypto.createCipheriv('aes-256-gcm', k, "
                    "'0011223344556677');\n")
            found, _ = loophalt.scan_path(tmp, [])
            cry = [f for f in found if f.rule_id == "CRY004"]
            self.assertEqual(sorted(f.cwe for f in cry),
                             ["CWE-323", "CWE-329"])
            out = os.path.join(tmp, "report.json")
            loophalt.write_gitlab(cry, out)
            with open(out) as fh:
                report = json.load(fh)
            vulns = report["vulnerabilities"]
            self.assertEqual(len(vulns), 2)
            self.assertEqual(len({v["id"] for v in vulns}), 2,
                             "CWE-differing findings share a GitLab id")
            by_cwe = {v["identifiers"][-1]["value"]: v for v in vulns}
            cbc = [f for f in cry if f.cwe == "CWE-329"][0]
            key = "|".join(("CRY004", cbc.path, cbc.snippet))
            self.assertEqual(
                by_cwe["329"]["id"],
                hashlib.sha256(key.encode("utf-8")).hexdigest(),
                "first occurrence must keep the plain baseline hash")
            loophalt.write_gitlab(cry, out)
            with open(out) as fh:
                report2 = json.load(fh)
            self.assertEqual(
                {v["id"] for v in report2["vulnerabilities"]},
                {v["id"] for v in vulns},
                "GitLab ids must be stable across scans")

    def test_baseline_cwe_qualified_entries(self):
        """Follow-up to #337 (Sourcery): a baseline entry for one CWE
        must not suppress the same rule/path/snippet finding with a
        different CWE. Entries written now carry "cwe"; a legacy entry
        without it keeps the old plain-key behaviour."""
        sys.path.insert(0, ROOT)
        import loophalt
        js = ("const a = crypto.createCipheriv('aes-256-cbc', k, "
              "'0011223344556677'); const b = "
              "crypto.createCipheriv('aes-256-gcm', k, "
              "'0011223344556677');\n")
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "cry.js")
            with open(target, "w") as fh:
                fh.write(js)
            found, _ = loophalt.scan_path(tmp, [])
            cry = [f for f in found if f.rule_id == "CRY004"]
            cbc = [f for f in cry if f.cwe == "CWE-329"][0]
            gcm = [f for f in cry if f.cwe == "CWE-323"][0]
            base = os.path.join(tmp, "baseline.json")
            # baseline written when only the CBC finding existed
            loophalt.write_baseline([cbc], base)
            known = loophalt.load_baseline(base)
            self.assertTrue(loophalt._baseline_covers(cbc, known))
            self.assertFalse(
                loophalt._baseline_covers(gcm, known),
                "CBC baseline entry suppressed the GCM finding")
            # baseline written with both findings suppresses both
            loophalt.write_baseline(cry, base)
            known = loophalt.load_baseline(base)
            self.assertTrue(all(loophalt._baseline_covers(f, known)
                                for f in cry))
            # legacy format-2 baseline without "cwe" still suppresses
            # both (plain-key behaviour, unchanged)
            with open(base) as fh:
                data = json.load(fh)
            for e in data["entries"]:
                e.pop("cwe", None)
            with open(base, "w") as fh:
                json.dump(data, fh)
            known = loophalt.load_baseline(base)
            self.assertTrue(all(loophalt._baseline_covers(f, known)
                                for f in cry))
        # end to end through the CLI: a baseline holding only the CBC
        # entry must still report the GCM finding. --write-baseline
        # returns before the JSON report is written, so that step runs
        # through subprocess directly instead of the scan() helper.
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as base_dir:
            target = os.path.join(tmp, "cry.js")
            with open(target, "w") as fh:
                fh.write(js)
            base = os.path.join(base_dir, "baseline.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", tmp,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            with open(base) as fh:
                data = json.load(fh)
            data["entries"] = [e for e in data["entries"]
                               if e.get("cwe") != "CWE-323"]
            self.assertEqual(len(data["entries"]), 1)
            with open(base, "w") as fh:
                json.dump(data, fh)
            code, findings = scan(tmp, "--baseline", base)
            # a lone medium finding exits 0; the assertion that
            # matters is which finding survived the filter
            self.assertEqual(
                [(f["rule_id"], f.get("cwe")) for f in findings],
                [("CRY004", "CWE-323")],
                "baseline hid the GCM finding alongside the CBC one")

    def test_skip_binary_and_oversized_files(self):
        """Issue #49: binary files and files over --max-size are
        skipped, counted in summary.skipped, and yield no findings,
        while files under the default cap are still scanned."""
        # Built at runtime so this test file itself carries no
        # literal secret for the scanner to flag.
        secret = 'API_KEY = "' + "sk-live-" + "abcdef1234567890" + '"\n'
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "binary.py"), "wb") as fh:
                # NUL bytes plus a line that would otherwise be
                # flagged (SEC001) — must yield no findings.
                fh.write(b"\x00\x01\x02binary\x00data\n")
                fh.write(secret.encode())
            with open(os.path.join(tmp, "big.py"), "w") as fh:
                fh.write(secret * 200)
            # With a 1 KB cap both files are skipped.
            proc, data = run_scan_full(tmp, "--max-size", "1")
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["summary"]["files_scanned"], 0)
            self.assertEqual(data["summary"]["skipped"], 2)
            self.assertEqual(data["summary"]["ignored"], 0)
            self.assertIn("2 file(s) skipped (not a regular file, "
                          "binary or oversized)", proc.stdout)
            # With the default cap only the binary file is skipped;
            # the oversized-under-default file is scanned and flagged.
            code, data = scan_json(tmp)
            self.assertEqual(code, 1,
                             "SEC001 must be flagged when scanned")
            self.assertTrue(data["findings"])
            self.assertEqual(data["summary"]["files_scanned"], 1)
            self.assertEqual(data["summary"]["skipped"], 1)

    def test_issue491_a_fifo_is_skipped_instead_of_hanging(self):
        """Issue #491: a FIFO whose extension maps to a language made the
        scan hang for ever. skip_reason() opened the file to sniff it, and
        open() on a FIFO blocks until a writer appears. It is skipped and
        counted, and a regular file beside it is still scanned."""
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo is not available on this platform")
        with tempfile.TemporaryDirectory() as tmp:
            os.mkfifo(os.path.join(tmp, "fifo.py"))
            with open(os.path.join(tmp, "plain.py"), "w") as fh:
                fh.write("x = 1\n")
            with tempfile.NamedTemporaryFile(suffix=".json",
                                             delete=False) as fh:
                out = fh.name
            try:
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", tmp,
                     "--json", out, "--no-color"],
                    capture_output=True, text=True, cwd=ROOT, timeout=60)
                with open(out) as fh:
                    data = json.load(fh)
            finally:
                os.unlink(out)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("1 file(s) skipped (not a regular file, "
                          "binary or oversized)", proc.stdout)
            self.assertEqual(data["summary"]["files_scanned"], 1,
                             "the regular file beside the FIFO is scanned")
            self.assertEqual(data["summary"]["skipped"], 1)
            self.assertEqual(data["findings"], [])

    def test_utf16_source_is_scanned_not_skipped(self):
        """Issue #227: UTF-16 source is NUL-dense, so the binary sniff
        threw away perfectly ordinary Windows-authored code. Every
        UTF-16 flavour must now be transcoded and scanned."""
        src = "u = input()\nopen(u)\n"
        flavours = {
            "bom_le.py": src.encode("utf-16"),
            "bom_be.py": b"\xfe\xff" + src.encode("utf-16-be"),
            "nobom_le.py": src.encode("utf-16-le"),
            "nobom_be.py": src.encode("utf-16-be"),
        }
        for name, raw in flavours.items():
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "wb") as fh:
                        fh.write(raw)
                    code, data = scan_json(tmp)
                    self.assertEqual(
                        data["summary"]["skipped"], 0,
                        "UTF-16 text must not be counted as binary")
                    self.assertEqual(
                        [f["rule_id"] for f in data["findings"]],
                        ["PATH001"],
                        "the same source as UTF-8 fires PATH001")
                    self.assertEqual(code, 1)

    def test_real_binaries_still_skipped(self):
        """Issue #227: widening the sniff for UTF-16 must not let real
        binaries through. A PNG keeps being skipped even under a .py
        name, and UTF-32 is not mistaken for UTF-16 by its leading
        FF FE."""
        png = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
               b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00")
        binaries = {
            "pic.py": png,
            "utf32.py": "u = input()\nopen(u)\n".encode("utf-32-le"),
        }
        for name, raw in binaries.items():
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "wb") as fh:
                        fh.write(raw)
                    _code, data = scan_json(tmp)
                    self.assertEqual(data["findings"], [])
                    self.assertEqual(data["summary"]["skipped"], 1,
                                     "a real binary must stay skipped")

    def test_unwritable_report_path_reports_cleanly(self):
        """Issue #203: an unwritable report or baseline path died with
        a raw traceback and exit 1 — the same code as "findings
        found" — so CI could not tell a broken report path from a
        dirty scan. All six output flags now print one clean line and
        exit 2."""
        flags = ["--json", "--sarif", "--html", "--junit", "--gitlab",
                 "--write-baseline"]
        with tempfile.TemporaryDirectory() as tmp:
            # Benign source: these tests are about the report
            # writer, not the rules, and a vulnerable literal here
            # would be flagged when Loophalt scans itself.
            sample = os.path.join(tmp, "a.py")
            with open(sample, "w") as fh:
                fh.write("x = 1\n")
            missing = os.path.join(tmp, "no-such-dir", "out.x")
            for flag in flags:
                with self.subTest(flag=flag):
                    proc = subprocess.run(
                        [sys.executable, SCANNER, "scan", sample,
                         "--no-color", "--fail-on", "never",
                         flag, missing],
                        capture_output=True, text=True, cwd=ROOT)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)
                    self.assertIn(f"loophalt: cannot write {missing}",
                                  proc.stderr)

    def test_report_path_that_is_a_directory_reports_cleanly(self):
        """Issue #203: a path that exists but cannot be opened for
        writing is reported the same way, not as a traceback."""
        with tempfile.TemporaryDirectory() as tmp:
            # Benign source: these tests are about the report
            # writer, not the rules, and a vulnerable literal here
            # would be flagged when Loophalt scans itself.
            sample = os.path.join(tmp, "a.py")
            with open(sample, "w") as fh:
                fh.write("x = 1\n")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", sample, "--no-color",
                 "--fail-on", "never", "--json", tmp],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertIn("cannot write", proc.stderr)

    def test_writable_report_paths_unchanged(self):
        """Issue #203: a writable path still writes every report and
        leaves the exit code alone."""
        with tempfile.TemporaryDirectory() as tmp:
            # Benign source: these tests are about the report
            # writer, not the rules, and a vulnerable literal here
            # would be flagged when Loophalt scans itself.
            sample = os.path.join(tmp, "a.py")
            with open(sample, "w") as fh:
                fh.write("x = 1\n")
            outs = {}
            cmd = [sys.executable, SCANNER, "scan", sample, "--no-color",
                   "--fail-on", "never"]
            for flag in ["--json", "--sarif", "--html", "--junit",
                         "--gitlab"]:
                path = os.path.join(tmp, "r" + flag.lstrip("-"))
                outs[flag] = path
                cmd += [flag, path]
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  cwd=ROOT)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for flag, path in outs.items():
                self.assertTrue(os.path.exists(path),
                                f"{flag} wrote no report")

    def test_detects_source_without_a_known_extension(self):
        """Issue #226: .rake, .pyw, well-known extensionless names and
        shebang scripts are plain source, but extension-only detection
        left them unscanned. Bodies are concatenated so this file
        carries no literal taint flow for Loophalt to flag on itself."""
        py_body = "u = input()\n" + "open" + "(u)\n"
        rb_body = 'u = params[:id]\n' + 'User.where("name = #{u}")\n'
        cases = [
            ("task.rake", rb_body, "SQLI005"),
            ("lib.gemspec", rb_body, "SQLI005"),
            ("script.pyw", py_body, "PATH001"),
            ("Rakefile", rb_body, "SQLI005"),
            ("config.ru", rb_body, "SQLI005"),
            ("runme", "#!/usr/bin/env python3\n" + py_body, "PATH001"),
            ("boot", "#!/usr/bin/env -S python3 -u\n" + py_body,
             "PATH001"),
            ("legacy", "#!/usr/bin/python3.11\n" + py_body, "PATH001"),
            ("rbtask", "#!/usr/bin/ruby2.7\n" + rb_body, "SQLI005"),
        ]
        for name, body, rule in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    target = os.path.join(tmp, name)
                    with open(target, "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(target)
                    self.assertEqual(
                        [f["rule_id"] for f in data["findings"]], [rule],
                        f"{name} was not scanned as expected")

    def test_taint_note_names_the_full_inline_source(self):
        """Issue #573: the note must show the call, not the pattern's prefix.

        TAINT_SOURCES patterns end at the opening paren or inside the key
        string, so `m.group(0)` is a stub: the console and the JSON
        `taint_flow` field both said `taint: input( -> system`.
        """
        cases = [
            ('import os\nos.system(input("direct: "))\n',
             'input("direct: ") -> system'),
            ("import os\nos.system(os.environ.get('HTTP_X'))\n",
             "os.environ.get('HTTP_X') -> system"),
            # a `)` inside the argument must not end the call early
            ('import os\nos.system(input("a) trick"))\n',
             'input("a) trick") -> system'),
        ]
        for source, expected in cases:
            with self.subTest(note=expected):
                with tempfile.TemporaryDirectory() as tmp:
                    target = os.path.join(tmp, "t.py")
                    with open(target, "w") as fh:
                        fh.write(source)
                    _code, findings = scan(target)
                    notes = [f["taint_flow"] for f in findings
                             if f["taint_flow"]]
                    self.assertIn(expected, notes, notes)

    def test_variable_taint_notes_are_unchanged(self):
        """The assignment path already read correctly; keep it that way."""
        source = 'import os\nx = input("cmd: ")\nos.system(x)\n'
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "v.py")
            with open(target, "w") as fh:
                fh.write(source)
            _code, findings = scan(target)
            notes = [f["taint_flow"] for f in findings if f["taint_flow"]]
            self.assertIn('input("cmd: ") -> system', notes, notes)
    def test_baseline_hidden_findings_are_counted(self):
        """Issue #579: a suppressed finding must not vanish silently.

        With `--baseline` the console said "No loophalts found" and the JSON
        summary was all zeros, so a clean scan and a scan whose findings were
        all known were indistinguishable.
        """
        vuln = 'import os\nos.system(input("a"))\n'
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "a.py")
            with open(target, "w") as fh:
                fh.write(vuln)
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, proc.stderr)

            out = os.path.join(d, "out.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--baseline", base, "--json", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            with open(out, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["findings"], [])
            self.assertEqual(data["summary"]["baseline_hidden"], 1,
                             "the suppressed finding was not counted")
            self.assertIn("1 finding(s) hidden by baseline", proc.stdout)

    def test_empty_baseline_reports_nothing_hidden(self):
        """The counterpart: nothing to hide means zero, not a missing key."""
        with tempfile.TemporaryDirectory() as d:
            clean = os.path.join(d, "clean.py")
            with open(clean, "w") as fh:
                fh.write("x = 1\n")
            base = os.path.join(d, "base.json")
            subprocess.run(
                [sys.executable, SCANNER, "scan", clean,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            target = os.path.join(d, "a.py")
            with open(target, "w") as fh:
                fh.write('import os\nos.system(input("a"))\n')
            out = os.path.join(d, "out.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--baseline", base, "--json", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            with open(out, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(len(data["findings"]), 1)
            self.assertEqual(data["summary"]["baseline_hidden"], 0)
            self.assertNotIn("hidden by baseline", proc.stdout)

    def test_no_rule_metadata_leaks_a_format_placeholder(self):
        """Issue #581: the catalogue paths must not show `{name}`-style text.

        Some rules build their title from the matched sink. The AST reader
        that recovers those literals keeps the placeholder, so `--rules
        --json`, `--explain` and the SARIF rule cards used to print
        `{name}() with dynamic input` to users. This walks every rule rather
        than the six that were affected, so the next one is caught too.
        """
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "rules.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "--rules", "--json", out],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(out, encoding="utf-8") as fh:
                rules = json.load(fh)
            if isinstance(rules, dict):
                rules = rules.get("rules", [])
            offenders = [(r["id"], r["title"]) for r in rules
                         if re.search(r"\{[^}]*\}", r.get("title", ""))]
            self.assertEqual(offenders, [],
                             f"placeholder titles in --rules --json: {offenders}")

    def test_explain_shows_no_placeholder(self):
        """The same guarantee for `--explain`, title/why/fix alike."""
        for rule_id in ("CMD004", "CMD006", "CRY007", "EVAL001", "EVAL004",
                        "DESER003"):
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "--explain", rule_id],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIsNone(
                re.search(r"\{[a-z_][^}]*\}", proc.stdout),
                f"--explain {rule_id} still shows a placeholder:\n"
                + proc.stdout[:400])

    def test_sarif_rule_cards_have_no_placeholder(self):
        """SARIF `name`/`shortDescription` feed GitHub code scanning."""
        vuln = '<?php $h = password_hash($pw, PASSWORD_BCRYPT, ["cost" => 4]);\n'
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "x.php")
            with open(target, "w") as fh:
                fh.write(vuln)
            out = os.path.join(tmp, "out.sarif")
            subprocess.run([sys.executable, SCANNER, "scan", target,
                            "--sarif", out, "--no-color"],
                           capture_output=True, text=True, cwd=ROOT)
            with open(out, encoding="utf-8") as fh:
                sarif = json.load(fh)
            rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            offenders = []
            for rule in rules:
                for field in ("name",
                              (rule.get("shortDescription") or {}).get("text", "")):
                    if field and re.search(r"\{[^}]*\}", field):
                        offenders.append((rule["id"], field))
            self.assertEqual(offenders, [],
                             f"placeholder SARIF rule cards: {offenders}")

    def test_per_finding_titles_stay_sink_specific(self):
        """The catalogue is static; a real finding must still name the sink."""
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "x.py")
            with open(target, "w") as fh:
                fh.write("eval(user_input)\n")
            _code, findings = scan(target)
            titles = [f["title"] for f in findings
                      if f["rule_id"] == "EVAL001"]
            self.assertEqual(titles, ["eval() with dynamic input"])

    def test_pyi_stub_files_are_scanned_as_python(self):
        """Issue #576: a hardcoded secret in a .pyi stub was skipped.

        `.pyi` was missing from LANG_BY_EXT, so the file was never read.
        Both shapes matter: a declaration with a literal default is a real
        credential, while a bare signature has nothing to report.
        """
        with tempfile.TemporaryDirectory() as tmp:
            secret = os.path.join(tmp, "secret.pyi")
            with open(secret, "w") as fh:
                fh.write('AWS_KEY: str = "AKIAABCDEFGHIJKLMNOP"\n')
            pure = os.path.join(tmp, "pure.pyi")
            with open(pure, "w") as fh:
                fh.write("def add(a: int, b: int) -> int: ...\n")

            _code, data = scan_json(secret)
            self.assertEqual([f["rule_id"] for f in data["findings"]],
                             ["SEC004"],
                             ".pyi stub with a hardcoded key was not scanned")
            self.assertEqual(data["summary"]["files_scanned"], 1)

            _code, data = scan_json(pure)
            self.assertEqual(data["findings"], [],
                             "a declaration-only stub should report nothing")
            self.assertEqual(data["summary"]["files_scanned"], 1,
                             "the stub should still count as scanned")

    def test_leaves_non_source_files_alone(self):
        """Issue #226: sniffing a shebang must not drag in files that
        are not source — a README, a Makefile and a shell script stay
        unscanned."""
        cases = [
            ("README", "Just a readme, nothing to scan.\n"),
            ("Makefile", "all:\n\techo hi\n"),
            ("deploy", "#!/bin/sh\necho hi\n"),
            ("notes.txt", "plain text\n"),
        ]
        for name, body in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    target = os.path.join(tmp, name)
                    with open(target, "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(target)
                    self.assertEqual(data["findings"], [],
                                     f"{name} should not be scanned")

    def _custom_rule_dir(self, tmp):
        """A scan root holding one custom rule and a benign file."""
        rule = {"id": "ACME001", "severity": "high",
                "languages": ["py"], "pattern": "acme" + "_secret",
                "title": "Acme secret", "why": "w", "fix": "f"}
        with open(os.path.join(tmp, ".loophalt.json"), "w") as fh:
            json.dump({"custom_rules": [rule]}, fh)
        target = os.path.join(tmp, "c.py")
        with open(target, "w") as fh:
            fh.write("x = 1\n")
        return target

    def _explain(self, target, rule_id):
        return subprocess.run(
            [sys.executable, SCANNER, "scan", target, "--no-color",
             "--explain", rule_id],
            capture_output=True, text=True, cwd=ROOT)

    def test_explain_knows_custom_rules(self):
        """Issue #200: --rules listed a custom rule while --explain
        called it unknown, because --explain never loaded the config.
        Both now know the same ids."""
        with tempfile.TemporaryDirectory() as tmp:
            target = self._custom_rule_dir(tmp)
            proc = self._explain(target, "ACME001")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for part in ("ACME001", "(custom)", "py", "high",
                         "Acme secret"):
                self.assertIn(part, proc.stdout)

    def test_custom_rule_info_matches_built_in_shape(self):
        """A custom rule's metadata must carry every key a built-in
        does. explain_rule() reads those keys directly, so a key
        added to the built-in branch alone (e.g. "cwe" in #112)
        turns --explain on a custom rule into a KeyError."""
        sys.path.insert(0, ROOT)
        import loophalt
        rule = {"id": "ACME001", "severity": "high", "languages": ["py"],
                "title": "t", "why": "w", "fix": "f"}
        built_in = loophalt.get_rule_info("PATH001")
        custom = loophalt._custom_rule_info(rule)
        missing = set(built_in) - set(custom)
        self.assertFalse(missing,
                         f"custom rule metadata is missing {sorted(missing)}")

    def test_explain_suggests_a_near_miss_custom_rule(self):
        """Issue #200: an unknown id still exits 2, and the
        "did you mean" hint now reaches custom ids too."""
        with tempfile.TemporaryDirectory() as tmp:
            target = self._custom_rule_dir(tmp)
            proc = self._explain(target, "ACME002")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("unknown rule 'ACME002'", proc.stderr)
            self.assertIn("ACME001", proc.stderr)

    def test_explain_built_in_rules_unchanged(self):
        """Issue #200: built-ins explain exactly as before, with or
        without a config in the scanned directory."""
        with tempfile.TemporaryDirectory() as tmp:
            target = self._custom_rule_dir(tmp)
            proc = self._explain(target, "PATH001")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PATH001", proc.stdout)
            self.assertNotIn("(custom)", proc.stdout)

    def test_comment_strip_keeps_markers_inside_strings(self):
        """Issue #151: Go and PHP comment stripping split on the marker
        alone, so a `//` inside a literal cut the line and hid the taint
        source after it. The flow must be found as if the literal were
        not there."""
        go_src = (
            "package main\n\n"
            "func handle(r Request) {\n"
            '\tu := "http://" + r.URL.Query().Get("host")\n'
            '\tcmd := exec.Command("sh", "-c", "curl "+u)\n'
            "\t_ = cmd\n}\n"
        )
        php_src = (
            "<?php\n"
            "$u = \"http://\" . $_GET['host'];\n"
            "echo unserialize($u);\n"
        )
        for name, body, rule, severity in [
            ("a.go", go_src, "CMD003", "critical"),
            ("a.php", php_src, "DESER001", "high"),
        ]:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == rule]
                    self.assertTrue(hits, name + ": " + rule + " missing")
                    self.assertEqual(hits[0]["severity"], severity)
                    if name.endswith(".go"):
                        self.assertIn('r.URL.Query().Get("host")',
                                      hits[0]["taint_flow"])
                        self.assertIn("-> u -> exec.Command",
                                      hits[0]["taint_flow"])

    def test_real_comments_are_still_stripped(self):
        """Issue #151: making the strip string-aware must not stop it
        stripping. A source named only in a trailing comment still
        taints nothing."""
        go_src = (
            "package main\n\n"
            "func handle(r Request) {\n"
            '\tu := "safe" // r.URL.Query().Get("host")\n'
            '\tcmd := exec.Command("sh", "-c", "curl "+u)\n'
            "\t_ = cmd\n}\n"
        )
        php_src = (
            "<?php\n"
            "$u = \"safe\"; # $_GET['host']\n"
            "echo unserialize($u);\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "c.go"), "w") as fh:
                fh.write(go_src)
            _code, data = scan_json(tmp)
            self.assertEqual(
                [f for f in data["findings"] if f["rule_id"] == "CMD003"], [])
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "d.php"), "w") as fh:
                fh.write(php_src)
            _code, data = scan_json(tmp)
            # The weaker "dynamic data" variant still fires; what must not
            # appear is the user-controlled one.
            titles = [f["title"] for f in data["findings"]]
            self.assertNotIn("unserialize() on user-controlled input", titles)

    def test_comment_strip_edges_do_not_keep_real_comments(self):
        """Issue #151 review: a Go raw string takes no escapes, so a
        trailing backslash must not swallow its closing backtick, and a
        quote inside a block comment is punctuation. Getting either
        wrong keeps a real trailing comment, which would taint an
        assignment from the comment's own text."""
        import loophalt
        cases = [
            ("raw", 'x := `foo\\` // r.URL.Query().Get("h")'),
            ("block", 'x := 1 /* don\'t */ // r.URL.Query().Get("h")'),
            ("rune", "c := 'a' // r.URL.Query().Get(\"h\")"),
        ]
        for name, line in cases:
            with self.subTest(name=name):
                code = loophalt._code_line(line, "go")
                self.assertNotIn("r.URL.Query()", code,
                                 name + ": real comment was kept")

    def test_marker_inside_a_literal_is_not_a_comment(self):
        """Issue #151: the whole point — a `//` inside the string must
        leave the line intact."""
        import loophalt
        line = 'u := "http://" + r.URL.Query().Get("h")'
        self.assertEqual(loophalt._code_line(line, "go"), line)

    def test_cmd003_allowlisted_arg_not_flagged(self):
        """Issue #264: a Go value validated against an allowlist before
        exec.Command must not fire the high-severity tainted-arg
        variant — map-membership check + early exit, comma-ok form,
        slices.Contains, or switch over string literals. An unvalidated
        value still fires, a check after the sink does not count, and
        routing the value through sh -c stays critical even when
        allowlisted. Follow-up hardening: the guard's rejection branch
        (or the switch's default) must exit, the value must not be
        reassigned between guard and sink, a guard for one name never
        validates another, a guard named inside a string literal does
        not count, and every tainted argument must be allowlisted.
        Second round: the guard's `if` must not carry an extra `&&`
        conjunct, the allowlist collection must not be built from the
        value itself, and switch cases must be string literals."""
        header = "package main\n\nfunc handle(r Request) {\n"
        footer = "\t_ = cmd\n}\n"
        allow_map = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        allow_ok = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif _, ok := allowed[mode]; !ok { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        allow_switch = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tswitch mode {\n'
            '\tcase "report", "summary":\n'
            '\tdefault:\n'
            '\t\tlog.Fatal("bad mode")\n'
            '\t}\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        unvalidated = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        late_check = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tcmd := exec.Command("tool", mode)\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
        )
        allow_sh = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("sh", "-c", "tool "+mode)\n'
        )
        allow_contains = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := []string{"report", "summary"}\n'
            '\tif !slices.Contains(allowed, mode) { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        switch_no_default = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tswitch mode {\n'
            '\tcase "report", "summary":\n'
            '\t}\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        switch_dead_default = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tswitch mode {\n'
            '\tcase "report", "summary":\n'
            '\tdefault:\n'
            '\t\tprintln("bad mode")\n'
            '\t}\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        guard_no_exit = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { println("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        guard_comma_ok_no_exit = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif _, ok := allowed[mode]; !ok { println("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        reassigned = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tmode = r.URL.Query().Get("mode")\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        wrong_name = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tmode2 := r.URL.Query().Get("mode2")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode2)\n'
        )
        literal_guard = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\t_ = "if !allowed[mode] { log.Fatal(\\"bad mode\\") }"\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        two_args_one_bad = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tother := r.URL.Query().Get("other")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode, other)\n'
        )
        two_args_both_ok = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tother := r.URL.Query().Get("other")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tif !allowed[other] { log.Fatal("bad other") }\n'
            '\tcmd := exec.Command("tool", mode, other)\n'
        )
        switch_nonliteral_case = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tother := r.URL.Query().Get("other")\n'
            '\tswitch mode {\n'
            '\tcase other:\n'
            '\tdefault:\n'
            '\t\tlog.Fatal("bad mode")\n'
            '\t}\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        guard_extra_conjunct = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tenforce := true\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] && enforce { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        allowlist_from_value = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := []string{mode}\n'
            '\tif !slices.Contains(allowed, mode) { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        allowlist_map_from_value = (
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{mode: true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            '\tcmd := exec.Command("tool", mode)\n'
        )
        cases = [
            ("map", allow_map, []),
            ("comma-ok", allow_ok, []),
            ("switch", allow_switch, []),
            ("unvalidated", unvalidated, ["high"]),
            ("late-check", late_check, ["high"]),
            ("allowlisted-sh", allow_sh, ["critical"]),
            ("slices-contains", allow_contains, []),
            ("switch-no-default", switch_no_default, ["high"]),
            ("switch-dead-default", switch_dead_default, ["high"]),
            ("guard-no-exit", guard_no_exit, ["high"]),
            ("comma-ok-no-exit", guard_comma_ok_no_exit, ["high"]),
            ("reassigned", reassigned, ["high"]),
            ("wrong-name", wrong_name, ["high"]),
            ("literal-guard", literal_guard, ["high"]),
            ("two-args-one-bad", two_args_one_bad, ["high"]),
            ("two-args-both-ok", two_args_both_ok, []),
            ("switch-nonliteral-case", switch_nonliteral_case, ["high"]),
            ("guard-extra-conjunct", guard_extra_conjunct, ["high"]),
            ("allowlist-from-value", allowlist_from_value, ["high"]),
            ("allowlist-map-from-value", allowlist_map_from_value, ["high"]),
        ]
        for name, body, severities in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, "a.go"), "w") as fh:
                        fh.write(header + body + footer)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == "CMD003"]
                    self.assertEqual([f["severity"] for f in hits],
                                     severities,
                                     name + ": " + str(hits))

    def test_cmd003_allowlist_guard_in_other_function_ignored(self):
        """Issue #264 follow-up: a guard in an earlier, unrelated
        function must not silence a sink in a later function — the
        guard search is scoped to the enclosing function."""
        src = (
            "package main\n\n"
            "func guard(r Request) {\n"
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tallowed := map[string]bool{"report": true, "summary": true}\n'
            '\tif !allowed[mode] { log.Fatal("bad mode") }\n'
            "}\n\n"
            "func handle(r Request) {\n"
            '\tmode := r.URL.Query().Get("mode")\n'
            '\tcmd := exec.Command("tool", mode)\n'
            "\t_ = cmd\n}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.go"), "w") as fh:
                fh.write(src)
            _code, data = scan_json(tmp)
            hits = [f for f in data["findings"]
                    if f["rule_id"] == "CMD003"]
            self.assertEqual([f["severity"] for f in hits], ["high"])

    def test_negative_max_size_rejected(self):
        """Issue #229: a negative --max-size exits 2 with a clear
        error and scans nothing, instead of silently disabling the
        cap like 0 does; 0 still disables the cap."""
        secret = 'API_KEY = "' + "sk-live-" + "abcdef1234567890" + '"\n'
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "small.py"), "w") as fh:
                fh.write(secret)
            proc, data = run_scan_full(tmp, "--max-size", "-1")
            self.assertEqual(proc.returncode, 2,
                             proc.stdout + proc.stderr)
            self.assertIn("loophalt: --max-size must be >= 0",
                          proc.stderr)
            self.assertIsNone(data, "no report is written on exit 2")
            # 0 still disables the cap: the file is scanned and flagged.
            code, data = scan_json(tmp, "--max-size", "0")
            self.assertEqual(code, 1,
                             "SEC001 must be flagged with --max-size 0")
            self.assertTrue(data["findings"])

    def test_deser001_php_taint(self):
        """DESER001 (PHP): unserialize() is high + tainted on user input,
        medium on dynamic data of unknown origin, and silent on string
        literals, allowed_classes and json_decode (issue #10)."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "<?php\n"
            "$a = unserialize($_COOKIE['prefs']);\n"
            "$prefs = $_POST['prefs'];\n"
            "$b = unserialize($prefs);\n"
            "$c = unserialize($stored);\n"
            "$d = unserialize('a:1:{i:0;s:3:\"foo\";}');\n"
            "$e = unserialize($x, ['allowed_classes' => false]);\n"
            "$f = json_decode($_GET['data'], true);\n"
            "$g = unserialize(file_get_contents('php://input'));\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".php", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "DESER001"]
            by_line = {f.line: f for f in findings}
            for ln in (2, 4, 9):
                self.assertIn(ln, by_line,
                              f"line {ln}: tainted unserialize() not "
                              "flagged")
                self.assertEqual(by_line[ln].severity, "high",
                                 f"line {ln}: tainted unserialize() "
                                 "should be high")
                self.assertTrue(by_line[ln].taint,
                                f"line {ln}: finding should carry a "
                                "taint flow note")
                self.assertIn("unserialize", by_line[ln].taint)
            # The taint note must name the real source and variable chain,
            # not just the sink — otherwise broken flow reporting passes.
            self.assertIn("$_COOKIE", by_line[2].taint,
                          "line 2: taint note should name the $_COOKIE source")
            self.assertIn("$prefs", by_line[4].taint,
                          "line 4: taint note should name the $prefs variable")
            self.assertIn("$_POST", by_line[4].taint,
                          "line 4: taint note should name the $_POST source")
            self.assertIn("php://input", by_line[9].taint,
                          "line 9: taint note should name the php://input source")
            self.assertIn(5, by_line,
                          "line 5: dynamic unserialize() not flagged")
            self.assertEqual(by_line[5].severity, "medium",
                             "line 5: untainted dynamic data should be "
                             "medium, not high")
            self.assertFalse(by_line[5].taint,
                             "line 5: no taint flow should be recorded")
            for ln in (6, 7, 8):
                self.assertNotIn(ln, by_line,
                                 f"line {ln}: safe counterpart flagged")
        finally:
            os.unlink(path)

    def test_issue102_koa_fastify_flows(self):
        """Issue #102: each new Koa/Fastify source must independently
        reach a taint-aware sink — rule IDs alone would pass even if a
        source pattern broke, since the pre-existing Express cases
        already fire the same rules (review on PR #181)."""
        code, findings = scan(os.path.join(FIX, "js_vuln.js"))
        self.assertEqual(code, 1)
        flows = [(f["rule_id"], f.get("taint_flow") or "")
                 for f in findings]
        # (rule, source fragment that must appear in the taint note)
        required = [
            ("SSRF001", "ctx.query"),    # ctx.query.url -> fetch()
            ("SSRF001", "ctx.get"),      # ctx.get("x-target") -> fetch()
            ("SQLI001", "ctx.query"),    # destructured ctx.query -> query
            ("XSS001", "ctx.params"),    # ctx.params.name -> innerHTML
            ("SQLI001", "ctx.request.body"),
            ("SQLI001", "request.query"),  # Fastify request.query -> query
            ("XSS001", "request.query"),   # destructured request.query
            ("CMD001", "request.body"),    # Fastify request.body -> exec
        ]
        for rule, source in required:
            self.assertTrue(
                any(r == rule and source in taint for r, taint in flows),
                f"{rule} via {source} not detected in js_vuln.js "
                f"(flows: {sorted(set(flows))})")

    def test_issue75_jwt001_go(self):
        """Issue #75: JWT001 ported to Go — ParseUnverified always
        flags, jwt.Parse / ParseWithClaims with a nil key function
        flags (including a call split across lines), while a real key
        function — a variable, a func literal, or a signing-method
        check — stays silent, as do comment-only and string-only
        mentions."""
        sys.path.insert(0, ROOT)
        import loophalt

        def jwt_findings(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".go", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "JWT001"]
            finally:
                os.unlink(path)

        header = ("package main\n"
                  "\n"
                  "import (\n"
                  "\t\"fmt\"\n"
                  "\t\"github.com/golang-jwt/jwt/v5\"\n"
                  ")\n"
                  "\n")

        unverified = jwt_findings(
            header +
            "func f(t string) {\n"
            "\tparser := jwt.NewParser()\n"
            "\t_, _, _ = parser.ParseUnverified(t, jwt.MapClaims{})\n"
            "}\n")
        self.assertEqual(len(unverified), 1,
                         "parser.ParseUnverified must fire exactly once")
        self.assertEqual(unverified[0].line, 10)
        self.assertEqual(unverified[0].severity, "high",
                         "JWT001 must be high")

        pkg_unverified = jwt_findings(
            header +
            "func f(t string) {\n"
            "\t_, _, _ = jwt.ParseUnverified(t, jwt.MapClaims{})\n"
            "}\n")
        self.assertEqual(len(pkg_unverified), 1,
                         "jwt.ParseUnverified must fire exactly once")

        nil_key = jwt_findings(
            header +
            "func f(t string) {\n"
            "\t_, _ = jwt.Parse(t, nil)\n"
            "\t_, _ = jwt.ParseWithClaims(t, jwt.MapClaims{}, nil)\n"
            "}\n")
        self.assertEqual(len(nil_key), 2,
                         "Parse / ParseWithClaims with nil keyfunc must "
                         "fire once each")
        self.assertEqual([f.line for f in nil_key], [9, 10])

        multiline_nil = jwt_findings(
            header +
            "func f(t string) {\n"
            "\t_, _ = jwt.ParseWithClaims(\n"
            "\t\tt,\n"
            "\t\tjwt.MapClaims{},\n"
            "\t\tnil,\n"
            "\t)\n"
            "}\n")
        self.assertEqual(len(multiline_nil), 1,
                         "multiline nil-keyfunc call must fire once")
        self.assertEqual(multiline_nil[0].line, 9,
                         "multiline call must report at its start line")

        verified = jwt_findings(
            header +
            "func f(t string, claims jwt.Claims, key []byte) {\n"
            "\tkeyFunc := func(token *jwt.Token) (interface{}, error) {\n"
            "\t\tif _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {\n"
            "\t\t\treturn nil, fmt.Errorf(\"unexpected signing method\")\n"
            "\t\t}\n"
            "\t\treturn key, nil\n"
            "\t}\n"
            "\t_, _ = jwt.ParseWithClaims(t, claims, keyFunc)\n"
            "\t_, _ = jwt.Parse(t, keyFunc)\n"
            "}\n")
        self.assertEqual(verified, [],
                         "Parse / ParseWithClaims with a real keyfunc "
                         "must stay silent")

        comment_only = jwt_findings(
            header +
            "// jwt.ParseUnverified(t, claims) is dangerous\n"
            "/* parser.ParseUnverified(t, claims) */\n"
            "func f(t string) {\n"
            "\t_ = t\n"
            "}\n")
        self.assertEqual(comment_only, [],
                         "comment-only ParseUnverified must stay silent")

        string_only = jwt_findings(
            header +
            "func f(t string) {\n"
            "\t_ = \"jwt.ParseUnverified(t, claims)\"\n"
            "\t_ = \"jwt.Parse(t, nil)\"\n"
            "}\n")
        self.assertEqual(string_only, [],
                         "string-only JWT calls must stay silent")

    def test_issue470_jwt001_cs(self):
        """Issue #470: JWT001 ported to C# — new JwtSecurityToken and
        JwtSecurityTokenHandler.ReadJwtToken / ReadToken parse without
        verification and must flag, as must a TokenValidationParameters
        with ValidateIssuerSigningKey = false, while a real
        ValidateToken() call with verification enabled stays silent,
        as do comment-only and string-only mentions."""
        sys.path.insert(0, ROOT)
        import loophalt

        def jwt_findings(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".cs", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "JWT001"]
            finally:
                os.unlink(path)

        header = ("using System.IdentityModel.Tokens.Jwt;\n"
                  "using Microsoft.IdentityModel.Tokens;\n"
                  "\n"
                  "public class Auth\n"
                  "{\n"
                  "    public void Run(string token)\n"
                  "    {\n")

        parse_only = jwt_findings(
            header +
            "        var jwt = new JwtSecurityToken(token);\n"
            "        var userId = jwt.Subject;\n"
            "    }\n"
            "}\n")
        self.assertEqual(len(parse_only), 1,
                         "new JwtSecurityToken must fire exactly once")
        self.assertEqual(parse_only[0].line, 8)
        self.assertEqual(parse_only[0].severity, "high",
                         "JWT001 must be high")

        read_token = jwt_findings(
            header +
            "        var handler = new JwtSecurityTokenHandler();\n"
            "        var parsed = handler.ReadJwtToken(token);\n"
            "        var parsed2 = handler.ReadToken(token);\n"
            "    }\n"
            "}\n")
        self.assertEqual(len(read_token), 2,
                         "ReadJwtToken / ReadToken must fire once each")
        self.assertEqual([f.line for f in read_token], [9, 10])

        no_verify = jwt_findings(
            header +
            "        var weak = new TokenValidationParameters\n"
            "        {\n"
            "            ValidateIssuerSigningKey = false\n"
            "        };\n"
            "    }\n"
            "}\n")
        self.assertEqual(len(no_verify), 1,
                         "ValidateIssuerSigningKey = false must fire once")
        self.assertEqual(no_verify[0].line, 10)

        verified = jwt_findings(
            header +
            "        var parameters = new TokenValidationParameters\n"
            "        {\n"
            "            ValidateIssuerSigningKey = true,\n"
            "            IssuerSigningKey = new SymmetricSecurityKey(key),\n"
            "        };\n"
            "        var principal = new JwtSecurityTokenHandler()"
            ".ValidateToken(token, parameters, out var validated);\n"
            "    }\n"
            "}\n")
        self.assertEqual(verified, [],
                         "ValidateToken with verification enabled must "
                         "stay silent")

        comment_only = jwt_findings(
            header +
            "        // var jwt = new JwtSecurityToken(token);\n"
            "        // handler.ReadJwtToken(token) is dangerous\n"
            "        var ok = token.Length;\n"
            "    }\n"
            "}\n")
        self.assertEqual(comment_only, [],
                         "comment-only JWT calls must stay silent")

        string_only = jwt_findings(
            header +
            "        var s = \"new JwtSecurityToken(token)\";\n"
            "        var t = \"handler.ReadJwtToken(token)\";\n"
            "    }\n"
            "}\n")
        self.assertEqual(string_only, [],
                         "string-only JWT calls must stay silent")

    def test_issue93_go_server_timeouts(self):
        """Issue #93: TMO001 pins the three server shapes — bare
        ListenAndServe flags, a Server struct with ReadHeaderTimeout
        stays silent, a Server struct with no timeout fields flags
        (at the Serve call, or at the struct when there is none) —
        plus the maintainer repros: a configured Server must not
        silence a separate bare server in the same file, and a zero
        timeout (ReadTimeout: 0) counts as no timeout."""
        sys.path.insert(0, ROOT)
        import loophalt

        def tmo_findings(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".go", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "TMO001"]
            finally:
                os.unlink(path)

        bare = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tlog.Fatal(http.ListenAndServe(\":8080\", nil))\n"
            "}\n")
        self.assertEqual(len(bare), 1,
                         "bare ListenAndServe must fire exactly once")
        self.assertEqual(bare[0].line, 9,
                         "bare ListenAndServe must report at its line")
        self.assertEqual(bare[0].severity, "medium",
                         "TMO001 must be medium")

        tls_bare = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tlog.Fatal(http.ListenAndServeTLS(\":8443\", \"c.pem\", "
            "\"k.pem\", nil))\n"
            "}\n")
        self.assertEqual(len(tls_bare), 1,
                         "bare ListenAndServeTLS must fire exactly once")
        self.assertEqual(tls_bare[0].line, 9)

        configured = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tHandler: http.DefaultServeMux,\n"
            "\t\tReadHeaderTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(configured, [],
                         "Server with ReadHeaderTimeout must stay silent")

        no_timeouts = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\", "
            "Handler: http.DefaultServeMux}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(no_timeouts), 1,
                         "Server with no timeout fields must fire once")
        self.assertEqual(no_timeouts[0].line, 10,
                         "timeout-less Server must report at its Serve "
                         "call")

        struct_only = tmo_findings(
            "package main\n"
            "\n"
            "import \"net/http\"\n"
            "\n"
            "var srv = &http.Server{Addr: \":8080\"}\n")
        self.assertEqual(len(struct_only), 1,
                         "timeout-less Server with no Serve call must "
                         "fire once")
        self.assertEqual(struct_only[0].line, 5,
                         "timeout-less Server must report at the struct")

        idle_only = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tIdleTimeout: 30 * time.Second,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(idle_only), 1,
                         "IdleTimeout alone must not count as a timeout")

        comment_only = tmo_findings(
            "package main\n"
            "\n"
            "// We used to call http.ListenAndServe(\":8080\", nil) here;\n"
            "// the server is managed elsewhere now.\n"
            "func main() {}\n")
        self.assertEqual(comment_only, [],
                         "ListenAndServe named only in a comment must "
                         "stay silent")

        # Maintainer repro (PR #254): a configured Server must not
        # silence a separate bare ListenAndServe in the same file.
        mixed_listen = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadHeaderTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tgo srv.ListenAndServe()\n"
            "\tlog.Fatal(http.ListenAndServe(\":8081\", nil))\n"
            "}\n")
        self.assertEqual(len(mixed_listen), 1,
                         "configured Server + bare ListenAndServe must "
                         "fire exactly once")
        self.assertEqual(mixed_listen[0].line, 15,
                         "mixed file must report at the bare "
                         "ListenAndServe line")

        # Same, but the bare server is a second Server literal.
        mixed_literal = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadHeaderTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tgo srv.ListenAndServe()\n"
            "\tbare := &http.Server{Addr: \":8081\"}\n"
            "\tlog.Fatal(bare.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(mixed_literal), 1,
                         "configured Server + bare Server literal must "
                         "fire exactly once")
        self.assertEqual(mixed_literal[0].line, 16,
                         "mixed file must report at the bare Server's "
                         "Serve call")

        # Zero timeouts count as unconfigured (maintainer repro, cf.
        # DOS001 #129): ReadTimeout: 0 is the same exposure as no
        # field at all.
        zero_timeout = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadTimeout: 0,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(zero_timeout), 1,
                         "ReadTimeout: 0 must fire exactly once")
        self.assertEqual(zero_timeout[0].line, 13,
                         "zero-timeout Server must report at its Serve "
                         "call")

        zero_expr = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadHeaderTimeout: 0 * time.Second,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(zero_expr), 1,
                         "ReadHeaderTimeout: 0 * time.Second must fire "
                         "exactly once")

    def test_tmo001_bot_review_fixes(self):
        """TMO001 bot-review follow-ups (PR #254): WriteTimeout-only
        still fires, func ListenAndServe declarations stay silent,
        URLs in strings survive comment stripping, block comments and
        multi-line raw strings do not false-positive, http.Serve /
        ServeTLS count as server starts, post-literal timeout
        assignments configure the server, nested timeout fields do
        not silence the outer server, and aliased net/http imports
        are recognised. Second round (rebased head): zero-value var
        declarations, unqualified calls with no import, negative
        timeouts, declarations sharing a line with a real call, two
        literals on one line, and same-line timeout assignments."""
        sys.path.insert(0, ROOT)
        import loophalt

        def tmo_findings(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".go", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "TMO001"]
            finally:
                os.unlink(path)

        # WriteTimeout alone does not stop slow request headers.
        write_only = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tWriteTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(write_only), 1,
                         "WriteTimeout-only must still fire")
        self.assertEqual(write_only[0].line, 14)

        # A func declaration named ListenAndServe is not a server.
        decl_only = tmo_findings(
            "package main\n"
            "\n"
            "func ListenAndServe() {}\n"
            "\n"
            "func main() {}\n")
        self.assertEqual(decl_only, [],
                         "func ListenAndServe declaration must stay "
                         "silent")
        decl_plus_call = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func ListenAndServe() {}\n"
            "\n"
            "func main() {\n"
            "\tlog.Fatal(http.ListenAndServe(\":8080\", nil))\n"
            "}\n")
        self.assertEqual(len(decl_plus_call), 1,
                         "declaration + real bare call must fire once")
        self.assertEqual(decl_plus_call[0].line, 11)

        # A // inside a URL string must not truncate the line.
        url_line = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tlog.Print(\"https://example.com\"); "
            "log.Fatal(http.ListenAndServe(\":8080\", nil))\n"
            "}\n")
        self.assertEqual(len(url_line), 1,
                         "ListenAndServe after a URL string on the same "
                         "line must fire")
        self.assertEqual(url_line[0].line, 9)

        # Block comments and multi-line raw strings hide their text.
        block_comment = tmo_findings(
            "package main\n"
            "\n"
            "/*\n"
            "http.ListenAndServe(\":8080\", nil)\n"
            "*/\n"
            "func main() {}\n")
        self.assertEqual(block_comment, [],
                         "ListenAndServe inside a /* */ comment must "
                         "stay silent")
        after_block = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "/* old server\n"
            "http.ListenAndServe(\":8080\", nil)\n"
            "*/\n"
            "func main() {\n"
            "\tlog.Fatal(http.ListenAndServe(\":8081\", nil))\n"
            "}\n")
        self.assertEqual(len(after_block), 1,
                         "real call after a block comment must fire")
        self.assertEqual(after_block[0].line, 12)
        raw_string = tmo_findings(
            "package main\n"
            "\n"
            "var s = `first line\n"
            "http.ListenAndServe(\":8080\", nil)\n"
            "still in the string`\n"
            "\n"
            "func main() {}\n")
        self.assertEqual(raw_string, [],
                         "ListenAndServe on the middle line of a "
                         "multi-line raw string must stay silent")

        # http.Serve / ServeTLS start servers too.
        serve_bare = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tl, _ := net.Listen(\"tcp\", \":8080\")\n"
            "\tlog.Fatal(http.Serve(l, nil))\n"
            "}\n")
        self.assertEqual(len(serve_bare), 1,
                         "bare http.Serve must fire exactly once")
        self.assertEqual(serve_bare[0].line, 11)
        serve_configured = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadHeaderTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tl, _ := net.Listen(\"tcp\", \":8080\")\n"
            "\tlog.Fatal(srv.Serve(l))\n"
            "}\n")
        self.assertEqual(serve_configured, [],
                         "Serve on a configured Server must stay silent")
        serve_bare_var = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\"}\n"
            "\tl, _ := net.Listen(\"tcp\", \":8080\")\n"
            "\tlog.Fatal(srv.Serve(l))\n"
            "}\n")
        self.assertEqual(len(serve_bare_var), 1,
                         "Serve on a bare Server must fire exactly once")
        self.assertEqual(serve_bare_var[0].line, 12)
        serve_other = tmo_findings(
            "package main\n"
            "\n"
            "func main() {\n"
            "\tgrpcServer.Serve(lis)\n"
            "}\n")
        self.assertEqual(serve_other, [],
                         "Serve on an unknown (non-HTTP) receiver must "
                         "stay silent")

        # A timeout assigned after the literal still configures it.
        post_assign = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\"}\n"
            "\tsrv.ReadHeaderTimeout = 5 * time.Second\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(post_assign, [],
                         "post-literal ReadHeaderTimeout assignment must "
                         "stay silent")
        post_assign_zero = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\"}\n"
            "\tsrv.ReadTimeout = 0\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(post_assign_zero), 1,
                         "post-literal zero assignment must still fire")
        self.assertEqual(post_assign_zero[0].line, 12)

        # A timeout field on a nested struct is not the Server's.
        nested = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tHandler: &MyHandler{ReadTimeout: 5 * time.Second},\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(nested), 1,
                         "nested timeout field must not silence the "
                         "outer Server")
        self.assertEqual(nested[0].line, 14)

        # Aliased net/http imports are recognised.
        aliased_ok = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\th \"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &h.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadHeaderTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(aliased_ok, [],
                         "aliased h.Server with a timeout must stay "
                         "silent")
        aliased_bare = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\th \"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tlog.Fatal(h.ListenAndServe(\":8080\", nil))\n"
            "}\n")
        self.assertEqual(len(aliased_bare), 1,
                         "aliased bare h.ListenAndServe must fire")
        self.assertEqual(aliased_bare[0].line, 9)
        aliased_single = tmo_findings(
            "package main\n"
            "\n"
            "import h \"net/http\"\n"
            "\n"
            "func main() {\n"
            "\tsrv := &h.Server{\n"
            "\t\tAddr: \":8080\",\n"
            "\t\tReadHeaderTimeout: 5 * time.Second,\n"
            "\t}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(aliased_single, [],
                         "single-line aliased import with a configured "
                         "Server must stay silent")

        # Second-round CodeRabbit fixes (PR #254, rebased head):
        # zero-value var declarations, unqualified calls with no
        # import, negative timeouts, declarations sharing a line
        # with a real call, two literals on one line, and same-line
        # timeout assignments.
        var_serve = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tvar srv http.Server\n"
            "\tl, _ := net.Listen(\"tcp\", \":8080\")\n"
            "\tlog.Fatal(srv.Serve(l))\n"
            "}\n")
        self.assertEqual(len(var_serve), 1,
                         "Serve on a zero-value var Server must fire")
        self.assertEqual(var_serve[0].line, 12)
        var_listen = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tvar srv http.Server\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(var_listen), 1,
                         "ListenAndServe on a zero-value var Server "
                         "must fire")
        self.assertEqual(var_listen[0].line, 10)
        var_configured = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tvar srv http.Server\n"
            "\tsrv.ReadHeaderTimeout = 5 * time.Second\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(var_configured, [],
                         "zero-value var Server with a timeout "
                         "assignment must stay silent")
        var_unstarted = tmo_findings(
            "package main\n"
            "\n"
            "import \"net/http\"\n"
            "\n"
            "var srv http.Server\n")
        self.assertEqual(len(var_unstarted), 1,
                         "zero-value var Server with no start call "
                         "must fire at the declaration")
        self.assertEqual(var_unstarted[0].line, 5)

        # An unqualified ListenAndServe with no net/http import is a
        # local helper, not http's.
        unqualified_local = tmo_findings(
            "package main\n"
            "\n"
            "func ListenAndServe() {}\n"
            "\n"
            "func main() {\n"
            "\tListenAndServe(\":8080\", nil)\n"
            "}\n")
        self.assertEqual(unqualified_local, [],
                         "unqualified ListenAndServe with no net/http "
                         "import must stay silent")
        unqualified_dot = tmo_findings(
            "package main\n"
            "\n"
            "import . \"net/http\"\n"
            "\n"
            "func main() {\n"
            "\tListenAndServe(\":8080\", nil)\n"
            "}\n")
        self.assertEqual(len(unqualified_dot), 1,
                         "unqualified ListenAndServe with a dot-import "
                         "must fire")
        self.assertEqual(unqualified_dot[0].line, 6)

        # A negative timeout falls back to ReadTimeout in Go, so it
        # only counts when ReadTimeout is set too.
        negative_rht = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\", "
            "ReadHeaderTimeout: -1}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(negative_rht), 1,
                         "ReadHeaderTimeout: -1 must fire exactly once")
        self.assertEqual(negative_rht[0].line, 10)
        negative_rht_mult = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\", "
            "ReadHeaderTimeout: -1 * time.Second}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(negative_rht_mult), 1,
                         "ReadHeaderTimeout: -1 * time.Second must fire")
        self.assertEqual(negative_rht_mult[0].line, 11)
        negative_fallback = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\", "
            "ReadHeaderTimeout: -1, ReadTimeout: 5 * time.Second}\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(negative_fallback, [],
                         "negative ReadHeaderTimeout with a positive "
                         "ReadTimeout must stay silent")
        negative_assign = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\"}\n"
            "\tsrv.ReadHeaderTimeout = -1\n"
            "\tlog.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(negative_assign), 1,
                         "post-literal negative assignment must still "
                         "fire")
        self.assertEqual(negative_assign[0].line, 11)

        # A real call after a func declaration on the same line.
        decl_body_call = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func ListenAndServe() { "
            "log.Fatal(http.ListenAndServe(\":8080\", nil)) }\n")
        self.assertEqual(len(decl_body_call), 1,
                         "call inside a same-line declaration body "
                         "must fire")
        self.assertEqual(decl_body_call[0].line, 8)
        decl_semi_call = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "func ListenAndServe() {}; "
            "log.Fatal(http.ListenAndServe(\":8080\", nil))\n")
        self.assertEqual(len(decl_semi_call), 1,
                         "call after a same-line declaration must fire")
        self.assertEqual(decl_semi_call[0].line, 8)

        # Two Server literals on one line: each keeps its own var.
        two_literals = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\ta := &http.Server{Addr: \":8080\"}; "
            "b := &http.Server{Addr: \":8081\", "
            "ReadHeaderTimeout: 5 * time.Second}\n"
            "\tlog.Fatal(a.ListenAndServe())\n"
            "}\n")
        self.assertEqual(len(two_literals), 1,
                         "bare first literal on a shared line must "
                         "fire exactly once")
        self.assertEqual(two_literals[0].line, 11,
                         "shared-line literals must report at the "
                         "bare Server's call, not the literal line")

        # A timeout assigned on the same line, before the call.
        same_line_assign = tmo_findings(
            "package main\n"
            "\n"
            "import (\n"
            "\t\"log\"\n"
            "\t\"net/http\"\n"
            "\t\"time\"\n"
            ")\n"
            "\n"
            "func main() {\n"
            "\tsrv := &http.Server{Addr: \":8080\"}; "
            "srv.ReadHeaderTimeout = 5 * time.Second; "
            "log.Fatal(srv.ListenAndServe())\n"
            "}\n")
        self.assertEqual(same_line_assign, [],
                         "same-line timeout assignment before the "
                         "start call must stay silent")

    def test_tmo001_js(self):
        """Issue #857: TMO001 ported to JavaScript — the issue's
        vulnerable snippet fires exactly once at the listen call, and
        each timeout signal (server.timeout, server.setTimeout,
        headersTimeout / requestTimeout options) stays silent, as do
        a server that is never started, Express app.listen, and
        server-shaped text in strings/comments/template literals. A
        zero timeout (timeout = 0, setTimeout(0)) still fires, and a
        keepAliveTimeout alone does not silence the rule (like Go's
        IdleTimeout it only bounds idle keep-alive connections). The
        check is file-level, as the issue prescribes: a timeout set
        anywhere in the file silences even a second bare server."""
        sys.path.insert(0, ROOT)
        import loophalt

        def tmo_findings(src):
            with tempfile.NamedTemporaryFile(
                    suffix=".js", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                return [f for f in loophalt.scan_file(path)
                        if f.rule_id == "TMO001"]
            finally:
                os.unlink(path)

        # The issue's vulnerable snippet.
        bare = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(bare), 1,
                         "bare Node http.Server must fire exactly once")
        self.assertEqual(bare[0].line, 3,
                         "bare Node http.Server must report at its "
                         "listen call")
        self.assertEqual(bare[0].severity, "medium",
                         "TMO001 must be medium")

        # server.timeout = ... stays silent.
        timeout_prop = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.timeout = 5000;\n"
            "server.listen(8080);\n")
        self.assertEqual(timeout_prop, [],
                         "server.timeout assignment must stay silent")

        # server.setTimeout(...) stays silent.
        timeout_method = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.setTimeout(5000);\n"
            "server.listen(8080);\n")
        self.assertEqual(timeout_method, [],
                         "server.setTimeout must stay silent")

        # headersTimeout / requestTimeout options stay silent.
        timeout_opts = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer({ headersTimeout: 60000,"
            " requestTimeout: 300000 }, (req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(timeout_opts, [],
                         "headersTimeout/requestTimeout options must "
                         "stay silent")

        # A zero timeout means no timeout at all.
        zero_prop = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.timeout = 0;\n"
            "server.listen(8080);\n")
        self.assertEqual(len(zero_prop), 1,
                         "server.timeout = 0 must still fire")
        self.assertEqual(zero_prop[0].line, 4)
        zero_method = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.setTimeout(0);\n"
            "server.listen(8080);\n")
        self.assertEqual(len(zero_method), 1,
                         "server.setTimeout(0) must still fire")

        # A chained createServer(...).listen(...) fires at the listen.
        chained = tmo_findings(
            "const http = require('http');\n"
            "http.createServer((req, res) => { res.end('ok'); })"
            ".listen(8080);\n")
        self.assertEqual(len(chained), 1,
                         "chained createServer().listen() must fire "
                         "exactly once")
        self.assertEqual(chained[0].line, 2)
        chained_multi = tmo_findings(
            "const http = require('http');\n"
            "http.createServer((req, res) => {\n"
            "  res.end('ok');\n"
            "}).listen(8080);\n")
        self.assertEqual(len(chained_multi), 1,
                         "multi-line chained listen must fire exactly "
                         "once")
        self.assertEqual(chained_multi[0].line, 4)
        chained_next_line = tmo_findings(
            "const http = require('http');\n"
            "http.createServer((req, res) => {\n"
            "  res.end('ok');\n"
            "})\n"
            ".listen(8080);\n")
        self.assertEqual(len(chained_next_line), 1,
                         "chained listen on its own line must fire "
                         "exactly once")
        self.assertEqual(chained_next_line[0].line, 5)

        # https, node: prefix, aliased require, destructured
        # createServer, ESM import, and new http.Server all count.
        https_bare = tmo_findings(
            "const https = require('https');\n"
            "const server = https.createServer({}, (req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8443);\n")
        self.assertEqual(len(https_bare), 1,
                         "bare https.createServer must fire")
        node_prefix = tmo_findings(
            "const http = require('node:http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(node_prefix), 1,
                         "require('node:http') must fire")
        aliased = tmo_findings(
            "const h = require('http');\n"
            "const server = h.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(aliased), 1,
                         "aliased require('http') must fire")
        destructured = tmo_findings(
            "const { createServer } = require('http');\n"
            "const server = createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(destructured), 1,
                         "destructured createServer must fire")
        destructured_alias = tmo_findings(
            "const { createServer: make } = require('http');\n"
            "const server = make((req, res) => { res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(destructured_alias), 1,
                         "aliased destructured createServer must fire")
        esm = tmo_findings(
            "import http from 'http';\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(esm), 1,
                         "ESM import of http must fire")
        new_server = tmo_findings(
            "const http = require('http');\n"
            "const server = new http.Server();\n"
            "server.listen(8080);\n")
        self.assertEqual(len(new_server), 1,
                         "new http.Server() must fire")

        # A server that is never started stays silent.
        never_started = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n")
        self.assertEqual(never_started, [],
                         "a server with no listen call must stay "
                         "silent")

        # Express app.listen is not an http.Server.
        express = tmo_findings(
            "const express = require('express');\n"
            "const app = express();\n"
            "app.listen(3000);\n")
        self.assertEqual(express, [],
                         "Express app.listen must stay silent")

        # Server-shaped text in strings, comments, and template
        # literals stays silent.
        string_only = tmo_findings(
            "const http = require('http');\n"
            "const s = \"server.listen(8080)\";\n"
            "const t = 'http.createServer(handler)';\n")
        self.assertEqual(string_only, [],
                         "string-only server shapes must stay silent")
        comment_only = tmo_findings(
            "const http = require('http');\n"
            "// const server = http.createServer(handler);\n"
            "// server.listen(8080);\n")
        self.assertEqual(comment_only, [],
                         "comment-only server shapes must stay silent")
        block_comment = tmo_findings(
            "const http = require('http');\n"
            "/* const server = http.createServer(handler);\n"
            "   server.listen(8080); */\n")
        self.assertEqual(block_comment, [],
                         "block-comment server shapes must stay silent")
        template_only = tmo_findings(
            "const http = require('http');\n"
            "const s = `http.createServer(handler).listen(8080)`;\n")
        self.assertEqual(template_only, [],
                         "template-literal server shapes must stay "
                         "silent")

        # A global setTimeout(...) is not a server timeout.
        global_timeout = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "setTimeout(() => console.log('tick'), 100);\n"
            "server.listen(8080);\n")
        self.assertEqual(len(global_timeout), 1,
                         "a global setTimeout must not silence a bare "
                         "server")

        # keepAliveTimeout alone does not stop Slowloris.
        keep_alive_only = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer({ keepAliveTimeout: "
            "5000 }, (req, res) => { res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(keep_alive_only), 1,
                         "keepAliveTimeout alone must still fire")

        # timeout: is not a Node createServer option.
        timeout_option = tmo_findings(
            "const http = require('http');\n"
            "const server = http.createServer({ timeout: 5000 }, "
            "(req, res) => { res.end('ok'); });\n"
            "server.listen(8080);\n")
        self.assertEqual(len(timeout_option), 1,
                         "a timeout: createServer option must still "
                         "fire")

        # File-level check: a timeout anywhere silences even a
        # second bare server in the same file.
        second_bare = tmo_findings(
            "const http = require('http');\n"
            "const good = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "good.timeout = 5000;\n"
            "good.listen(8080);\n"
            "const bad = http.createServer((req, res) => { "
            "res.end('ok'); });\n"
            "bad.listen(8081);\n")
        self.assertEqual(second_bare, [],
                         "a timeout anywhere in the file silences "
                         "the file-level check")

    def test_issue302_timeout001_js(self):
        """Issue #302: TIMEOUT001 ported to JavaScript — a bare
        fetch() / axios call fires, the same call with an explicit
        timeout stays silent. A call spanning lines fires on its
        opening line, exactly like the Python branch does for
        requests.get( — a line scanner cannot see the timeout on
        the later lines."""
        sys.path.insert(0, ROOT)
        import loophalt

        def js_findings(src, rule="TIMEOUT001"):
            with tempfile.NamedTemporaryFile(
                    suffix=".js", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                out = loophalt.scan_file(path)
                return [f for f in out if f.rule_id == rule]
            finally:
                os.unlink(path)

        vuln = js_findings(
            "fetch(\"/api/data\");\n"
            "axios.get(\"/api/data\");\n"
            "axios.post(\"/api/data\", { item: 1 });\n"
            "axios.request({ url: \"/api/data\" });\n"
            "axios(\"/api/data\");\n"
            "fetch(\n"
            "  \"/api/data\"\n"
            ");\n")
        self.assertEqual({f.line for f in vuln}, {1, 2, 3, 4, 5, 6},
                         "bare fetch/axios calls must fire TIMEOUT001")
        clean = js_findings(
            "fetch(\"/api/data\", { signal: AbortSignal.timeout(5000) });\n"
            "const c = new AbortController();\n"
            "fetch(\"/api/data\", { signal: c.signal });\n"
            "axios.get(\"/api/data\", { timeout: 5000 });\n"
            "axios.get(\"/api/data\", { signal: AbortSignal.timeout(5000) });\n"
            "axios.post(\"/api/data\", { item: 1 }, { timeout: 5000 });\n")
        self.assertEqual(clean, [],
                         "calls with an explicit timeout must stay silent")

    def test_issue43_rust(self):
        """Issue #43: Rust support — detection, taint sources, and core
        sink rules. env::args() / stdin taint flows into Command::new
        (CMD007), query/execute (SQLI007) and fs sinks (PATH001/002);
        format!-built queries fire; parameterized ($1 / ?) and literal
        queries, literal commands and literal -c args stay silent; the
        reqwest / md5 / sha1 / sha256 / regex / bind / set_mode shapes
        fire only on their vulnerable form. Bot-review fixes on PR
        #406: extractor params, stdin buffers, lifetimes, format!
        propagation, turbofish / as_str / concat SQL, cmd /C and
        array-form shell args, token hashing, and the literal guard
        (a tainted name inside a string is inert text)."""
        sys.path.insert(0, ROOT)
        import loophalt

        def rs_findings(src, rule=None):
            with tempfile.NamedTemporaryFile(
                    suffix=".rs", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                out = loophalt.scan_file(path)
                return [f for f in out if rule is None or f.rule_id == rule]
            finally:
                os.unlink(path)

        header = ("use std::process::Command;\n\nfn main() {\n")
        footer = "}\n"

        cmd = rs_findings(
            header +
            '    let cmd = std::env::args().nth(1).unwrap();\n'
            '    Command::new("sh").arg("-c").arg(cmd).output().unwrap();\n'
            '    Command::new(cmd).output().unwrap();\n'
            '    Command::new("ls").arg("-la").output().unwrap();\n'
            '    Command::new("sh").arg("-c").arg("ls -la").output().unwrap();\n'
            + footer, "CMD007")
        self.assertEqual(len(cmd), 2,
                         "CMD007 must fire twice (sh -c + tainted program)")
        by_line = {f.line: f for f in cmd}
        self.assertEqual(by_line[5].severity, "critical",
                         "sh -c with a tainted arg must be critical")
        self.assertEqual(by_line[6].severity, "high",
                         "tainted program without a shell must be high")
        self.assertIn("cmd", by_line[5].taint)

        sqli = rs_findings(
            header +
            '    let id = std::env::args().nth(1).unwrap();\n'
            '    let q = format!("SELECT * FROM users WHERE id = {}", id);\n'
            '    client.query(&q);\n'
            '    client.execute(&format!("DELETE FROM users WHERE id = {}", id));\n'
            '    db.query(&id);\n'
            '    client.query("SELECT * FROM users WHERE id = $1", &[id]);\n'
            '    client.query("SELECT * FROM users WHERE id = ?", &[id]);\n'
            '    client.query("SELECT * FROM users");\n'
            + footer, "SQLI007")
        self.assertEqual({f.line for f in sqli}, {6, 7, 8},
                         "SQLI007 must fire on the formatted, format! and "
                         "tainted-var queries only")

        cry = rs_findings(
            header +
            '    let password = "hunter2-hunter2";\n'
            '    let _h = md5::compute(password.as_bytes());\n'
            '    let _s = Sha1::digest(password.as_bytes());\n'
            '    let _c = reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();\n'
            '    let _ok = reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap();\n'
            '    let _sum = md5::compute(b"logo.png");\n'
            + footer)
        self.assertEqual([f.line for f in cry if f.rule_id == "CRY001"], [5],
                         "CRY001 must fire on md5(password) only")
        self.assertEqual([f.line for f in cry if f.rule_id == "CRY002"], [6],
                         "CRY002 must fire on Sha1(password) only")
        self.assertEqual([f.line for f in cry if f.rule_id == "TLS001"], [7],
                         "TLS001 must fire on danger_accept_invalid_certs(true) only")

        misc = rs_findings(
            header +
            '    let path = std::env::args().nth(1).unwrap();\n'
            '    let _d = std::fs::read(path).unwrap();\n'
            '    let _t = std::fs::read(format!("data/../{}", path)).unwrap();\n'
            '    let _o = std::fs::read("config.toml").unwrap();\n'
            '    let _r = Regex::new("(a+)+$").unwrap();\n'
            '    let _p = Regex::new(r"\\A\\d{3}-\\d{4}\\z").unwrap();\n'
            '    let api_key = "sk-live-9f2h7dKQp4vX8wZ1mN6b";\n'
            '    let _l = TcpListener::bind("0.0.0.0:8080");\n'
            '    let _m = TcpListener::bind("127.0.0.1:8080");\n'
            '    let mut perms = std::fs::metadata("out.txt").unwrap().permissions();\n'
            '    perms.set_mode(0o777);\n'
            '    perms.set_mode(0o644);\n'
            + footer)
        by_rule = {}
        for f in misc:
            by_rule.setdefault(f.rule_id, []).append(f.line)
        self.assertEqual(by_rule.get("PATH001"), [5],
                         "PATH001 must fire on fs::read(tainted) only")
        self.assertEqual(by_rule.get("PATH002"), [6],
                         "PATH002 must fire on the traversal + tainted path only")
        self.assertEqual(by_rule.get("REDOS001"), [8],
                         "REDOS001 must fire on Regex::new with nested quantifiers only")
        self.assertEqual(by_rule.get("SEC001"), [10],
                         "SEC001 must fire on the hardcoded api_key only")
        self.assertEqual(by_rule.get("BIND001"), [11],
                         "BIND001 must fire on the 0.0.0.0 bind only")
        self.assertEqual(by_rule.get("PERM001"), [14],
                         "PERM001 must fire on set_mode(0o777) only")

        stdin_taint = rs_findings(
            header +
            '    let data = std::io::read_to_string(std::io::stdin()).unwrap();\n'
            '    let _d = std::fs::read(data).unwrap();\n'
            + footer, "PATH001")
        self.assertEqual(len(stdin_taint), 1,
                         "stdin read_to_string must taint into fs::read")

        # Bot-review fixes on PR #406: token hashing (CRY001/CRY002),
        # cmd /C and array-form shell args, tainted args to literal
        # programs, direct-source program names, multiline chains,
        # and the literal guard (a tainted name inside a string is
        # inert text, not a variable reference).
        bot = rs_findings(
            header +
            '    let token = std::env::var("TOKEN").unwrap();\n'
            '    let _h = md5::compute(token.as_bytes());\n'
            '    let _s = Sha1::digest(token.as_bytes());\n'
            '    let cmd = std::env::args().nth(1).unwrap();\n'
            '    Command::new("cmd").arg("/C").arg(cmd).output().unwrap();\n'
            '    Command::new("sh").args(["-c", cmd]).output().unwrap();\n'
            '    Command::new("curl").arg(cmd).output().unwrap();\n'
            '    Command::new(std::env::args().nth(2).unwrap()).output().unwrap();\n'
            '    Command::new("sh")\n'
            '        .arg("-c")\n'
            '        .arg(cmd)\n'
            '        .output().unwrap();\n'
            '    Command::new("git").arg("-c").arg(cmd).arg("status").output().unwrap();\n'
            '    Command::new("sh").arg("-c").arg("echo cmd").output().unwrap();\n'
            + footer)
        by_rule = {}
        for f in bot:
            by_rule.setdefault(f.rule_id, []).append((f.line, f.severity))
        self.assertEqual(by_rule.get("CRY001"), [(5, "high")],
                         "CRY001 must fire on an MD5 token hash")
        self.assertEqual(by_rule.get("CRY002"), [(6, "high")],
                         "CRY002 must fire on a SHA-1 token hash")
        self.assertEqual(sorted(by_rule.get("CMD007", [])),
                         [(8, "critical"), (9, "critical"), (10, "high"),
                          (11, "high"), (12, "critical"), (16, "high")],
                         "CMD007 must fire on cmd /C, array -c, tainted "
                         "args, direct-source programs and multiline "
                         "chains — but git -c is high, not critical, and "
                         "a literal 'echo cmd' stays silent")

        # Bot-review fixes on PR #406 (SQLI007): turbofish query_as,
        # as_str views, owned-string concat, multiline format!, direct
        # sources; constant format! and reassigned vars stay silent.
        sqli2 = rs_findings(
            header +
            '    let id = std::env::args().nth(1).unwrap();\n'
            '    let name = std::env::args().nth(2).unwrap();\n'
            '    let q = format!("SELECT * FROM users WHERE name = \'{}\'", name);\n'
            '    sqlx::query_as::<_, User>(&q).fetch_all(&pool).await;\n'
            '    sqlx::query(q.as_str());\n'
            '    let q2 = "SELECT * FROM users WHERE name = \'".to_string() + &name + "\'";\n'
            '    client.query(&q2);\n'
            '    let q3 =\n'
            '        format!("SELECT * FROM users WHERE name = \'{}\'", name);\n'
            '    client.query(&q3);\n'
            '    sqlx::query(&std::env::args().nth(3).unwrap());\n'
            '    client.query(format!("SELECT * FROM users WHERE id = 1"));\n'
            '    let mut q4 = format!("SELECT * FROM users WHERE name = \'{}\'", name);\n'
            '    q4 = "SELECT * FROM users";\n'
            '    client.query(&q4);\n'
            '    client.query("SELECT * FROM users WHERE id = $1", &[id]);\n'
            + footer, "SQLI007")
        self.assertEqual(sorted(f.line for f in sqli2), [7, 8, 10, 13, 14],
                         "SQLI007 must fire on turbofish, as_str, concat, "
                         "multiline format! and direct sources — but a "
                         "constant format!, a reassigned var and a $1 "
                         "parameterized query stay silent")

        # Bot-review fixes on PR #406 (taint): extractor params
        # (actix web::Path, axum destructured Query), stdin buffers,
        # lifetimes, format! propagation; a source-like string literal
        # must not taint.
        taint2 = rs_findings(
            "use std::fs;\n\n"
            "async fn download(path: web::Path<String>) {\n"
            "    let _d = std::fs::read(path.into_inner()).unwrap();\n"
            "}\n"
            "async fn search(Query(params): Query<String>) {\n"
            "    let _d = std::fs::read(params).unwrap();\n"
            "}\n"
            "fn read_stdin_path() {\n"
            "    let mut buf = String::new();\n"
            "    std::io::stdin().read_line(&mut buf).unwrap();\n"
            "    let _d = std::fs::read(buf).unwrap();\n"
            "}\n"
            "fn with_lifetime(_: &'static str) { let p = std::env::args().nth(1).unwrap(); let _d = std::fs::read(p).unwrap(); }\n"
            "fn main() {\n"
            "    let id = std::env::args().nth(1).unwrap();\n"
            "    let u = format!(\"https://example.com/{}\", id);\n"
            "    Command::new(\"curl\").arg(u).output().unwrap();\n"
            "    let x = \"std::env::args()\";\n"
            "    let _d = std::fs::read(x).unwrap();\n"
            "}\n")
        by_rule2 = {}
        for f in taint2:
            by_rule2.setdefault(f.rule_id, []).append(f.line)
        self.assertEqual(sorted(by_rule2.get("PATH001", [])), [4, 7, 12, 14],
                         "PATH001 must fire on extractor params, the stdin "
                         "buffer and a lifetime line — but a source-like "
                         "string literal must not taint")
        self.assertEqual(by_rule2.get("CMD007"), [18],
                         "CMD007 must fire on a format!-tainted arg")

    def test_deser001_php_review_fixes(self):
        """DESER001 (PHP): review fixes on PR #56 — multiline calls,
        allowed_classes values, copied/reassigned taint, taint confined
        to the payload argument, comment-only sources, and literal
        payloads with an options argument."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "<?php\n"                                              # 1
            "$a = $_GET['data'];\n"                               # 2
            "$b = $a;\n"                                          # 3
            "$c = unserialize($b);\n"                             # 4 high (copy)
            "$d = unserialize(\n"                                 # 5 high (multiline)
            "    $_COOKIE['prefs']\n"                             # 6
            ");\n"                                                 # 7
            "$e = unserialize('a:0:{}', ['allowed_classes' => ['A']]);\n"  # 8 silent
            "$f = unserialize($x, ['allowed_classes' => true]);\n"  # 9 medium
            "$g = unserialize($y); // allowed_classes => false\n"  # 10 medium
            "$h = $clean; // copied from $_GET\n"                 # 11
            "$i = unserialize($h);\n"                            # 12 medium
            "$j = $_POST['x'];\n"                                # 13
            "$j = 'safe';\n"                                     # 14
            "$k = unserialize($j);\n"                            # 15 medium
            "$l = unserialize($m);\n"                            # 16 medium
            "$m = $_GET['x'];\n"                                 # 17
            "$n = 'a:0:{}';\n"                                   # 18
            "$o = unserialize($n, $_GET['opts']);\n"             # 19 medium
            "$p = unserialize($u); $q = unserialize($_GET['z']);\n"  # 20 medium+high
        )
        with tempfile.NamedTemporaryFile(
                suffix=".php", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "DESER001"]
            by_line = {f.line: f for f in findings}
            self.assertEqual(by_line[4].severity, "high",
                             "line 4: copied taint should stay high")
            self.assertIn("$b", by_line[4].taint)
            self.assertIn("$_GET", by_line[4].taint)
            self.assertEqual(by_line[5].severity, "high",
                             "line 5: multiline tainted call should be high")
            self.assertIn("$_COOKIE", by_line[5].taint)
            self.assertNotIn(8, by_line,
                             "line 8: literal payload with options flagged")
            for ln in (9, 10, 12, 15, 16, 19):
                self.assertIn(ln, by_line,
                              f"line {ln}: unserialize() not flagged")
                self.assertEqual(by_line[ln].severity, "medium",
                                 f"line {ln}: should be medium, not high")
                self.assertFalse(by_line[ln].taint,
                                 f"line {ln}: no taint flow should be recorded")
            line20 = [f for f in findings if f.line == 20]
            self.assertEqual(len(line20), 2,
                             "line 20: both calls on the line should be flagged")
            self.assertEqual({f.severity for f in line20},
                             {"medium", "high"},
                             "line 20: second call (tainted) should be high")
        finally:
            os.unlink(path)

    def test_ruby_rules(self):
        """Ruby rules (issue #23): taint flows params -> var -> sink,
        interpolation flags SQLi/CMD/EVAL, hash/placeholder/array forms
        stay silent, and comments naming a source or sink do not flag."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "name = params[:name]\n"                            # 1
            "copy = name\n"                                     # 2
            "User.where(\"name = '#{copy}'\")\n"                 # 3 SQLI005 high
            "User.where(name: name)\n"                           # 4 silent (hash)
            "User.where(\"name = ?\", name)\n"                    # 5 silent (?)
            "system(copy)\n"                                    # 6 CMD005 critical
            "system(\"ls\", \"-la\")\n"                           # 7 silent (array)
            "eval(copy)\n"                                      # 8 EVAL004 critical  # loophalt: skip=EVAL001
            "eval(\"1+1\")\n"                                    # 9 silent (literal)  # loophalt: skip=EVAL001
            "obj = Marshal.load(copy)\n"                         # 10 DESER003 high
            "obj2 = Marshal.load(\"fixed\")\n"                    # 11 silent (literal)
            "doc = YAML.load(copy)\n"                            # 12 DESER003 high
            "doc2 = YAML.safe_load(copy)\n"                      # 13 silent
            "token = rand(1_000_000)\n"                          # 14 RAND005 medium
            "# a dice roll for the game\n"                       # 15
            "dice = rand(1..6)\n"                               # 16 silent
            "# system(cmd) in a comment\n"                       # 17 silent
            "x = 1 # params[:id] in a comment\n"                 # 18
            "eval(x)\n"                                         # 19 EVAL004, no taint  # loophalt: skip=EVAL001
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            self.assertEqual(by_key[("SQLI005", 3)].severity, "high")
            self.assertIn("copy", by_key[("SQLI005", 3)].taint)
            self.assertIn("params", by_key[("SQLI005", 3)].taint)
            self.assertEqual(by_key[("CMD005", 6)].severity, "critical")
            self.assertIn("copy", by_key[("CMD005", 6)].taint)
            self.assertEqual(by_key[("EVAL004", 8)].severity, "critical")
            self.assertIn("copy", by_key[("EVAL004", 8)].taint)
            self.assertEqual(by_key[("DESER003", 10)].severity, "high")
            self.assertIn("copy", by_key[("DESER003", 10)].taint)
            self.assertEqual(by_key[("DESER003", 12)].severity, "high")
            self.assertEqual(by_key[("RAND005", 14)].severity, "medium")
            for ln in (4, 5, 7, 9, 11, 13, 16, 17):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            self.assertEqual(by_key[("EVAL004", 19)].severity, "critical")
            self.assertFalse(by_key[("EVAL004", 19)].taint,
                             "line 19: comment-only source must not taint")
        finally:
            os.unlink(path)

    def test_ruby_tls_verification(self):
        """TLS001 catches Ruby TLS bypasses without matching quoted examples."""
        source = (
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
            "OpenSSL::SSL::SSLContext.new.tap { |c| c.verify_mode = OpenSSL::SSL::VERIFY_NONE }\n"
            "http.verify_mode = OpenSSL::SSL::VERIFY_PEER\n"
            "# http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
            "example = 'http.verify_mode = OpenSSL::SSL::VERIFY_NONE'\n"
            'example = "http.verify_mode = OpenSSL::SSL::VERIFY_NONE"\n'
            "example = %q{http.verify_mode = OpenSSL::SSL::VERIFY_NONE}\n"
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE_OTHER\n"
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE # disable verification\n"
            'example = "verify_mode = OpenSSL::SSL::VERIFY_NONE #{name}"\n'
            "=begin\n"
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
            "=end\n"
            'example = "verify_mode = OpenSSL::SSL::VERIFY_NONE #{name}"; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n'
            "example = %q{\n"
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
            "}; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
            'example = "\n'
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
            '\"; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n'
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE # loophalt: skip=TLS001\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(source)
            path = tmp.name
        try:
            code, findings = scan(path)
            tls = [f for f in findings if f["rule_id"] == "TLS001"]
            self.assertEqual(code, 1)
            self.assertEqual([f["line"] for f in tls], [1, 2, 9, 14, 17, 20])
            self.assertEqual({f["severity"] for f in tls}, {"high"})
        finally:
            os.unlink(path)

    def test_ruby_tls_source_boundaries(self):
        cases = [
            ("split_rhs", "http.verify_mode =\n OpenSSL::SSL::VERIFY_NONE\n", [1]),
            ("multiline_hash", 'example = "\n# note"; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n', [2, 3]),
            ("local", "verify_mode = OpenSSL::SSL::VERIFY_NONE\n", []),
            ("heredoc", "example = <<TEXT\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\nTEXT\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", [4]),
            ("quoted_heredoc", "example = <<~'TEXT'\n http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n TEXT\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", [4]),
            ("regex_quote", 'pattern = /"/; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n', [1]),
            ("regex_content", "pattern = /http.verify_mode = OpenSSL::SSL::VERIFY_NONE/\n", []),
            ("division", "ratio = total / count; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", [1]),
            ("regex_escape", r'pattern = /\/"/; http.verify_mode = OpenSSL::SSL::VERIFY_NONE' + "\n", [1]),
            ("regex_class", 'pattern = /[/"]/; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n', [1]),
            ("shift", "items << value\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", [2]),
            ("shift_with_later_label", "SHIFT = 1\nresult = 2 <<SHIFT\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\nSHIFT\n", [3]),
            ("continued_rhs", "http.verify_mode = \\" + "\n OpenSSL::SSL::VERIFY_NONE\n", [1]),
            ("comment_quote", '# "example\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n', [2]),
            ("keyword_regex", "if /http.verify_mode = OpenSSL::SSL::VERIFY_NONE/\nend\n", []),
            ("keyword_regex_followed_by_setter", 'return /"/; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n', [1]),
            ("multiline_regex", "pattern = /\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n/; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", [3]),
            ("end_data", "__END__\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", []),
            ("end_in_string", 'example = "\n__END__\n"; http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n', [3]),
            ("end_in_heredoc", "example = <<TEXT\n__END__\nTEXT\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", [4]),
        ]
        for label, source, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "tls.rb")
                with open(path, "w") as fh:
                    fh.write(source)
                code, findings = scan(path)
                tls = [f for f in findings if f["rule_id"] == "TLS001"]
                self.assertEqual([f["line"] for f in tls], expected)
                self.assertEqual(code, int(bool(expected)))

    def test_ruby_password_hash_rules(self):
        """Ruby digest checks span lines and ignore comments."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "Digest::MD5.hexdigest(\n"
            "  user_password\n"
            ")\n"
            "Digest::SHA1.hexdigest(\n"
            "  password\n"
            ")\n"
            "# Digest::MD5.hexdigest(password)\n"
            "Digest::MD5.hexdigest(password) # Digest::SHA1.hexdigest(password)\n"
            "=begin\n"
            "Digest::SHA1.hexdigest(password)\n"
            "=end\n"
            "message = \"# still a string\"; Digest::SHA1.hexdigest(password)\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line) for f in findings}
            self.assertEqual(by_key, {
                ("CRY001", 1), ("CRY002", 4),
                ("CRY001", 8), ("CRY002", 12),
            })
        finally:
            os.unlink(path)

    def test_cry006_fast_hash_password(self):
        """CRY006 (fixes #162): SHA-256/SHA-512 for password hashing
        fires high in every language, while SHA-256 on non-password
        data (file checksum, HMAC, static string) stays silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = {
            ".py": ("import hashlib\n"
                    "digest = hashlib.sha256(password.encode()).hexdigest()\n"
                    "return hashlib.sha512(password.encode()).hexdigest() == stored\n",
                    {("CRY006", 2), ("CRY006", 3)}),
            ".js": ("const crypto = require('crypto');\n"
                    "crypto.createHash(\"sha256\").update(password).digest(\"hex\")\n",
                    {("CRY006", 2)}),
            ".go": ("package main\n"
                    "sum := sha256.Sum256([]byte(password))\n",
                    {("CRY006", 2)}),
            ".php": ("<?php\n"
                     "$digest = hash(\"sha256\", $password);\n",
                     {("CRY006", 2)}),
            ".rb": ("Digest::SHA256.hexdigest(password)\n"
                    "Digest::SHA512.hexdigest(password)\n",
                    {("CRY006", 1), ("CRY006", 2)}),
        }
        for suffix, (src, expected) in cases.items():
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                got = {(f.rule_id, f.line) for f in findings
                       if f.rule_id == "CRY006"}
                self.assertEqual(
                    got, expected,
                    f"{suffix}: CRY006 mismatch (got {sorted(got)})")
                self.assertTrue(
                    all(f.severity == "high" for f in findings
                        if f.rule_id == "CRY006"),
                    f"{suffix}: CRY006 must be high severity")
            finally:
                os.unlink(path)
        clean = {
            ".py": "import hashlib\nreturn hashlib.sha256(data).hexdigest()\n",
            ".js": "crypto.createHash('sha256').update(data).digest('hex')\n",
            ".go": "package main\nsum := sha256.Sum256(data)\n",
            ".php": "<?php\n$sig = hash_hmac('sha256', $data, $key);\n",
            ".rb": "Digest::SHA256.hexdigest(\"static-pepper\")\n",
        }
        for suffix, src in clean.items():
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                self.assertNotIn(
                    "CRY006", [f.rule_id for f in findings],
                    f"{suffix}: CRY006 fired on non-password data")
            finally:
                os.unlink(path)

    def test_cry007_weak_cost_factor(self):
        """CRY007 (fixes #484): an explicitly low bcrypt/argon2 cost
        factor fires — high at rounds <= 4, medium at 5-9 — while the
        recommended cost, the library default, a boundary cost of 10
        and a non-numeric cost stay silent. The message names the
        cost found."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = {
            ".py": ("import bcrypt\n"
                    "import argon2\n"
                    "h = bcrypt.hashpw(b\"hunter2\", bcrypt.gensalt(rounds=4))\n"
                    "h2 = bcrypt.hashpw(b\"x\", bcrypt.gensalt(rounds=8))\n"
                    "h3 = bcrypt.hashpw(b\"x\", bcrypt.gensalt(4))\n"
                    "ph = argon2.PasswordHasher(time_cost=1)\n"
                    "ph2 = argon2.PasswordHasher(memory_cost=8192)\n",
                    {("CRY007", 3, "high"), ("CRY007", 4, "medium"),
                     ("CRY007", 5, "high"), ("CRY007", 6, "medium"),
                     ("CRY007", 7, "medium")}),
            ".js": ("const bcrypt = require('bcrypt');\n"
                    "const a = bcrypt.hash(pw, 4);\n"
                    "const b = bcrypt.hash(pw, 8);\n"
                    "const c = bcrypt.genSalt(4);\n"
                    "const d = bcrypt.hashSync(pw, 4);\n",
                    {("CRY007", 2, "high"), ("CRY007", 3, "medium"),
                     ("CRY007", 4, "high"), ("CRY007", 5, "high")}),
            ".cs": ("using System;\n"
                    "class T {\n"
                    "    void M(string pw) {\n"
                    "        var a = BCrypt.Net.BCrypt.HashPassword(pw, 4);\n"
                    "        var b = BCrypt.Net.BCrypt.HashPassword(pw, 8);\n"
                    "        var c = BCrypt.Net.BCrypt.HashPassword(pw, workFactor: 4);\n"
                    "    }\n"
                    "}\n",
                    {("CRY007", 4, "high"), ("CRY007", 5, "medium"),
                     ("CRY007", 6, "high")}),
            ".go": ("package main\n"
                    "import \"golang.org/x/crypto/bcrypt\"\n"
                    "func f(pw []byte) {\n"
                    "    _, _ = bcrypt.GenerateFromPassword(pw, 4)\n"
                    "    _, _ = bcrypt.GenerateFromPassword(pw, 7)\n"
                    "}\n",
                    {("CRY007", 4, "high"), ("CRY007", 5, "medium")}),
            ".rb": ("require 'bcrypt'\n"
                    "h = BCrypt::Password.create(pw, cost: 4)\n"
                    "h2 = BCrypt::Password.create(pw, cost: 8)\n"
                    "h3 = BCrypt::Password.create(pw, :cost => 4)\n",
                    {("CRY007", 2, "high"), ("CRY007", 3, "medium"),
                     ("CRY007", 4, "high")}),
            ".rs": ("fn f(pw: &str) {\n"
                    "    let _a = bcrypt::hash(pw, 4).unwrap();\n"
                    "    let _b = bcrypt::hash(pw, 8).unwrap();\n"
                    "    let _c = bcrypt::hash_with_result(pw, 4).unwrap();\n"
                    "}\n",
                    {("CRY007", 2, "high"), ("CRY007", 3, "medium"),
                     ("CRY007", 4, "high")}),
        }
        for suffix, (src, expected) in cases.items():
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                got = {(f.rule_id, f.line, f.severity) for f in findings
                       if f.rule_id == "CRY007"}
                self.assertEqual(
                    got, expected,
                    f"{suffix}: CRY007 mismatch (got {sorted(got)})")
            finally:
                os.unlink(path)
        # The message names the cost found (issue #484 acceptance).
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("import bcrypt\n"
                      "h = bcrypt.hashpw(b\"hunter2\", "
                      "bcrypt.gensalt(rounds=4))\n")
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            cry007 = [f for f in findings if f.rule_id == "CRY007"]
            self.assertEqual(len(cry007), 1)
            self.assertEqual(
                cry007[0].title,
                "bcrypt cost factor 4 (below the recommended minimum "
                "of 10)")
        finally:
            os.unlink(path)
        clean = {
            ".py": ("import bcrypt\n"
                    "import argon2\n"
                    "h = bcrypt.hashpw(b\"x\", bcrypt.gensalt(rounds=12))\n"
                    "h2 = bcrypt.hashpw(b\"x\", bcrypt.gensalt())\n"
                    "h3 = bcrypt.hashpw(b\"x\", bcrypt.gensalt(rounds=10))\n"
                    "ph = argon2.PasswordHasher(time_cost=3, memory_cost=65536)\n"
                    "ph2 = argon2.PasswordHasher()\n"),
            ".js": ("const a = bcrypt.hash(pw, 12);\n"
                    "const b = bcrypt.hash(pw, salt);\n"
                    "const c = bcrypt.genSalt(12);\n"),
            # The salt-string overload takes a precomputed salt, not a
            # cost — CRY007 stays silent (SEC005 may still flag the
            # literal itself, which is a different rule's business).
            ".cs": ("var a = BCrypt.Net.BCrypt.HashPassword(pw, 12);\n"
                    "var b = BCrypt.Net.BCrypt.HashPassword(pw, "
                    "\"$2a$12$abcdefghijklmnopqrstuv\");\n"
                    "var c = BCrypt.Net.BCrypt.HashPassword(pw);\n"),
            ".go": ("package main\n"
                    "import \"golang.org/x/crypto/bcrypt\"\n"
                    "func f(pw []byte, cost int) {\n"
                    "    _, _ = bcrypt.GenerateFromPassword(pw, 12)\n"
                    "    _, _ = bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)\n"
                    "    _, _ = bcrypt.GenerateFromPassword(pw, cost)\n"
                    "}\n"),
            ".rb": ("require 'bcrypt'\n"
                    "h = BCrypt::Password.create(pw, cost: 12)\n"
                    "h2 = BCrypt::Password.create(pw)\n"
                    "h3 = BCrypt::Password.create(pw, cost: 10)\n"
                    "h4 = BCrypt::Password.create(pw, cost: cost)\n"),
            ".rs": ("fn f(pw: &str, cost: u32) {\n"
                    "    let _a = bcrypt::hash(pw, 12).unwrap();\n"
                    "    let _b = bcrypt::hash(pw, bcrypt::DEFAULT_COST).unwrap();\n"
                    "    let _c = bcrypt::hash(pw, cost).unwrap();\n"
                    "    let _d = bcrypt::hash(pw, 10).unwrap();\n"
                    "}\n"),
        }
        for suffix, src in clean.items():
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                self.assertNotIn(
                    "CRY007", [f.rule_id for f in findings],
                    f"{suffix}: CRY007 fired on a safe cost")
            finally:
                os.unlink(path)

    def test_sec007_credential_in_url_query(self):
        """SEC007 (fixes #571): a credential in a URL query string
        fires — the variable, taint and literal shapes — while the
        same credential in an Authorization header, a non-sensitive
        query parameter or a POST body stays silent. The message
        names the query parameter found."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = {
            ".py": ("import requests\n"
                    "api_key = \"sk-live-9f2c4a7d1e5b8a3c\"\n"
                    "url = \"https://api.example.com/data?api_key=\" + api_key\n"
                    "requests.get(url, timeout=10)\n"
                    "token = request.args.get(\"token\")\n"
                    "requests.get(\"https://api.example.com/data?token=\" + token, timeout=10)\n"
                    "requests.get(\"https://api.example.com/data?password=hunter2\", timeout=10)\n"
                    "requests.get(\"https://api.example.com/data?api_key=\" + api_key, timeout=10)\n",
                    {("SEC007", 4, "medium"), ("SEC007", 6, "medium"),
                     ("SEC007", 7, "medium"), ("SEC007", 8, "medium")}),
            ".js": ("const apiKey = \"sk-live-9f2c4a7d1e5b8a3c\";\n"
                    "const keyUrl = \"https://api.example.com/data?api_key=\" + apiKey;\n"
                    "fetch(keyUrl);\n"
                    "const token = req.query.token;\n"
                    "fetch(\"https://api.example.com/data?token=\" + token);\n"
                    "await axios.get(`https://api.example.com/data?secret=${secret}`);\n"
                    "fetch(\"https://api.example.com/data?password=hunter2\");\n",
                    {("SEC007", 3, "medium"), ("SEC007", 5, "medium"),
                     ("SEC007", 6, "medium"), ("SEC007", 7, "medium")}),
            ".rb": ("require \"net/http\"\n"
                    "api_key = \"<redacted>\"\n"
                    "url = \"https://api.example.com/data?api_key=#{api_key}\"\n"
                    "Net::HTTP.get(URI(url))\n"
                    "token = params[:token]\n"
                    "HTTParty.get(\"https://api.example.com/data?token=#{token}\", timeout: 10)\n"
                    "RestClient.get(\"https://api.example.com/data?password=<redacted>\")\n"
                    "Faraday.get(\"https://api.example.com/data?api_key=\" + api_key)\n"
                    "URI.open(\"https://api.example.com/data?secret=<redacted>\")\n"
                    "HTTParty.get \"https://api.example.com/data?token=#{token}\"\n"
                    "RestClient.get(\n"
                    "  \"https://api.example.com/data?password=<redacted>\")\n"
                    "@url = \"https://api.example.com/data?token=#{token}\"\n"
                    "Net::HTTP.get(URI(@url))\n"
                    "# HTTParty.get(\"https://api.example.com/data?token=<redacted>\")\n",
                    {("SEC007", 4, "medium"), ("SEC007", 6, "medium"),
                     ("SEC007", 7, "medium"), ("SEC007", 8, "medium"),
                     ("SEC007", 9, "medium"), ("SEC007", 10, "medium"),
                     ("SEC007", 11, "medium"), ("SEC007", 14, "medium")}),
        }
        for suffix, (src, expected) in cases.items():
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                got = {(f.rule_id, f.line, f.severity) for f in findings
                       if f.rule_id == "SEC007"}
                self.assertEqual(
                    got, expected,
                    f"{suffix}: SEC007 mismatch (got {sorted(got)})")
            finally:
                os.unlink(path)
        # The message names the query parameter found (issue #571 acceptance).
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("import requests\n"
                      "url = \"https://api.example.com/data?api_key=\" + api_key\n"
                      "requests.get(url, timeout=10)\n")
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            sec007 = [f for f in findings if f.rule_id == "SEC007"]
            self.assertEqual(len(sec007), 1)
            self.assertEqual(
                sec007[0].title,
                "Credential in URL query string (?api_key=)")
        finally:
            os.unlink(path)
        clean = {
            ".py": ("import requests\n"
                    "headers = {\"Authorization\": \"Bearer \" + api_token}\n"
                    "requests.get(\"https://api.example.com/data\", headers=headers, timeout=10)\n"
                    "requests.get(\"https://api.example.com/data?page=2\", timeout=10)\n"
                    "requests.post(\"https://api.example.com/login\", data={\"password\": pw}, timeout=10)\n"),
            ".js": ("const authHeaders = { Authorization: \"Bearer \" + authToken };\n"
                    "fetch(\"https://api.example.com/data\", { headers: authHeaders });\n"
                    "fetch(\"https://api.example.com/data?page=2\");\n"
                    "fetch(\"https://api.example.com/data\", { method: \"POST\", body: JSON.stringify({ password: pw }) });\n"),
            ".rb": ("headers = { \"Authorization\" => \"Bearer #{api_token}\" }\n"
                    "Net::HTTP.get(URI(\"https://api.example.com/data\"), headers)\n"
                    "HTTParty.get(\"https://api.example.com/data?page=2\", timeout: 10)\n"
                    "RestClient.post(\"https://api.example.com/login\", { password: pw })\n"
                    "Faraday.get(\"https://api.example.com/health\")\n"),
        }
        for suffix, src in clean.items():
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                self.assertNotIn(
                    "SEC007", [f.rule_id for f in findings],
                    f"{suffix}: SEC007 fired on a safe credential placement")
            finally:
                os.unlink(path)

    def test_ruby_review_fixes(self):
        """Ruby review fixes (PR #187): Sourcery/CodeRabbit findings —
        command-style and multiline sinks, $stdin.gets, sigiled vars,
        ||=, braced hash conditions, direct-source taint, unqualified
        where, Marshal.restore, Open3.popen2e, receiver eval, %x with
        unpaired delimiters, eval() concatenation, and the formatted-var
        reassignment that must stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "name = params[:name]\n"                            # 1
            "system \"ls #{name}\"\n"                            # 2 CMD005
            "system(\n"                                         # 3
            "  \"ls #{name}\")\n"                                # 4 CMD005 (line 3)
            "data = $stdin.gets\n"                              # 5
            "system(data)\n"                                    # 6 CMD005
            "@cmd = params[:cmd]\n"                             # 7
            "system(@cmd)\n"                                    # 8 CMD005
            "q ||= params[:q]\n"                                # 9
            "User.where(q)\n"                                   # 10 SQLI005
            "User.where({name: name})\n"                         # 11 silent (braced hash)
            "User.where(params[:sql])\n"                         # 12 SQLI005 direct
            "exec(params[:cmd])\n"                               # 13 CMD005 critical  # loophalt: skip=EVAL001
            "where(\"id = #{params[:id]}\")\n"                    # 14 SQLI005 unqualified
            "obj = Marshal.restore(params[:data])\n"             # 15 DESER003
            "Open3.popen2e(\"sh -c #{params[:cmd]}\")\n"          # 16 CMD005
            "target.instance_eval(params[:code])\n"              # 17 EVAL004
            "binding.eval(params[:code])\n"                      # 18 EVAL004
            "%x!echo #{params[:msg]}!\n"                         # 19 CMD005
            "eval(\"prefix\" + params[:code])\n"                 # 20 EVAL004 concat  # loophalt: skip=EVAL001
            "s = 'a #{params[:y]}'\n"                           # 21 literal '#{' text
            "User.where(s)\n"                                   # 22 silent
            "q = \"id = #{params[:id]}\"\n"                      # 23
            "q = \"active = 1\"\n"                               # 24 reassigned clean
            "User.where(q)\n"                                   # 25 silent
            "system(\"ls\", params[:dir])\n"                      # 26 silent (array)
            "doc = YAML.load(params[:y]); s2 = YAML.safe_load(params[:y])\n"
            # 27 DESER003 YAML.load only
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for rid, ln in (("CMD005", 2), ("CMD005", 3), ("CMD005", 6),
                            ("CMD005", 8), ("SQLI005", 10),
                            ("SQLI005", 12), ("CMD005", 13),
                            ("SQLI005", 14), ("DESER003", 15),
                            ("CMD005", 16), ("EVAL004", 17),
                            ("EVAL004", 18), ("CMD005", 19),
                            ("EVAL004", 20), ("DESER003", 27)):
                self.assertIn((rid, ln), by_key, f"{rid} line {ln} missing")
            self.assertEqual(by_key[("CMD005", 13)].severity, "critical")
            for ln in (11, 22, 25, 26):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # only YAML.load flags on line 27, not the safe_load next to it
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 27],
                ["DESER003"])
        finally:
            os.unlink(path)

    def test_ruby_deser003_oj_load(self):
        """DESER003 (issue #310): Oj.load / Oj.object_load in :auto /
        :object mode flag on dynamic or tainted input; :strict /
        :compat modes, Oj.strict_load and a literal JSON string stay
        silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "data = params[:data]\n"                            # 1
            "json_body = File.read('data.json')\n"              # 2
            "obj = Oj.load(data)\n"                             # 3 DESER003 high
            "obj2 = Oj.load(json_body, mode: :object)\n"        # 4 DESER003 medium
            "obj3 = Oj.load(json_body, mode: :auto)\n"          # 5 DESER003 medium
            "obj4 = Oj.load(data, mode: :strict)\n"             # 6 silent
            "obj5 = Oj.load(data, mode: :compat)\n"             # 7 silent
            "obj6 = Oj.load('{\"a\":1}')\n"                   # 8 silent (literal)
            "obj7 = Oj.strict_load(data)\n"                     # 9 silent
            "obj8 = Oj.object_load(data)\n"                     # 10 DESER003 high
            "obj9 = Oj.load(data, mode: :object)\n"             # 11 DESER003 high
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            self.assertEqual(by_key[("DESER003", 3)].severity, "high")
            self.assertIn("data", by_key[("DESER003", 3)].taint)
            self.assertIn("params", by_key[("DESER003", 3)].taint)
            self.assertEqual(by_key[("DESER003", 4)].severity, "medium")
            self.assertEqual(by_key[("DESER003", 5)].severity, "medium")
            self.assertEqual(by_key[("DESER003", 10)].severity, "high")
            self.assertEqual(by_key[("DESER003", 11)].severity, "high")
            for ln in (6, 7, 8, 9):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe Oj counterpart flagged")
        finally:
            os.unlink(path)

    def test_ruby_deser003_each_vulnerable_call(self):
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        deser_lines = {f["line"] for f in findings
                       if f["rule_id"] == "DESER003"}
        with open(os.path.join(FIX, "ruby_vuln.rb"), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# DESER003" in line
        }
        self.assertTrue(expected_lines.issubset(deser_lines),
                        f"DESER003 missing from fixture lines {sorted(expected_lines - deser_lines)}")
        self.assertGreaterEqual(len(deser_lines), 6,
                                "Ruby DESER003 checks should catch each risky form")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "DESER003"},
                         {"high", "medium"})

    def test_mass001_rails_mass_assignment(self):
        """MASS001 (issue #214): model construction/update with raw
        params fires; Strong Parameters and explicit-key hashes stay
        silent; a tainted variable derived from params fires unless
        its origin went through .permit(...)."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "@user = User.new(params[:user])\n"                  # 1 MASS001
            "@account.update(params[:account])\n"                # 2 MASS001
            "User.create(params[:user])\n"                       # 3 MASS001
            "user.assign_attributes(params[:user])\n"            # 4 MASS001
            "attrs = params[:user]\n"                            # 5
            "User.new(attrs)\n"                                  # 6 MASS001
            "@user.update_attributes(params[:user])\n"           # 7 MASS001
            "User.create!(params[:user])\n"                      # 8 MASS001
            "User.new(params.require(:user))\n"                  # 9 MASS001
            "user_params = params.require(:user).permit(:name, :email)\n"
            # 10
            "@user2 = User.new(user_params)\n"                   # 11 silent
            "@account2.update(params[:account].permit(:name))\n"  # 12 silent
            "User.new(name: params[:name])\n"                    # 13 silent
            "User.new(name: \"x\")\n"                             # 14 silent
            "clean = {name: \"x\"}\n"                             # 15
            "User.new(clean)\n"                                  # 16 silent
            "up = params.require(:u).permit(:a)\n"               # 17
            "copy = up\n"                                        # 18
            "User.new(copy)\n"                                   # 19 silent
            "raw = params[:user]\n"                              # 20
            "User.new(raw)\n"                                    # 21 MASS001
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (1, 2, 3, 4, 6, 7, 8, 9, 21):
                self.assertIn(("MASS001", ln), by_key,
                              f"MASS001 line {ln} missing")
                self.assertEqual(by_key[("MASS001", ln)].severity, "high")
            self.assertIn("params", by_key[("MASS001", 1)].taint)
            self.assertIn("attrs", by_key[("MASS001", 6)].taint)
            for ln in (11, 12, 13, 14, 16, 19):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 11], [])
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 19], [])
        finally:
            os.unlink(path)

    def test_mass001_python_mass_assignment(self):
        """MASS001 (issue #364): Django/Flask model construction/update
        with raw request data fires; explicit-field construction,
        validated forms and literal mappings stay silent; a tainted
        variable derived from request data fires; a sink named only
        in a comment or a string stays silent; a spread on a
        continuation line still counts."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "user = User(**request.form.to_dict())\n"         # 1 MASS001
            "profile.update(request.json)\n"                   # 2 MASS001
            "account = Account.objects.create(**request.POST)\n"  # 3 MASS001
            "data = request.data\n"                            # 4
            "member = Member(**data)\n"                        # 5 MASS001
            "user = User(name=request.form[\"name\"], "
            "email=request.form[\"email\"])\n"                  # 6 silent
            "form = UserForm(request.POST)\n"                  # 7
            "if form.is_valid():\n"                            # 8
            "    form.save()\n"                                # 9 silent
            "clean = {\"name\": \"x\"}\n"                       # 10
            "User(**clean)\n"                                  # 11 silent
            "User(**{\"name\": request.form[\"name\"]})\n"       # 12 silent
            "profile.update({\"name\": request.json[\"name\"]})\n"  # 13 silent
            "user = User(**request.GET)\n"                     # 14 MASS001
            "profile.update(**request.data)\n"                 # 15 MASS001
            "# user = User(**request.form)\n"                  # 16 silent
            "s = \"User(**request.form)\"\n"                   # 17 silent
            "user = User(\n"                                   # 18 MASS001
            "    **request.form)\n"                            # 19
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (1, 2, 3, 5, 14, 15, 18):
                self.assertIn(("MASS001", ln), by_key,
                              f"MASS001 line {ln} missing")
                self.assertEqual(by_key[("MASS001", ln)].severity, "high")
            self.assertIn("request.form", by_key[("MASS001", 1)].taint)
            self.assertIn("data", by_key[("MASS001", 5)].taint)
            for ln in (6, 9, 11, 12, 13, 16, 17):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 6], [])
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 16], [])
        finally:
            os.unlink(path)

    def test_mass001_go_mass_assignment(self):
        """MASS001 (issue #714): gin ShouldBindJSON / Bind / ShouldBind
        and json.NewDecoder(...).Decode / json.Unmarshal of the request
        body into a DB model fire; binding into a dedicated DTO/request
        struct (by variable or declared-type name) stays silent, as do
        a non-pointer target, a decoder fed a non-body source, Unmarshal
        of bytes that are not request-body bytes, and a sink named only
        in a comment or a string; a bind split across lines still
        counts."""
        code = (
            "package main\n"
            "import \"encoding/json\"\n"
            "import \"io\"\n"
            "import \"net/http\"\n"
            "var gormDB *gorm.DB\n"
            "func h(c *gin.Context, r *http.Request) {\n"
            "\tvar user User\n"
            "\tif err := c.ShouldBindJSON(&user); err != nil {\n"  # 8 MASS001
            "\t\treturn\n"
            "\t}\n"
            "\tgormDB.Create(&user)\n"
            "\tvar account Account\n"
            "\tc.Bind(&account)\n"                                  # 13 MASS001
            "\tvar profile Profile\n"
            "\tc.ShouldBind(&profile)\n"                            # 15 MASS001
            "\tvar u2 User\n"
            "\tif err := json.NewDecoder(r.Body).Decode(&u2); "     # 17 MASS001
            "err != nil {\n"
            "\t\treturn\n"
            "\t}\n"
            "\tdec := json.NewDecoder(r.Body)\n"
            "\tvar u3 User\n"
            "\tdec.Decode(&u3)\n"                                   # 22 MASS001
            "\tbody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))\n"
            "\tvar u4 User\n"
            "\tjson.Unmarshal(body, &u4)\n"                         # 25 MASS001
            "\tdata := r.Body\n"
            "\tvar u5 User\n"
            "\tjson.Unmarshal(data, &u5)\n"                         # 28 MASS001
            "\tvar req CreateUserRequest\n"
            "\tc.ShouldBindJSON(&req)\n"                            # 30 silent
            "\tvar input CreateUserInput\n"
            "\tjson.NewDecoder(r.Body).Decode(&input)\n"            # 32 silent
            "\tvar d UserDTO\n"
            "\tc.Bind(&d)\n"                                        # 34 silent
            "\tc.ShouldBindJSON(user)\n"                            # 35 silent
            "\tf, _ := os.Open(\"config.json\")\n"
            "\tvar u6 User\n"
            "\tjson.NewDecoder(f).Decode(&u6)\n"                    # 38 silent
            "\tconfigBytes := []byte(\"{}\")\n"
            "\tvar u7 User\n"
            "\tjson.Unmarshal(configBytes, &u7)\n"                  # 41 silent
            "\t// c.ShouldBindJSON(&user)\n"                        # 42 silent
            "\ts := \"c.ShouldBindJSON(&user)\"\n"                   # 43 silent
            "\tvar u8 User\n"
            "\tc.ShouldBindJSON(\n"                                 # 45 MASS001
            "\t\t&u8,\n"
            "\t)\n"
            "}\n"
        )
        findings = self._scan_source(code, ".go")
        by_key = {(f["rule_id"], f["line"]): f for f in findings}
        for ln in (8, 13, 15, 17, 22, 25, 28, 45):
            self.assertIn(("MASS001", ln), by_key,
                          f"MASS001 line {ln} missing")
            self.assertEqual(by_key[("MASS001", ln)]["severity"], "high")
        self.assertIn("request body",
                      by_key[("MASS001", 8)]["taint_flow"])
        for ln in (30, 32, 34, 35, 38, 41, 42, 43):
            self.assertNotIn(ln, {f["line"] for f in findings},
                             f"line {ln}: safe counterpart flagged")
        self.assertEqual(
            [f["rule_id"] for f in findings if f["line"] == 30], [])
        self.assertEqual(
            [f["rule_id"] for f in findings if f["line"] == 42], [])

    def test_go_mass001_fixture_lines(self):
        """Issue #714: every MASS001-marked line in go_vuln.go fires
        MASS001 (high), and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "go_vuln.go"))
        mass_lines = {f["line"] for f in findings
                      if f["rule_id"] == "MASS001"}
        with open(os.path.join(FIX, "go_vuln.go"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// MASS001" in line
        }
        self.assertEqual(
            mass_lines, expected_lines,
            "MASS001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - mass_lines)}, "
            f"extra {sorted(mass_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "MASS001"}, {"high"})

    def test_mass001_rust_mass_assignment(self):
        """MASS001 (issue #915): axum Json<Model> / actix
        web::Json<Model> bindings and serde_json::from_str of the
        body into a model fire when the bound value is persisted;
        a CreateUserRequest DTO mapped field-by-field, a
        deny_unknown_fields model, a read-only binding, a
        config-file parse, and a binding named only in a comment
        or a string stay silent."""
        code = (
            "async fn create(Json(user): Json<User>) { db.insert(user).await; }\n"  # 1 MASS001
            "async fn create_dto(Json(req): Json<CreateUserRequest>) {\n"           # 2 silent
            "    let user = User { name: req.name, is_admin: false };\n"
            "    db.insert(user).await;\n"
            "}\n"
            "async fn update(payload: web::Json<Account>) {\n"                      # 6 MASS001
            "    repo.save(&payload.0).await;\n"
            "}\n"
            "async fn read_only(Json(user): Json<User>) {\n"                        # 9 silent
            "    println!(\"{}\", user.name);\n"
            "}\n"
            "#[serde(deny_unknown_fields)]\n"
            "struct Profile { name: String, is_admin: bool }\n"
            "async fn create_profile(Json(profile): Json<Profile>) {\n"             # 14 silent
            "    db.insert(profile).await;\n"
            "}\n"
            "async fn from_body(body: String) {\n"
            "    let account: Account = serde_json::from_str(&body).unwrap();\n"    # 18 MASS001
            "    db.update(account).await;\n"
            "}\n"
            "async fn from_config() {\n"
            "    let cfg: Config = serde_json::from_str(include_str!(\"config.json\")).unwrap();\n"  # 22 silent
            "    db.insert(cfg).await;\n"
            "}\n"
            "// async fn commented(Json(user): Json<User>) { db.insert(user).await; }\n"  # 25 silent
            "async fn alias(Json(user): Json<models::User>) {\n"                    # 26 MASS001
            "    let u = user.clone();\n"
            "    diesel::insert_into(users::table).values(&u).execute(conn);\n"
            "}\n"
            "async fn multiline(\n"
            "    Json(mut member): Json<Member>,\n"                                 # 31 MASS001
            ") {\n"
            "    member.save(&db).await;\n"
            "}\n"
        )
        findings = self._scan_source(code, ".rs")
        by_key = {(f["rule_id"], f["line"]): f for f in findings}
        for ln in (1, 6, 18, 26, 31):
            self.assertIn(("MASS001", ln), by_key,
                          f"MASS001 line {ln} missing")
            self.assertEqual(by_key[("MASS001", ln)]["severity"], "high")
        self.assertIn("request body",
                      by_key[("MASS001", 1)]["taint_flow"])
        for ln in (2, 9, 14, 22, 25):
            self.assertNotIn(("MASS001", ln), by_key,
                             f"line {ln}: safe counterpart flagged")

    def test_rs_mass001_fixture_lines(self):
        """Issue #915: every MASS001-marked line in rs_vuln.rs fires
        MASS001 (high), and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        mass_lines = {f["line"] for f in findings
                      if f["rule_id"] == "MASS001"}
        with open(os.path.join(FIX, "rs_vuln.rs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// MASS001" in line
            and not line.lstrip().startswith("// MASS001 (")
        }
        self.assertEqual(
            mass_lines, expected_lines,
            "MASS001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - mass_lines)}, "
            f"extra {sorted(mass_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "MASS001"}, {"high"})

    def test_eval007_ruby_require_load(self):
        """EVAL007 (issue #367): Ruby require / require_relative / load
        with a user-controlled path fires; literal paths, constant
        interpolation and a literal variable stay silent, as do a sink
        named inside a string or a comment."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "plugin = params[:plugin]\n"                        # 1
            "require plugin\n"                                  # 2 EVAL007
            "require params[:plugin]\n"                          # 3 EVAL007
            "load \"lib/#{params[:file]}.rb\"\n"               # 4 EVAL007
            "require_relative \"plugins/#{params[:name]}\"\n"  # 5 EVAL007
            "require(\"plugins/#{params[:mod]}\")\n"           # 6 EVAL007
            "Kernel.require params[:plugin]\n"                   # 7 EVAL007
            "require \"json\"\n"                               # 8 silent
            "load \"lib/tasks.rake\"\n"                        # 9 silent
            "require_relative \"lib/helper\"\n"                # 10 silent
            "PLUGIN = \"json\"\n"                              # 11
            "require \"plugins/#{PLUGIN}.rb\"\n"               # 12 silent
            "clean = \"json\"\n"                               # 13
            "require clean\n"                                   # 14 silent
            "s = \"require plugin\"\n"                         # 15 silent
            "# require plugin\n"                                # 16 silent
            "require 'json'\n"                                  # 17 silent
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (2, 3, 4, 5, 6, 7):
                self.assertIn(("EVAL007", ln), by_key,
                              f"EVAL007 line {ln} missing")
                self.assertEqual(by_key[("EVAL007", ln)].severity, "critical")
            self.assertIn("plugin", by_key[("EVAL007", 2)].taint)
            self.assertIn("params", by_key[("EVAL007", 4)].taint)
            for ln in (8, 9, 10, 12, 14, 15, 16, 17):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 8], [])
        finally:
            os.unlink(path)

    def test_issue903_sqli_scalar_cast(self):
        """Issue #903: a value that passes through a scalar cast is
        inert for SQLI001-SQLI004 — a numeric cast cannot carry SQL
        syntax — so the cast shapes stay silent while the same code
        without the cast still fires high, including a cast value
        mixed with raw input and an inline cast of a source."""
        sys.path.insert(0, ROOT)
        import loophalt

        def sqli(source, suffix):
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(source)
                path = tmp.name
            try:
                return {f.rule_id for f in loophalt.scan_file(path)
                        if f.rule_id.startswith("SQLI")}
            finally:
                os.unlink(path)

        cases = [
            # (suffix, cast source, raw source, rule)
            (".php",
             "<?php\n$id = (int)$_GET['id'];\n"
             "mysqli_query($conn, \"SELECT * FROM users WHERE id = $id\");\n",
             "<?php\n$id = $_GET['id'];\n"
             "mysqli_query($conn, \"SELECT * FROM users WHERE id = $id\");\n",
             "SQLI004"),
            (".py",
             "n = int(request.args.get('n'))\n"
             "cur.execute(\"SELECT * FROM t WHERE id = \" + str(n))\n",
             "n = request.args.get('n')\n"
             "cur.execute(\"SELECT * FROM t WHERE id = \" + str(n))\n",
             "SQLI002"),
            (".go",
             "package main\n\nimport \"strconv\"\n\n"
             "func f(r *http.Request, db *sql.DB) {\n"
             "\tid, _ := strconv.Atoi(r.URL.Query().Get(\"id\"))\n"
             "\tdb.Query(\"SELECT * FROM t WHERE id = \" + strconv.Itoa(id))\n"
             "}\n",
             "package main\n\n"
             "func f(r *http.Request, db *sql.DB) {\n"
             "\tid := r.URL.Query().Get(\"id\")\n"
             "\tdb.Query(\"SELECT * FROM t WHERE id = \" + id)\n"
             "}\n",
             "SQLI003"),
            (".js",
             "const id = Number(req.query.n);\n"
             "db.query(\"SELECT * FROM t WHERE id = \" + id);\n",
             "const id = req.query.n;\n"
             "db.query(\"SELECT * FROM t WHERE id = \" + id);\n",
             "SQLI001"),
        ]
        for suffix, cast, raw, rule in cases:
            self.assertEqual(
                sqli(cast, suffix), set(),
                f"{suffix}: scalar-cast SQL must stay silent")
            self.assertEqual(
                sqli(raw, suffix), {rule},
                f"{suffix}: same code without the cast must fire {rule}")
        # A cast value mixed with raw input still fires.
        self.assertEqual(
            sqli("const id = Number(req.query.n);\n"
                 "db.query(\"SELECT * FROM t WHERE id = \" + id "
                 "+ req.query.name);\n", ".js"),
            {"SQLI001"},
            "cast value mixed with raw input must still fire")
        # An inline cast of a source stays silent too.
        self.assertEqual(
            sqli("db.query(\"SELECT * FROM t WHERE id = \" "
                 "+ Number(req.query.n));\n", ".js"),
            set(),
            "inline Number() cast must stay silent")

    def test_disp001_ruby_dynamic_dispatch(self):
        """DISP001 (issue #215): send / public_send / __send__ with a
        tainted method name and .constantize on a tainted class name
        fire; literal names, allowlisted names, string-literal
        mentions and comments stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "obj.send(params[:method])\n"                        # 1 DISP001
            "user.public_send(params[:action])\n"                # 2 DISP001
            "target.__send__(params[:op])\n"                     # 3 DISP001
            "klass = params[:klass].constantize\n"              # 4 DISP001
            "record = klass.new\n"                               # 5 silent
            "method_name = params[:method]\n"                    # 6
            "obj.send(method_name)\n"                            # 7 DISP001
            "obj.send(\"del_\" + params[:suffix])\n"             # 8 DISP001
            "obj.send(\"run_#{params[:suffix]}\")\n"             # 9 DISP001
            "obj.send(:name)\n"                                 # 10 silent
            "user.public_send(\"name\")\n"                        # 11 silent
            "allowed = %w[show index]\n"                        # 12
            "m = params[:method]\n"                              # 13
            "if allowed.include?(m)\n"                           # 14
            "  obj.send(m)\n"                                   # 15 silent
            "end\n"                                              # 16
            "obj.send(m) if allowed.include?(m)\n"              # 17 silent
            "s = \"obj.send(params[:method])\"\n"                # 18 silent
            "# obj.send(params[:method])\n"                      # 19 silent
            "name = \"User\"\n"                                  # 20
            "name.constantize\n"                                # 21 silent
            "send = params[:x]\n"                               # 22 silent
            "obj.send(:\"del_#{params[:suffix]}\")\n"            # 23 DISP001
            "obj.send params[:method]\n"                         # 24 DISP001
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (1, 2, 3, 4, 7, 8, 9, 23, 24):
                self.assertIn(("DISP001", ln), by_key,
                              f"DISP001 line {ln} missing")
                self.assertEqual(by_key[("DISP001", ln)].severity, "high")
            self.assertIn("params", by_key[("DISP001", 1)].taint)
            self.assertIn("method_name", by_key[("DISP001", 7)].taint)
            self.assertEqual(by_key[("DISP001", 4)].taint,
                             "params -> constantize()")
            for ln in (5, 10, 11, 15, 17, 18, 19, 21, 22):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # only DISP001 flags on the constantize line, not MASS001
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 4],
                ["DISP001"])
        finally:
            os.unlink(path)

    def test_disp001_php_dynamic_dispatch(self):
        """DISP001 (issue #360): call_user_func / call_user_func_array
        with a tainted callable, variable method calls and variable
        variables on tainted input fire; literal callables, fixed
        method names, literal-assigned names, method calls, string
        mentions and comments stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "$fn = $_GET['fn'];\n"                             # 1
            "call_user_func($fn, $_GET['x']);\n"               # 2 DISP001
            "call_user_func($_GET['fn'], $_GET['x']);\n"       # 3 DISP001
            "call_user_func_array($fn, [$_GET['x']]);\n"       # 4 DISP001
            "$method = $_GET['method'];\n"                     # 5
            "$svc->$method();\n"                               # 6 DISP001
            "$svc->{$method}();\n"                             # 7 DISP001
            "$varname = $_GET['name'];\n"                      # 8
            "$$varname = 'x';\n"                               # 9 DISP001
            "${$varname} = 'y';\n"                             # 10 DISP001
            "$x = $$varname;\n"                                # 11 DISP001
            "call_user_func('del_' . $_GET['suffix'], $x);\n"  # 12 DISP001
            "call_user_func([$svc, $method], $x);\n"           # 13 DISP001
            "call_user_func('strtolower', $name);\n"           # 14 silent
            "$handler = 'strtolower';\n"                       # 15
            "call_user_func($handler, $name);\n"               # 16 silent
            "$svc->save();\n"                                  # 17 silent
            "$safe = 'name';\n"                                # 18
            "$$safe = 'x';\n"                                  # 19 silent
            "// call_user_func($fn, $_GET['x']);\n"            # 20 silent
            "$s = \"call_user_func($fn)\";\n"                  # 21 silent
            "$obj->call_user_func($fn);\n"                     # 22 silent
            "$clean = 'strtolower';\n"                         # 23
            "call_user_func($clean, $name);\n"                 # 24 silent
            "$method2 = 'save';\n"                             # 25
            "$svc->$method2();\n"                              # 26 silent
        )
        with tempfile.NamedTemporaryFile(
                suffix=".php", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (2, 3, 4, 6, 7, 9, 10, 11, 12, 13):
                self.assertIn(("DISP001", ln), by_key,
                              f"DISP001 line {ln} missing")
                self.assertEqual(by_key[("DISP001", ln)].severity, "high")
            self.assertIn("$fn", by_key[("DISP001", 2)].taint)
            self.assertIn("$method", by_key[("DISP001", 6)].taint)
            self.assertIn("$varname", by_key[("DISP001", 9)].taint)
            for ln in (14, 16, 17, 19, 20, 21, 22, 24, 26):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # only DISP001 flags on the variable-variable line
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 9],
                ["DISP001"])
        finally:
            os.unlink(path)

    def test_disp001_python_dynamic_dispatch(self):
        """DISP001 (issue #359): getattr / setattr with a tainted
        attribute name fire, as do __getattribute__ / __setattr__ and
        operator.attrgetter; literal names, names built only from
        constants, method-call spellings, string mentions and comments
        stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "method = request.args.get(\"method\")\n"               # 1
            "result = getattr(obj, method)()\n"                    # 2 DISP001
            "setattr(obj, request.args.get(\"attr\"), value)\n"     # 3 DISP001
            "name = getattr(user, \"display_name\")\n"              # 4 silent
            "method2 = getattr(handler, \"list_items\")\n"          # 5 silent
            "getattr(obj, \"run_\" + method)\n"                     # 6 DISP001
            "getattr(obj, f\"do_{method}\")\n"                       # 7 DISP001
            "getattr(obj, \"do_%s\" % method)\n"                    # 8 DISP001
            "getattr(obj, \"do_{}\".format(method))\n"              # 9 DISP001
            "attr = f\"do_{method}\"\n"                              # 10
            "getattr(obj, attr)\n"                                 # 11 DISP001
            "obj.__getattribute__(method)\n"                       # 12 DISP001
            "obj.__setattr__(method, 1)\n"                         # 13 DISP001
            "import operator\n"                                   # 14
            "get = operator.attrgetter(method)\n"                  # 15 DISP001
            "get2 = operator.attrgetter(\"name\")\n"                # 16 silent
            "getattr(obj, \"a\" + \"b\")\n"                           # 17 silent
            "# getattr(obj, method)\n"                             # 18 silent
            "s = \"getattr(obj, method)\"\n"                        # 19 silent
            "x = \"static\"\n"                                      # 20
            "getattr(obj, \"pre_\" + x)\n"                          # 21 silent
            "getattr(obj, f\"pre_{x}\")\n"                           # 22 silent
            "getattr(obj, \"method\")\n"                            # 23 silent
            "obj.getattr(method)\n"                                # 24 silent
            "f = getattr\n"                                       # 25 silent
            "getattr(obj)\n"                                       # 26 silent
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (2, 3, 6, 7, 8, 9, 11, 12, 13, 15):
                self.assertIn(("DISP001", ln), by_key,
                              f"DISP001 line {ln} missing")
                self.assertEqual(by_key[("DISP001", ln)].severity, "high")
            self.assertIn("method", by_key[("DISP001", 2)].taint)
            self.assertIn("method", by_key[("DISP001", 11)].taint)
            for ln in (4, 5, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # only DISP001 flags on the getattr line, not EVAL001
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 2],
                ["DISP001"])
        finally:
            os.unlink(path)

    def test_disp001_go_dynamic_dispatch(self):
        """DISP001 (issue #716): reflect MethodByName with a tainted
        method name fires — tainted variable, direct source,
        concatenation, Sprintf build, multi-line call; literal names,
        allowlisted names (map exit guard, enclosing positive guard,
        switch with exiting default, literal switch case, comma-ok
        lookup into a literal-valued map), string mentions and
        comments stay silent. A sink inside the rejection branch, a
        guard after the sink, and a reassignment after the guard
        still fire. Allowlist bypasses also fire: a comma-ok guard
        weakened by `||`, an exit guard nested in another conditional
        (it may never run), a literal case reached by fallthrough, a
        reassignment on the sink's own line, an allowlist built from
        request input, and a lookup into a same-named map from an
        unrelated scope."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "package p\n"                                        # 1
            "import \"reflect\"\n"                               # 2
            "var allowed = map[string]bool{\"Save\": true}\n"    # 3
            "var methods = map[string]string{\"save\": \"Save\"}\n"  # 4
            "func h(r *http.Request) {\n"                        # 5
            "action := r.FormValue(\"action\")\n"                # 6
            "v := reflect.ValueOf(svc{})\n"                      # 7
            "v.MethodByName(action).Call(nil)\n"                 # 8 DISP001
            "v.MethodByName(\"Save\").Call(nil)\n"               # 9 silent
            "v.MethodByName(r.FormValue(\"op\")).Call(nil)\n"    # 10 DISP001
            "v.MethodByName(\"Do\" + action).Call(nil)\n"        # 11 DISP001
            "name := fmt.Sprintf(\"Run%s\", action)\n"           # 12
            "v.MethodByName(name).Call(nil)\n"                   # 13 DISP001
            "v.MethodByName(\n"                                  # 14 DISP001
            "action).Call(nil)\n"                                # 15
            "if !allowed[action] {\n"                            # 16
            "return\n"                                           # 17
            "}\n"                                                # 18
            "v.MethodByName(action).Call(nil)\n"                 # 19 silent
            "action = r.FormValue(\"b\")\n"                      # 20
            "v.MethodByName(action).Call(nil)\n"                 # 21 DISP001
            "if allowed[action] {\n"                             # 22
            "v.MethodByName(action).Call(nil)\n"                 # 23 silent
            "}\n"                                                # 24
            "switch action {\n"                                  # 25
            "case \"Save\":\n"                                   # 26
            "v.MethodByName(action).Call(nil)\n"                 # 27 silent
            "default:\n"                                         # 28
            "v.MethodByName(action).Call(nil)\n"                 # 29 DISP001
            "}\n"                                                # 30
            "if !allowed[action] {\n"                            # 31
            "v.MethodByName(action).Call(nil)\n"                 # 32 DISP001
            "return\n"                                           # 33
            "}\n"                                                # 34
            "mname, ok := methods[action]\n"                     # 35
            "if !ok {\n"                                         # 36
            "return\n"                                           # 37
            "}\n"                                                # 38
            "v.MethodByName(mname).Call(nil)\n"                  # 39 silent
            "// v.MethodByName(action).Call(nil)\n"              # 40 silent
            "s := \"v.MethodByName(action)\"\n"                  # 41 silent
            "_ = s\n"                                            # 42
            "}\n"                                                # 43
            "func h2(r *http.Request, methods2 map[string]string) {\n"  # 44
            "action := r.FormValue(\"action\")\n"                # 45
            "v := reflect.ValueOf(svc{})\n"                      # 46
            "if _, ok := allowed[action]; ok || bypass {\n"      # 47
            "v.MethodByName(action).Call(nil)\n"                 # 48 DISP001
            "}\n"                                                # 49
            "if validate { if !allowed[action] { return } }\n"   # 50
            "v.MethodByName(action).Call(nil)\n"                 # 51 DISP001
            "switch action {\n"                                  # 52
            "default:\n"                                         # 53
            "fallthrough\n"                                      # 54
            "case \"Save\":\n"                                   # 55
            "v.MethodByName(action).Call(nil)\n"                 # 56 DISP001
            "}\n"                                                # 57
            "if !allowed[action] { return }\n"                   # 58
            "action = r.FormValue(\"other\"); v.MethodByName(action).Call(nil)\n"  # 59 DISP001
            "built := map[string]bool{}\n"                       # 60
            "built[r.FormValue(\"k\")] = true\n"                  # 61
            "if _, ok := built[action]; ok {\n"                  # 62
            "v.MethodByName(action).Call(nil)\n"                 # 63 DISP001
            "}\n"                                                # 64
            "name2 := methods2[action]\n"                        # 65
            "v.MethodByName(name2).Call(nil)\n"                  # 66 DISP001
            "}\n"                                                # 67
            "func other() { methods2 := map[string]string{\"save\": \"Save\"}; _ = methods2 }\n"  # 68
        )
        with tempfile.NamedTemporaryFile(
                suffix=".go", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (8, 10, 11, 13, 14, 21, 29, 32, 48, 51, 56,
                       59, 63, 66):
                self.assertIn(("DISP001", ln), by_key,
                              f"DISP001 line {ln} missing")
                self.assertEqual(by_key[("DISP001", ln)].severity, "high")
            self.assertIn("action", by_key[("DISP001", 8)].taint)
            self.assertIn("FormValue", by_key[("DISP001", 10)].taint)
            for ln in (9, 19, 23, 27, 39, 40, 41):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # Crafted guard-heavy input must not stall the scan:
            # thousands of unclosed guard lines above a tainted sink
            # used to cost quadratic time in the allowlist checks.
            import time as _time
            crafted = (
                "package p\n"
                "func h(r *http.Request) {\n"
                "action := r.FormValue(\"a\")\n"
                "v := reflect.ValueOf(svc{})\n"
                + "if !a[action] {\n" * 4000
                + "v.MethodByName(action).Call(nil)\n"
                "}\n"
            )
            with tempfile.NamedTemporaryFile(
                    suffix=".go", mode="w", delete=False) as tmp2:
                tmp2.write(crafted)
                path2 = tmp2.name
            try:
                t0 = _time.time()
                findings2 = loophalt.scan_file(path2)
                self.assertLess(_time.time() - t0, 10,
                                "crafted Go file stalled the scan")
                self.assertTrue(any(f.rule_id == "DISP001"
                                    for f in findings2))
            finally:
                os.unlink(path2)
            # only DISP001 flags on the tainted dispatch line
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 8],
                ["DISP001"])
        finally:
            os.unlink(path)

    def test_disp001_csharp_dynamic_dispatch(self):
        """DISP001 (issue #846): Type.GetMethod with a tainted method
        name fires — tainted variable, direct source, concatenation,
        interpolation and a multi-line call — as do GetProperty /
        GetField with a tainted name used for a set; literal names,
        fixed concatenations, allowlisted names (enclosing positive
        guard, exit guard, literal switch case, equality guard),
        a GetProperty/GetField read and string/comment mentions stay
        silent. A sink inside the rejection branch, a guard after the
        sink, a reassignment after the guard, an allowlist built from
        request input, and `||` / `&&`-weakened guards still fire."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "using System;\n"                                              # 1
            "public class Dispatch {\n"                                     # 2
            "    public object Run(HttpRequest Request, object target, object value) {\n"  # 3
            "        var allowed = new[] { \"Save\", \"Load\" };\n"          # 4
            "        var built = new[] { Request.Query[\"x\"] };\n"          # 5
            "        var methodName = Request.Query[\"method\"];\n"          # 6
            "        var m = target.GetType().GetMethod(methodName);\n"      # 7 DISP001
            "        return m.Invoke(target, null);\n"                       # 8
            "        var direct = target.GetType().GetMethod(Request.Query[\"method\"]);\n"  # 9 DISP001
            "        var concat = target.GetType().GetMethod(\"Do\" + methodName);\n"  # 10 DISP001
            "        var interp = target.GetType().GetMethod($\"Run_{methodName}\");\n"  # 11 DISP001
            "        var lit = target.GetType().GetMethod(\"Save\");\n"      # 12 silent
            "        var fixedLit = target.GetType().GetMethod(\"Do\" + \"Save\");\n"  # 13 silent
            "        var multi = target.GetType().GetMethod(\n"             # 14 DISP001
            "            methodName);\n"                                     # 15
            "        if (allowed.Contains(methodName)) {\n"                  # 16
            "            var g1 = target.GetType().GetMethod(methodName);\n" # 17 silent
            "        }\n"                                                    # 18
            "        if (built.Contains(methodName)) {\n"                    # 19
            "            var g2 = target.GetType().GetMethod(methodName);\n" # 20 DISP001
            "        }\n"                                                    # 21
            "        var op = Request.Query[\"op\"];\n"                      # 22
            "        if (!allowed.Contains(op)) return null;\n"              # 23
            "        var g3 = target.GetType().GetMethod(op);\n"             # 24 silent
            "        var action = Request.Query[\"action\"];\n"              # 25
            "        switch (action) {\n"                                    # 26
            "            case \"Save\":\n"                                   # 27
            "                var g4 = target.GetType().GetMethod(action);\n" # 28 silent
            "                break;\n"                                      # 29
            "            default:\n"                                        # 30
            "                var g5 = target.GetType().GetMethod(action);\n" # 31 DISP001
            "                break;\n"                                      # 32
            "        }\n"                                                    # 33
            "        var propName = Request.Query[\"prop\"];\n"              # 34
            "        target.GetType().GetProperty(propName).SetValue(target, value);\n"  # 35 DISP001
            "        var prop2 = target.GetType().GetProperty(propName);\n"  # 36 silent (read)
            "        var cur = prop2.GetValue(target);\n"                    # 37
            "        var fieldName = Request.Query[\"field\"];\n"            # 38
            "        var field = target.GetType().GetField(fieldName);\n"    # 39 DISP001
            "        field.SetValue(target, value);\n"                       # 40
            "        var litProp = target.GetType().GetProperty(\"Name\");\n" # 41 silent
            "        var s = \"target.GetType().GetMethod(methodName)\";\n"   # 42 silent
            "        // target.GetType().GetMethod(methodName);\n"           # 43 silent
            "        var other = Request.Query[\"other\"];\n"                # 44
            "        if (allowed.Contains(other)) {\n"                       # 45
            "            other = Request.Query[\"evil\"];\n"                 # 46
            "            var g6 = target.GetType().GetMethod(other);\n"      # 47 DISP001
            "        }\n"                                                    # 48
            "        var choice = Request.Query[\"choice\"];\n"              # 49
            "        if (choice == \"Save\" || choice == \"Load\") {\n"       # 50
            "            var g7 = target.GetType().GetMethod(choice);\n"     # 51 DISP001
            "        }\n"                                                    # 52
            "        var cmd = Request.Query[\"cmd\"];\n"                    # 53
            "        if (!allowed.Contains(cmd) && !allowed.Contains(cmd)) {\n"  # 54
            "            return null;\n"                                     # 55
            "        }\n"                                                    # 56
            "        var g8 = target.GetType().GetMethod(cmd);\n"            # 57 DISP001
            "        if (methodName == \"Save\") {\n"                        # 58
            "            var g9 = target.GetType().GetMethod(methodName);\n" # 59 silent
            "        }\n"                                                    # 60
            "        return null;\n"                                        # 61
            "    }\n"                                                        # 62
            "}\n"                                                            # 63
        )
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (7, 9, 10, 11, 14, 20, 31, 35, 39, 47, 51, 57):
                self.assertIn(("DISP001", ln), by_key,
                              f"DISP001 line {ln} missing")
                self.assertEqual(by_key[("DISP001", ln)].severity, "high")
            self.assertIn("methodName", by_key[("DISP001", 7)].taint)
            self.assertIn("Request.Query",
                          by_key[("DISP001", 9)].taint)
            self.assertIn("propName", by_key[("DISP001", 35)].taint)
            self.assertIn("fieldName", by_key[("DISP001", 39)].taint)
            for ln in (12, 13, 15, 17, 24, 28, 36, 40, 41, 42, 43, 59):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # only DISP001 flags on the tainted dispatch line
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 7],
                ["DISP001"])
        finally:
            os.unlink(path)

    def test_assert001_php(self):
        """ASSERT001 (issue #363): PHP assert() guarding auth / request
        data fires; a real if/throw check, internal-invariant asserts,
        assert_options(), and assert-shaped text in strings or comments
        stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "assert($user->isAdmin());\n"                       # 1 ASSERT001
            "assert($_GET['token'] === $expected);\n"          # 2 ASSERT001
            "$token = $_GET['token'];\n"                        # 3
            "assert($token === $expected);\n"                   # 4 ASSERT001
            "assert($_POST['password'] === $stored);\n"         # 5 ASSERT001
            "if (!$user->isAdmin()) {\n"                        # 6 silent
            "    throw new ForbiddenException();\n"             # 7 silent
            "}\n"                                               # 8 silent
            "assert($count > 0);\n"                             # 9 silent
            "assert(is_string($name));\n"                       # 10 silent
            "// assert($user->isAdmin());\n"                    # 11 silent
            "$s = \"assert($user->isAdmin())\";\n"             # 12 silent
            "assert_options(ASSERT_ACTIVE, 1);\n"              # 13 silent
        )
        with tempfile.NamedTemporaryFile(
                suffix=".php", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (1, 2, 4, 5):
                self.assertIn(("ASSERT001", ln), by_key,
                              f"ASSERT001 line {ln} missing")
                self.assertEqual(by_key[("ASSERT001", ln)].severity,
                                 "medium")
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 1],
                ["ASSERT001"])
            for ln in (9, 10, 11, 12, 13):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
        finally:
            os.unlink(path)

    def test_assert001_cs(self):
        """ASSERT001 (issue #851): C# Debug.Assert / Trace.Assert guarding
        user input, auth or permissions fires; a real if/throw check,
        internal-invariant asserts, and assert-shaped text in strings
        or comments stay silent."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "using System.Diagnostics;\n"                             # 1 silent
            "public void Transfer(Account a, decimal amount, string currentUser, string token)\n"  # 2 silent
            "{\n"                                                     # 3 silent
            "    Debug.Assert(a.Owner == currentUser);\n"           # 4 ASSERT001
            "    Debug.Assert(Request.Query[\"role\"] == \"admin\");\n"  # 5 ASSERT001
            "    Trace.Assert(User.Identity.IsAuthenticated);\n"     # 6 ASSERT001
            "    Debug.Assert(token == expected);\n"                 # 7 ASSERT001
            "    if (a.Owner != currentUser) throw new UnauthorizedAccessException();\n"  # 8 silent
            "    Debug.Assert(amount > 0);\n"                       # 9 silent
            "    Debug.Assert(a != null);\n"                        # 10 silent
            "    // Debug.Assert(User.Identity.IsAuthenticated);\n"  # 11 silent
            "    var s = \"Debug.Assert(User.Identity.IsAuthenticated)\";\n"  # 12 silent
            "    Debug.Assert(Request.Query[\"x\"] == \"y\");\n"        # 13 ASSERT001
            "}\n"                                                    # 14 silent
        )
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (4, 5, 6, 7, 13):
                self.assertIn(("ASSERT001", ln), by_key,
                              f"ASSERT001 line {ln} missing")
                self.assertEqual(by_key[("ASSERT001", ln)].severity,
                                 "medium")
            self.assertEqual(
                [f.rule_id for f in findings if f.line == 4],
                ["ASSERT001"])
            for ln in (8, 9, 10, 11, 12):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
        finally:
            os.unlink(path)

    def test_ruby_pctq_strings(self):
        """Ruby %Q{} interpolated strings (issue #202): %Q with any
        delimiter is tracked as a formatted variable exactly like the
        double-quoted form, %q stays silent, a %Q literal without
        interpolation stays silent, and a %Q assignment reassigned to
        a constant stays silent."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "q = %Q{SELECT * FROM users WHERE id = #{current_user.id}}\n"  # 1
            "User.where(q)\n"                                               # 2 SQLI005
            "q2 = %Q(SELECT * FROM users WHERE id = #{current_user.id})\n" # 3
            "User.where(q2)\n"                                              # 4 SQLI005
            "q3 = %Q[SELECT * FROM users WHERE id = #{current_user.id}]\n" # 5
            "User.where(q3)\n"                                              # 6 SQLI005
            "s = %q{SELECT * FROM users WHERE id = #{current_user.id}}\n"  # 7
            "User.where(s)\n"                                               # 8 silent (%q)
            "c = %Q{SELECT * FROM users WHERE id = 1}\n"                   # 9
            "User.where(c)\n"                                               # 10 silent (no interp)
            "r = %Q{SELECT * FROM users WHERE id = #{current_user.id}}\n"  # 11
            "r = \"active = 1\"\n"                                          # 12 reassigned clean
            "User.where(r)\n"                                               # 13 silent
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (2, 4, 6):
                self.assertIn(("SQLI005", ln), by_key,
                              f"SQLI005 line {ln} missing")
                self.assertEqual(by_key[("SQLI005", ln)].severity, "high")
            for ln in (8, 10, 13):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # the file-wide formatted set tracks %Q and drops %q / plain %Q
            self.assertEqual(
                loophole.find_formatted_vars(src.splitlines(), "rb"),
                {"q", "q2", "q3", "r"})
        finally:
            os.unlink(path)

    def test_ruby_pctq_bot_review(self):
        """Bot review on PR #250 (issue #202 follow-ups): a `;` inside
        a %Q literal (or a `;` delimiter) must not split the
        assignment, a %Q literal spanning lines is tracked, an even
        run of backslashes before `#{` is live interpolation, `||=`
        leaves formatted state alone, hash-literal values are bound
        parameters (even when tainted), `=>` and `==` are not
        assignments, and only statements before the sink call on its
        own line count."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "q = %Q{SELECT * FROM users; WHERE id = #{current_user.id}}\n"  # 1
            "User.where(q)\n"                                                # 2 SQLI005
            "q2 = %Q;SELECT * FROM users WHERE id = #{current_user.id};\n"  # 3
            "User.where(q2)\n"                                               # 4 SQLI005
            "q3 = %Q{\n"                                                     # 5
            "  SELECT * FROM users\n"                                        # 6
            "  WHERE id = #{current_user.id}\n"                              # 7
            "}\n"                                                             # 8
            "User.where(q3)\n"                                               # 9 SQLI005
            "s = \"safe\"\n"                                                 # 10
            "s ||= %Q{SELECT #{current_user.id}}\n"                         # 11
            "User.where(s)\n"                                                # 12 silent (||=)
            "t = %Q{SELECT #{current_user.id}}\n"                           # 13
            "t ||= \"safe\"\n"                                               # 14
            "User.where(t)\n"                                                # 15 SQLI005
            "conds = {name: %Q{#{current_user.id}}}\n"                      # 16
            "User.where(conds)\n"                                            # 17 silent (hash)
            "conds2 = {name: %Q{#{params[:id]}}}\n"                         # 18
            "User.where(conds2)\n"                                           # 19 silent (hash)
            "q4 = \"SELECT * FROM users\"\n"                                # 20
            "foo(q4 => %Q{#{current_user.id}})\n"                           # 21
            "User.where(q4)\n"                                               # 22 silent (=>)
            "r = \"active = 1\"\n"                                           # 23
            "if r == %Q{active = #{current_user.id}}\n"                     # 24
            "end\n"                                                          # 25
            "User.where(r)\n"                                                # 26 silent (==)
            "e = %Q{a \\#{current_user.id}}\n"                              # 27
            "User.where(e)\n"                                                # 28 silent (escaped)
            "f = %Q{a \\\\#{current_user.id}}\n"                            # 29
            "User.where(f)\n"                                                # 30 SQLI005
            "g = \"safe\"\n"                                                 # 31
            "User.where(g); g = %Q{#{current_user.id}}\n"                   # 32 silent
            "h = %Q{#{current_user.id}}\n"                                  # 33
            "User.where(h); h = \"safe\"\n"                                  # 34 SQLI005
            "k = %Q{#{current_user.id}}; User.where(k)\n"                   # 35 SQLI005
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (2, 4, 9, 15, 30, 34, 35):
                self.assertIn(("SQLI005", ln), by_key,
                              f"SQLI005 line {ln} missing")
                self.assertEqual(by_key[("SQLI005", ln)].severity, "high")
            for ln in (12, 17, 19, 22, 26, 28, 32):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # the file-wide formatted set tracks the multi-line and
            # `;`-delimited %Q forms (and the same-line assignment on
            # line 32, which as-of state at the sink excludes)
            self.assertEqual(
                loophole.find_formatted_vars(src.splitlines(), "rb"),
                {"q", "q2", "q3", "t", "f", "g", "h", "k"})
        finally:
            os.unlink(path)

    def test_ruby_pctq_bot_review2(self):
        """CodeRabbit round-2 review on PR #250 (issue #202): two
        identical where() calls on one line are deduped by call
        position, not argument text; assignment text inside a string
        literal never clears state; @/@$ sigils are distinct variables
        (and the taint replay's destructuring skip must not swallow
        the Ruby sigil pattern); `{...}[:key]` returns the value, not
        the hash; a hash assignment nested in an if does not exempt a
        tainted variable, while a top-level one does; and `||=`/`&&=`
        follow Ruby truthiness (nil/false lets `||=` assign, a truthy
        value lets `&&=` assign)."""
        sys.path.insert(0, ROOT)
        import loophole
        src = (
            "q = \"safe\"; User.where(q); q = %Q{SELECT #{current_user.id}}; User.where(q)\n"  # 1 SQLI005 (2nd call)
            "q2 = %Q{SELECT #{current_user.id}}\n"                     # 2
            "puts 'q2 = \"safe\"'\n"                                   # 3
            "User.where(q2)\n"                                         # 4 SQLI005
            "q3 = params[:sql]\n"                                     # 5
            "@q3 = {name: 1}\n"                                       # 6
            "User.where(q3)\n"                                         # 7 SQLI005
            "@q4 = %Q{SELECT #{current_user.id}}\n"                   # 8
            "User.where(@q4)\n"                                        # 9 SQLI005
            "@q5 = {name: %Q{#{current_user.id}}}\n"                  # 10
            "User.where(@q5)\n"                                        # 11 silent (hash)
            "q6 = {sql: params[:sql]}[:sql]\n"                        # 12
            "User.where(q6)\n"                                         # 13 SQLI005
            "q7 = params[:sql]\n"                                     # 14
            "if use_bound_conditions\n"                               # 15
            "  q7 = {name: \"safe\"}\n"                                   # 16
            "end\n"                                                    # 17
            "User.where(q7)\n"                                         # 18 SQLI005
            "q8 = params[:sql]\n"                                     # 19
            "q8 = {name: \"safe\"}\n"                                     # 20
            "User.where(q8)\n"                                         # 21 silent (hash)
            "q9 = nil\n"                                              # 22
            "q9 ||= %Q{SELECT #{current_user.id}}\n"                  # 23
            "User.where(q9)\n"                                         # 24 SQLI005
            "q10 = false\n"                                           # 25
            "q10 ||= %Q{SELECT #{current_user.id}}\n"                 # 26
            "User.where(q10)\n"                                        # 27 SQLI005
            "q11 = \"safe\"\n"                                            # 28
            "q11 &&= %Q{SELECT #{current_user.id}}\n"                 # 29
            "User.where(q11)\n"                                        # 30 SQLI005
            "q12 = nil\n"                                             # 31
            "q12 &&= %Q{SELECT #{current_user.id}}\n"                 # 32
            "User.where(q12)\n"                                        # 33 silent (&&= blocked)
            "q13 = %Q{SELECT #{current_user.id}}\n"                   # 34
            "q13 &&= \"safe\"\n"                                          # 35
            "User.where(q13)\n"                                        # 36 silent (reassigned)
        )
        with tempfile.NamedTemporaryFile(
                suffix=".rb", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            by_key = {(f.rule_id, f.line): f for f in findings}
            for ln in (1, 4, 7, 9, 13, 18, 24, 27, 30):
                self.assertIn(("SQLI005", ln), by_key,
                              f"SQLI005 line {ln} missing")
                self.assertEqual(by_key[("SQLI005", ln)].severity, "high")
            # line 1 holds two where(q) calls: only the second flags
            self.assertEqual(
                len([f for f in findings if f.line == 1]), 1)
            for ln in (11, 21, 33, 36):
                self.assertNotIn(ln, {f.line for f in findings},
                                 f"line {ln}: safe counterpart flagged")
            # file-wide set keeps sigils and plain `=` interpolations
            # only (`||=`/`&&=` and hash assignments are not in it)
            self.assertEqual(
                loophole.find_formatted_vars(src.splitlines(), "rb"),
                {"q", "q2", "@q4", "q13"})
        finally:
            os.unlink(path)

    def test_taint_is_position_aware(self):
        """Taint is evaluated as of the sink line (issue #70): a sink above
        the tainted assignment, or after a reassignment to a literal, is
        not a taint-based SSRF001 finding. A sink after the source is."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "import requests\n"
            "def before(request):\n"
            "    r = requests.get(u)\n"
            "    u = request.args.get('u')\n"
            "    return r\n"
            "def cleared(request):\n"
            "    u = request.args.get('u')\n"
            "    u = 'https://example.com/'\n"
            "    requests.get(u)\n"
            "def after(request):\n"
            "    u = request.args.get('u')\n"
            "    requests.get(u)\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            flagged = sorted(f.line for f in loophalt.scan_file(path)
                             if f.rule_id == "SSRF001")
            self.assertEqual(flagged, [12])
        finally:
            os.unlink(path)

    def test_taint_respects_branches_and_loops(self):
        """Control flow: a clean reassignment inside a branch does not clear
        taint for later sinks, and a sink in a loop sees taint assigned
        later in the same loop body (next iteration)."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "import requests\n"
            "def branch(request, c):\n"
            "    u = request.args.get('u')\n"
            "    if c:\n"
            "        u = 'https://example.com/'\n"
            "    requests.get(u)\n"
            "def loop(request, items):\n"
            "    for _ in items:\n"
            "        requests.get(u)\n"
            "        u = request.args.get('u')\n"
            "def loop_cleared(request, items):\n"
            "    for _ in items:\n"
            "        requests.get(w)\n"
            "        w = request.args.get('w')\n"
            "        w = 'https://example.com/'\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            flagged = sorted(f.line for f in loophalt.scan_file(path)
                             if f.rule_id == "SSRF001")
            self.assertEqual(flagged, [6, 9])
        finally:
            os.unlink(path)

    def test_taint_propagates_through_plain_copies(self):
        """Taint follows plain variable copies (u -> w -> sink), but not
        through a call that may sanitise (w = sanitize(u))."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "import requests\n"
            "def chain(request):\n"
            "    u = request.args.get('u')\n"
            "    w = u\n"
            "    requests.get(w)\n"
            "def sanitised(request):\n"
            "    u = request.args.get('u')\n"
            "    s = sanitize(u)\n"
            "    requests.get(s)\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "SSRF001"]
            self.assertEqual(sorted(f.line for f in findings), [5],
                             "copy chain must flag line 5 only")
            self.assertIn("request.args.get", findings[0].taint,
                          "taint note should name the original source")
        finally:
            os.unlink(path)

    def test_taint_crosses_helper_parameters_and_returns(self):
        """Issue #223: a helper parameter that every call passes tainted
        is tainted inside the helper, and a helper returning tainted data
        taints its callers' variables. A helper also called with clean
        data keeps its parameter clean."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "def show(p):\n"
            "    open(p)\n"
            "\n"
            "q = input()\n"
            "show(q)\n"
            "\n"
            "def getq():\n"
            "    return input()\n"
            "\n"
            "r = getq()\n"
            "open(r)\n"
            "\n"
            "def clean(p):\n"
            "    open(p)\n"
            "\n"
            "clean('a.txt')\n"
            "clean(input())\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "PATH001"]
            self.assertEqual(sorted(f.line for f in findings), [2, 11],
                             "helper param and helper return must taint "
                             "their callers' sinks (lines 2 and 11)")
            self.assertIn("input()", findings[0].taint,
                          "taint note should name the original source")
        finally:
            os.unlink(path)

    def test_taint_helper_js_and_go_triggers(self):
        """Issue #223: the JS and Go helper triggers fire PATH001 with a
        taint note, for both parameter flow and return-value flow."""
        cases = [
            (".js",
             "function show(p) {\n"
             "  fs.readFile(p);\n"
             "}\n"
             "show(req.query.f);\n", [2]),
            (".js",
             "function getQ() {\n"
             "  return req.query.q;\n"
             "}\n"
             "const q = getQ();\n"
             "fs.readFile(q);\n", [5]),
            (".go",
             "package main\n"
             "func show(p string) {\n"
             "\tos.ReadFile(p)\n"
             "}\n"
             "func handler(w http.ResponseWriter, r *http.Request) {\n"
             "\tshow(r.URL.Query().Get(\"f\"))\n"
             "}\n", [3]),
            (".go",
             "package main\n"
             "func getQ(r *http.Request) string {\n"
             "\treturn r.URL.Query().Get(\"f\")\n"
             "}\n"
             "func handler(w http.ResponseWriter, r *http.Request) {\n"
             "\tq := getQ(r)\n"
             "\tos.ReadFile(q)\n"
             "}\n", [7]),
        ]
        sys.path.insert(0, ROOT)
        import loophalt
        for suffix, src, expected in cases:
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = [f for f in loophalt.scan_file(path)
                            if f.rule_id == "PATH001"]
                self.assertEqual(sorted(f.line for f in findings),
                                 expected, f"{suffix} case:\n{src}")
                self.assertTrue(all(f.taint for f in findings),
                                "PATH001 from a helper must carry a taint note")
            finally:
                os.unlink(path)

    def test_same_line_declaration_calls_taint_helpers(self):
        """Issue #388: one-line declarations calling helpers seed taint."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = [
            (".py",
             "import os, sys\n"
             "def run(cmd):\n"
             "    os.system(cmd)\n"
             "def main(): run(sys.argv[1])\n"
             "main()\n",
             "CMD002"),
            (".js",
             "const { exec } = require('child_process');\n"
             "function run(cmd) {\n"
             "    exec(cmd);\n"
             "}\n"
             "function main() { run(process.argv[2]); }\n"
             "main();\n",
             "CMD001"),
            (".go",
             "package main\n"
             "import (\n"
             '    "os"\n'
             '    "os/exec"\n'
             ")\n"
             "func Run(cmd string) {\n"
             '    exec.Command("sh", "-c", cmd)\n'
             "}\n"
             "func main() { Run(os.Args[1]) }\n",
             "CMD003"),
        ]
        for suffix, src, rule in cases:
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = [f for f in loophalt.scan_file(path)
                            if f.rule_id == rule]
                self.assertEqual(len(findings), 1,
                                 f"{suffix} expected 1 {rule}: {findings}")
                self.assertTrue(findings[0].taint,
                                f"{suffix} one-line caller must carry taint")
            finally:
                os.unlink(path)

        # Uncalled declaration must not self-seed taint.
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("import os\ndef run(cmd): os.system(cmd)\n")
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "CMD002"]
            self.assertEqual(len(findings), 1)
            self.assertFalse(findings[0].taint,
                             "uncalled one-line declaration must not self-seed")
        finally:
            os.unlink(path)

    def test_taint_crosses_method_parameters_and_returns(self):
        """Issue #387: interprocedural taint crosses method calls too.

        A method parameter that every `obj.method(...)` call passes
        tainted data is tainted inside the method (the receiver `self`
        is skipped when mapping arguments), and a method returning
        tainted data taints its callers' variables. A method also
        called with clean data keeps its parameter clean, and the
        issue's CMD002 examples upgrade from P2 to P1 with a taint
        note, matching their plain-function twins."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "class A:\n"
            "    def show(self, p):\n"
            "        open(p)\n"
            "\n"
            "a = A()\n"
            "a.show(input())\n"
            "\n"
            "class B:\n"
            "    def getq(self):\n"
            "        return input()\n"
            "\n"
            "b = B()\n"
            "r = b.getq()\n"
            "open(r)\n"
            "\n"
            "class C:\n"
            "    def mixed(self, p):\n"
            "        open(p)\n"
            "\n"
            "c = C()\n"
            "c.mixed('a.txt')\n"
            "c.mixed(input())\n"
            "\n"
            "class D:\n"
            "    def clean(self, p):\n"
            "        open(p)\n"
            "\n"
            "d = D()\n"
            "d.clean('a.txt')\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "PATH001"]
            self.assertEqual(sorted(f.line for f in findings), [3, 14],
                             "method param and method return must taint "
                             "their callers' sinks (lines 3 and 14); a "
                             "method also called with clean data stays "
                             "silent (lines 18 and 26)")
            self.assertIn("input", findings[0].taint,
                          "taint note should name the original source")
        finally:
            os.unlink(path)
        # The issue's CMD002 examples: P1 with a taint note, like the
        # plain-function twins.
        for src, line in [
                ("import os, sys\n"
                 "class A:\n"
                 "    def run(self, cmd):\n"
                 "        os.system(cmd)\n"
                 "a = A()\n"
                 "a.run(sys.argv[1])\n", 4),
                ("import os, sys\n"
                 "class A:\n"
                 "    def get(self):\n"
                 "        return sys.argv[1]\n"
                 "a = A()\n"
                 "x = a.get()\n"
                 "os.system(x)\n", 7)]:
            with tempfile.NamedTemporaryFile(
                    suffix=".py", mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = [f for f in loophalt.scan_file(path)
                            if f.rule_id == "CMD002"]
                self.assertEqual([f.line for f in findings], [line])
                self.assertEqual(findings[0].priority_band(), "P1",
                                 "method taint must upgrade CMD002 to P1")
                self.assertIn("sys.argv", findings[0].taint)
            finally:
                os.unlink(path)

    def test_interproc_call_sites_collected_once(self):
        """Issue #393: interprocedural taint must not re-collect every
        function's call sites on every fixpoint round — that made scan
        time super-linear in the function count (400 helpers took
        ~11x a plain file of the same length). With many helpers the
        call-site walk runs once per function, and the taint facts
        (seeded parameters, tainted returners, the final sink) are
        exactly what the uncached fixpoint produced."""
        sys.path.insert(0, ROOT)
        import loophalt
        n = 60
        lines = ["import os, sys"]
        for i in range(n):
            lines.append(f"def helper{i}(x):")
            lines.append(f"    return x + str({i})")
            lines.append(f"v{i} = helper{i}(sys.argv[1])")
        lines.append(f"os.system(v{n - 1})")
        with mock.patch.object(
                loophalt, "_call_sites",
                wraps=loophalt._call_sites) as spy:
            scoped, returners = loophalt._interproc_facts(lines, "py")
        self.assertEqual(
            spy.call_count, n,
            "call sites must be collected once per function, not once "
            "per function per fixpoint round")
        self.assertEqual(len(scoped), n)
        self.assertEqual(len(returners), n)
        findings = self._scan_source("\n".join(lines) + "\n", ".py")
        hits = [f for f in findings if f["rule_id"] == "CMD002"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], len(lines))

    def test_taint_method_js_and_go_triggers(self):
        """Issue #387: the JS class-method and Go receiver-method
        triggers fire PATH001 with a taint note, for both parameter
        flow and return-value flow — and the issue's CMD001/CMD003
        examples upgrade to P1 like their plain-function twins."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = [
            (".js",
             "const fs = require('fs');\n"
             "class A {\n"
             "  show(p) {\n"
             "    fs.readFile(p);\n"
             "  }\n"
             "}\n"
             "const a = new A();\n"
             "a.show(req.query.f);\n", [4]),
            (".js",
             "const fs = require('fs');\n"
             "class B {\n"
             "  getQ() {\n"
             "    return req.query.q;\n"
             "  }\n"
             "}\n"
             "const b = new B();\n"
             "const q = b.getQ();\n"
             "fs.readFile(q);\n", [9]),
            (".go",
             "package main\n"
             "func (a A) Show(p string) {\n"
             "\tos.ReadFile(p)\n"
             "}\n"
             "type A struct{}\n"
             "func handler(w http.ResponseWriter, r *http.Request) {\n"
             "\ta := A{}\n"
             "\ta.Show(r.URL.Query().Get(\"f\"))\n"
             "}\n", [3]),
            (".go",
             "package main\n"
             "func (a A) GetQ(r *http.Request) string {\n"
             "\treturn r.URL.Query().Get(\"f\")\n"
             "}\n"
             "type A struct{}\n"
             "func handler(w http.ResponseWriter, r *http.Request) {\n"
             "\ta := A{}\n"
             "\tq := a.GetQ(r)\n"
             "\tos.ReadFile(q)\n"
             "}\n", [9]),
        ]
        for suffix, src, expected in cases:
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = [f for f in loophalt.scan_file(path)
                            if f.rule_id == "PATH001"]
                self.assertEqual(sorted(f.line for f in findings),
                                 expected, f"{suffix} case:\n{src}")
                self.assertTrue(all(f.taint for f in findings),
                                "PATH001 from a method must carry a "
                                "taint note")
            finally:
                os.unlink(path)
        for suffix, src, rule, line, note in [
                (".js",
                 "const { exec } = require('child_process');\n"
                 "class A {\n"
                 "  run(cmd) { exec(cmd); }\n"
                 "}\n"
                 "const a = new A();\n"
                 "a.run(process.argv[2]);\n",
                 "CMD001", 3, "process.argv -> cmd -> exec"),
                (".go",
                 "package main\n"
                 "\n"
                 "import (\n"
                 "\t\"os\"\n"
                 "\t\"os/exec\"\n"
                 ")\n"
                 "\n"
                 "type A struct{}\n"
                 "\n"
                 "func (a A) Run(cmd string) {\n"
                 "\texec.Command(\"sh\", \"-c\", cmd)\n"
                 "}\n"
                 "\n"
                 "func main() {\n"
                 "\ta := A{}\n"
                 "\ta.Run(os.Args[1])\n"
                 "}\n",
                 "CMD003", 11, "os.Args -> cmd -> exec.Command")]:
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write(src)
                path = tmp.name
            try:
                findings = [f for f in loophalt.scan_file(path)
                            if f.rule_id == rule]
                self.assertEqual([f.line for f in findings], [line],
                                 f"{suffix} case:\n{src}")
                self.assertEqual(findings[0].priority_band(), "P1",
                                 "method taint must upgrade the sink to P1")
                self.assertEqual(findings[0].taint, note)
            finally:
                os.unlink(path)

    def test_helper_param_does_not_erase_top_level_taint(self):
        """Issue #223 review: a helper parameter that shares a name with a
        tainted top-level variable must not clear that variable when the
        helper's body ends."""
        src = (
            "q = input()\n"
            "open(q)\n"
            "def show(q):\n"
            "    open(q)\n"
            "show(input())\n"
            "open(q)\n"
        )
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = [f for f in loophalt.scan_file(path)
                        if f.rule_id == "PATH001"]
            self.assertEqual(sorted(f.line for f in findings), [2, 4, 6],
                             "top-level q stays tainted after show() ends")
        finally:
            os.unlink(path)

    def test_go_taint_framework_sources(self):
        """Go taint sources cover gin / chi / mux / headers / body
        (issue #101): framework request access taints like the stdlib
        sources, feeding SQLI003, SSRF001 and CMD003 — while same-named
        methods on non-request objects (db.Query, w.Header) stay silent,
        and a gin source line does not flag itself as SQLI003."""
        sys.path.insert(0, ROOT)
        import loophalt
        src = (
            "package main\n"
            "var db *sql.DB\n"
            "func ginSSRF(c *gin.Context) {\n"
            "    u := c.Query(\"u\")\n"
            "    http.Get(u)\n"
            "}\n"
            "func ginSQL(c *gin.Context) {\n"
            "    u := c.Query(\"u\")\n"
            "    db.Query(u)\n"
            "}\n"
            "func muxSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    id := mux.Vars(r)[\"id\"]\n"
            "    db.Query(id)\n"
            "}\n"
            "func chiSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    id := chi.URLParam(r, \"id\")\n"
            "    db.Query(id)\n"
            "}\n"
            "func headerSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    h := r.Header.Get(\"X-Forwarded-For\")\n"
            "    db.Query(h)\n"
            "}\n"
            "func cookieSQL(w http.ResponseWriter, r *http.Request) {\n"
            "    ck := r.Cookie(\"session\")\n"
            "    db.Query(ck)\n"
            "}\n"
            "func bodySQL(w http.ResponseWriter, r *http.Request) {\n"
            "    body := io.ReadAll(r.Body)\n"
            "    db.Query(body)\n"
            "}\n"
            "func stdlibSSRF(w http.ResponseWriter, r *http.Request) {\n"
            "    u := r.URL.Query().Get(\"u\")\n"
            "    http.Get(u)\n"
            "}\n"
            "func cmdGin(c *gin.Context) {\n"
            "    cmd := c.Param(\"cmd\")\n"
            "    exec.Command(\"sh\", \"-c\", cmd)\n"
            "}\n"
            "func cleanDB(w http.ResponseWriter, r *http.Request) {\n"
            "    q := db.Query(\"u\")\n"
            "    _ = q\n"
            "    x := w.Header().Get(\"X-Test\")\n"
            "    db.Query(x)\n"
            "    v := db.Query(\"SELECT 1\")\n"
            "    _ = v\n"
            "}\n"
        )
        with tempfile.NamedTemporaryFile(
                suffix=".go", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_rule = {}
            for f in findings:
                by_rule.setdefault(f.rule_id, []).append(f)
            ssrf = sorted(f.line for f in by_rule.get("SSRF001", []))
            self.assertEqual(ssrf, [5, 33],
                             "gin c.Query (line 5) and stdlib r.URL.Query "
                             "(line 33) must both flag SSRF001")
            self.assertIn("c.Query",
                          by_rule["SSRF001"][0].taint,
                          "taint note should name the gin source")
            sqli = sorted(f.line for f in by_rule.get("SQLI003", []))
            self.assertEqual(sqli, [9, 13, 17, 21, 25, 29],
                             "gin/mux/chi/header/cookie/body sources must "
                             "feed SQLI003, and no source line itself")
            cmd = by_rule.get("CMD003", [])
            self.assertEqual(sorted(f.line for f in cmd), [37],
                             "gin c.Param must feed CMD003")
            self.assertEqual(cmd[0].severity, "critical",
                             "sh -c with tainted input is critical")
            clean_lines = {f.line for f in findings} & set(range(40, 46))
            self.assertEqual(clean_lines, set(),
                             "db.Query literals and w.Header must stay "
                             "silent")
        finally:
            os.unlink(path)

    def test_ignore_suppression(self):
        """loophalt:ignore (space and = forms, plus bare) silences rules."""
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write('API_KEY = "sk-live-abcdef1234567890"  '
                      '# loophalt:ignore SEC001\n')
            tmp.write('API_SECRET = "sk-live-abcdef1234567890"  '
                      '# loophalt:ignore=SEC001\n')
            tmp.write('AUTH_TOKEN = "sk-live-abcdef1234567890"  '
                      '# loophalt:ignore\n')
            # issue #144: the bare ignore above now silences the
            # next line too, so the control line sits two lines below it
            tmp.write('\n')
            tmp.write('CLIENT_SECRET = "sk-live-abcdef1234567890"\n')
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_line = {}
            for f in findings:
                by_line.setdefault(f.line, set()).add(f.rule_id)
            for ln in (1, 2, 3):
                self.assertNotIn(
                    "SEC001", by_line.get(ln, set()),
                    f"loophalt:ignore did not silence line {ln}")
            self.assertIn("SEC001", by_line.get(5, set()),
                          "unsuppressed line should still fire")
        finally:
            os.unlink(path)

    def test_suppression_next_line(self):
        """Issue #144: a loophalt:ignore comment on the line above a
        finding suppresses it (disable-next-line style), but only the
        next line and only the listed rule; the two forms stack."""
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("import sys\n")                                   # 1
            tmp.write("x = sys.argv[1]\n")                              # 2
            tmp.write("# loophalt:ignore EVAL001\n")                    # 3
            tmp.write("eval(x)\n")                                      # 4 suppressed
            tmp.write("eval(x)\n")                                      # 5 fires: two lines below
            tmp.write("# loophalt:ignore EVAL001\n")                    # 6
            tmp.write("eval(x); API_KEY = \"sk-live-abcdefgh12345678\"\n")  # 7 EVAL001 off, SEC001 fires
            tmp.write("eval(x)  # loophalt:ignore EVAL001\n")           # 8 same-line still works
            tmp.write("# loophalt:ignore EVAL001\n")                    # 9
            tmp.write("eval(x)  # loophalt:ignore SEC001\n")           # 10 stacked: both forms
            path = tmp.name
        try:
            findings = loophalt.scan_file(path)
            by_line = {}
            for f in findings:
                by_line.setdefault(f.line, set()).add(f.rule_id)
            self.assertNotIn("EVAL001", by_line.get(4, set()),
                             "above-line ignore did not silence line 4")
            self.assertIn("EVAL001", by_line.get(5, set()),
                          "ignore leaked two lines below its comment")
            self.assertNotIn("EVAL001", by_line.get(7, set()),
                             "above-line ignore must cover only EVAL001")
            self.assertIn("SEC001", by_line.get(7, set()),
                          "another rule on the ignored line must still fire")
            self.assertNotIn("EVAL001", by_line.get(8, set()),
                             "same-line ignore regressed")
            self.assertNotIn("EVAL001", by_line.get(10, set()),
                             "stacked above-line + same-line ignore "
                             "did not silence line 10")
        finally:
            os.unlink(path)

    def test_suppression_trailing_comment_does_not_leak(self):
        """Issue #578: a trailing loophalt:ignore on a finding line
        silences that line only -- it must not leak onto the next
        line's finding. The above-line form still works, but only
        from a comment-only line."""
        sys.path.insert(0, ROOT)
        import loophalt

        def scan_lines(lines, suffix):
            with tempfile.NamedTemporaryFile(
                    suffix=suffix, mode="w", delete=False) as tmp:
                tmp.write("".join(lines))
                path = tmp.name
            try:
                findings = loophalt.scan_file(path)
                return {(f.line, f.rule_id) for f in findings}
            finally:
                os.unlink(path)

        # One trailing-ignored line, then an unsuppressed finding.
        got = scan_lines([
            "import os\n",
            'os.system(input("x"))  # loophalt:ignore CMD002\n',
            'os.system(input("y"))\n',
        ], ".py")
        self.assertEqual(got, {(3, "CMD002")},
                         "trailing ignore leaked onto the next line")
        # Two trailing-ignored lines, then a third line still fires.
        got = scan_lines([
            "import os\n",
            'os.system(input("x"))  # loophalt:ignore CMD002\n',
            'os.system(input("y"))  # loophalt:ignore CMD002\n',
            'os.system(input("z"))\n',
        ], ".py")
        self.assertEqual(got, {(4, "CMD002")},
                         "stacked trailing ignores leaked onto line 4")
        # Same leak in JS: the trailing ignore silences line 1 only.
        got = scan_lines([
            "eval(a); // loophalt:ignore EVAL001\n",
            "eval(req.query.b);\n",
        ], ".js")
        self.assertEqual(got, {(2, "EVAL001")},
                         "trailing JS ignore leaked onto the next line")
        # Control: a standalone comment above still suppresses the
        # next line, and only the next line.
        got = scan_lines([
            "import os\n",
            "# loophalt:ignore CMD002\n",
            'os.system(input("x"))\n',
            'os.system(input("y"))\n',
        ], ".py")
        self.assertEqual(got, {(4, "CMD002")},
                         "comment-only above-line ignore regressed")

    def test_config_file(self):
        """A .loophalt.json can disable rules, override severities and
        exclude paths — picked up automatically from the scanned root."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
                fh.write('DB_PASSWORD = "hunter2hunter2"\n')
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"disable": ["SEC002"],
                           "severity": {"SEC001": "medium"},
                           "exclude": ["skipme.py"]}, fh)
            code, findings = scan(d)
            ids = rule_ids(findings)
            self.assertIn("SEC001", ids)
            self.assertNotIn("SEC002", ids,
                             "config disable did not apply")
            self.assertTrue(
                all("skipme.py" not in f["path"] for f in findings),
                "config exclude did not apply")
            sec1 = [f for f in findings if f["rule_id"] == "SEC001"]
            self.assertTrue(
                all(f["severity"] == "medium" for f in sec1),
                "config severity override did not apply")
            self.assertEqual(code, 0,
                             "only-medium findings should exit 0")

    def test_config_disable_warns_for_unknown_rules(self):
        """A typo in disable warns without hiding other findings; built-in
        and custom ids are accepted, including lower-case spelling."""
        custom = {
            "id": "ACME001", "severity": "high", "languages": ["py"],
            "pattern": r"acme_exec\s*\(", "title": "Banned helper",
            "why": "Runs code.", "fix": "Use acme.run()."}
        cases = [
            (["NOPE999"], {"SEC001", "ACME001"}, ["NOPE999"]),
            (["NOPE\n999"], {"SEC001", "ACME001"}, [r"NOPE\n999"]),
            (["NOPE\r999"], {"SEC001", "ACME001"}, [r"NOPE\r999"]),
            (["NOPE\x1b[2J999"], {"SEC001", "ACME001"}, [r"NOPE\x1b[2J999"]),
            (["NOPE\u2028999"], {"SEC001", "ACME001"}, [r"NOPE\u2028999"]),
            (["sec001"], {"ACME001"}, []),
            (["acme001"], {"SEC001"}, []),
            (["NOPE999", "SEC001", "ACME001"], set(), ["NOPE999"]),
        ]
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "app.py")
            cfg = os.path.join(d, ".loophalt.json")
            with open(app, "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n'
                         'acme_exec("hello")\n')
            for disabled, expected, warnings in cases:
                with self.subTest(disable=disabled):
                    with open(cfg, "w") as fh:
                        json.dump({"disable": disabled,
                                   "custom_rules": [custom]}, fh)
                    proc, report = run_scan_full(app)
                    self.assertIsNotNone(report)
                    self.assertEqual(rule_ids(report["findings"]), expected)
                    self.assertEqual(proc.returncode, 1 if expected else 0)
                    self.assertEqual(proc.stderr.splitlines(), [
                        f"loophalt: warning: config {cfg}: ignoring "
                        f"unknown rule {rid} in disable" for rid in warnings])

    def test_config_non_string_entries_warn_and_skip(self):
        """Sourcery follow-up to PRs #65/#67: non-string entries in a
        config's exclude/disable lists warn and are skipped — they
        must not be str()-converted into a live exclude/disable, so a
        directory literally named "123" stays scanned under
        "exclude": [123]."""
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "123"))
            with open(os.path.join(d, "123", "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"\n'
                         "app.run(debug=True)\n")
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"\n')
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"\n'
                         "app.run(debug=True)\n")
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"exclude": [123, "skipme.py"],
                           "disable": [456, "SEC001"]}, fh)
            proc, data = run_scan_full(d)
            self.assertIsNotNone(data)
            paths = {f["path"] for f in data["findings"]}
            self.assertTrue(
                any(p.endswith(os.path.join("123", "app.py"))
                    for p in paths),
                "non-string exclude 123 must not exclude the 123/ "
                "directory")
            self.assertFalse(
                any("skipme.py" in p for p in paths),
                "string exclude skipme.py must still apply")
            self.assertNotIn("SEC001", rule_ids(data["findings"]),
                             "string disable SEC001 must still apply")
            self.assertIn("DBG001", rule_ids(data["findings"]),
                          "other findings must survive the config")
            self.assertIn("non-string entry 123 in exclude", proc.stderr)
            self.assertIn("non-string entry 456 in disable", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_config_warns_on_unknown_top_level_keys(self):
        """Issue #492: a typo'd top-level key in .loophalt.json warns on
        stderr instead of being dropped silently; known keys stay quiet."""
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "app.py")
            cfg = os.path.join(d, ".loophalt.json")
            with open(app, "w") as fh:
                fh.write("x = 1\n")
            with open(cfg, "w") as fh:
                json.dump({"sevverity": {"SEC001": "critical"},
                           "excludes": ["a.py"], "disable": ["SEC001"]}, fh)
            proc, report = run_scan_full(app)
            self.assertIsNotNone(report)
            self.assertEqual(proc.stderr.splitlines(), [
                f"loophalt: warning: config {cfg}: ignoring unknown key "
                f'"{key}" (expected exclude, disable, severity, '
                f"custom_rules)" for key in ("excludes", "sevverity")])
            with open(cfg, "w") as fh:
                json.dump({"severity": {"SEC001": "critical"},
                           "exclude": ["a.py"], "disable": ["SEC001"],
                           "custom_rules": []}, fh)
            proc, report = run_scan_full(app)
            self.assertIsNotNone(report)
            self.assertEqual(proc.stderr, "")

    def test_custom_rules(self):
        """Issue #25: a `custom_rules` entry in .loophalt.json fires on
        its pattern, flows through JSON, SARIF and --rules, honors
        `disable`, and stays silent on the safe counterpart."""
        cfg = {"custom_rules": [{
            "id": "ACME001", "severity": "high",
            "languages": ["py", "js"],
            "pattern": r"acme_(exec|eval)\s*\(",
            "title": "Banned acme exec helper",
            "why": "acme_exec runs its argument as code.",
            "fix": "Use the safe acme.run() helper instead."}]}
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(FIX, "custom_rule_vuln.py"),
                        os.path.join(d, "app.py"))
            shutil.copy(os.path.join(FIX, "custom_rule_clean.py"),
                        os.path.join(d, "clean.py"))
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump(cfg, fh)
            code, findings = scan(d)
            acme = [f for f in findings if f["rule_id"] == "ACME001"]
            self.assertEqual(len(acme), 1,
                             f"ACME001 should fire once: {findings}")
            self.assertEqual(acme[0]["severity"], "high")
            self.assertEqual(acme[0]["title"],
                             "Banned acme exec helper")
            self.assertTrue(acme[0]["path"].endswith("app.py"))
            self.assertEqual(code, 1,
                             "a high custom finding should exit 1")
            # --rules lists it, marked as custom
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "--rules", d],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            self.assertIn("ACME001", proc.stdout)
            self.assertIn("(custom)", proc.stdout)
            # SARIF carries the custom rule card and the result
            _, sarif = scan_sarif(d)
            driver = sarif["runs"][0]["tool"]["driver"]
            card = [r for r in driver["rules"] if r["id"] == "ACME001"]
            self.assertEqual(len(card), 1,
                             "SARIF should carry one ACME001 rule card")
            self.assertTrue(card[0]["properties"]["custom"])
            self.assertEqual(
                [r["ruleId"] for r in sarif["runs"][0]["results"]],
                ["ACME001"])
            # `disable` silences a custom rule like a built-in one
            cfg["disable"] = ["ACME001"]
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump(cfg, fh)
            code, findings = scan(d)
            self.assertNotIn("ACME001", rule_ids(findings),
                             "config disable did not apply to ACME001")
            self.assertEqual(code, 0)

    def test_custom_rules_malformed(self):
        """Issue #25: a malformed custom_rules entry warns on stderr
        and is skipped — the scan continues, the valid rule still
        fires, and no traceback is printed."""
        cfg = {"custom_rules": [
            {"id": "ACME001", "severity": "high", "languages": ["py"],
             "pattern": r"acme_exec\s*\(",
             "title": "Banned acme exec helper",
             "why": "Runs its argument as code.",
             "fix": "Use acme.run()."},
            {"id": "ACME001", "severity": "high", "languages": ["py"],
             "pattern": r"acme_exec\s*\(", "title": "dup",
             "why": "x", "fix": "x"},
            {"id": "bad-lower", "severity": "high",
             "languages": ["py"], "pattern": "x",
             "title": "x", "why": "x", "fix": "x"},
            {"id": "BADPAT", "severity": "high", "languages": ["py"],
             "pattern": "(", "title": "x", "why": "x", "fix": "x"},
            {"id": "SEC001", "severity": "high", "languages": ["py"],
             "pattern": "x", "title": "x", "why": "x", "fix": "x"},
            {"id": "BADSEV", "severity": "extreme",
             "languages": ["py"], "pattern": "x",
             "title": "x", "why": "x", "fix": "x"},
            {"id": "BADLANG", "severity": "high",
             "languages": ["ruby"], "pattern": "x",
             "title": "x", "why": "x", "fix": "x"},
            "not an object",
        ]}
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(FIX, "custom_rule_vuln.py"),
                        os.path.join(d, "app.py"))
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump(cfg, fh)
            proc, data = run_scan_full(d)
            self.assertIsNotNone(
                data, "malformed custom rules stopped the JSON report")
            self.assertNotIn("Traceback", proc.stderr,
                             "malformed custom rules crashed the scan")
            self.assertIn("warning", proc.stderr,
                          "malformed custom rules did not warn")
            for needle in ("duplicate id", "bad-lower", "BADPAT",
                           "SEC001", "BADSEV", "BADLANG",
                           "expected an object"):
                self.assertIn(needle, proc.stderr,
                              f"warning did not name {needle!r}")
            self.assertIn("ACME001", rule_ids(data["findings"]),
                          "the valid custom rule stopped firing")
            self.assertEqual(
                len([f for f in data["findings"]
                     if f["rule_id"] == "ACME001"]), 1,
                "the duplicate ACME001 entry fired a second finding")

    def test_custom_rules_skip_and_severity(self):
        """PR #127 review: a digit-less custom id (ACME_CHECK) in
        `skip=` suppresses only that rule, and a top-level severity
        override applies to a custom rule instead of warning
        'unknown rule'."""
        cfg = {"custom_rules": [{
            "id": "ACME_CHECK", "severity": "medium",
            "languages": ["py"],
            "pattern": r"acme_check\s*\(",
            "title": "Banned acme check helper",
            "why": "acme_check runs its argument as code.",
            "fix": "Use acme.run()."}],
            "severity": {"ACME_CHECK": "critical"}}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"; acme_check(API_KEY)'
                         '  # loophalt: skip=ACME_CHECK\n')
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump(cfg, fh)
            proc, data = run_scan_full(d)
            self.assertIsNotNone(data, "scan wrote no JSON report")
            self.assertNotIn("unknown rule", proc.stderr,
                             "severity override for a custom rule warned")
            self.assertIn("SEC001", rule_ids(data["findings"]),
                          "skip=ACME_CHECK silenced the whole line")
            self.assertNotIn("ACME_CHECK", rule_ids(data["findings"]),
                             "skip=ACME_CHECK did not suppress ACME_CHECK")
            # Without the skip comment the override still applies:
            # the custom finding fires, at the overridden severity.
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "abcdefghijklm"; acme_check(API_KEY)\n')
            proc, data = run_scan_full(d)
            hit = [f for f in data["findings"]
                   if f["rule_id"] == "ACME_CHECK"]
            self.assertEqual(len(hit), 1,
                             f"ACME_CHECK should fire once: {data['findings']}")
            self.assertEqual(hit[0]["severity"], "critical",
                             "severity override did not apply to ACME_CHECK")

    def test_loophaltignore(self):
        """A .loophaltignore in the scanned root skips matching files
        (name match, glob match, directory prefix); comments and blank
        lines are ignored; removing the file restores the findings; the
        JSON summary counts ignored files; --exclude still combines."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "app.min.js"), "w") as fh:
                fh.write(vuln)
            os.mkdir(os.path.join(d, "generated"))
            with open(os.path.join(d, "generated", "gen.py"), "w") as fh:
                fh.write(vuln)
            ignore = os.path.join(d, ".loophaltignore")
            with open(ignore, "w") as fh:
                fh.write("# ignore generated output and vendored files\n"
                         "\n"
                         "skipme.py\n"
                         "*.min.js\n"
                         "generated/\n")
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing under .loophaltignore")
            self.assertFalse(
                any("skipme.py" in p or "app.min.js" in p or
                    "generated" in p for p in paths),
                f"ignored files still scanned: {sorted(paths)}")
            self.assertEqual(code, 1)

            with tempfile.NamedTemporaryFile(suffix=".json",
                                             delete=False) as tmp:
                out = tmp.name
            try:
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", d,
                     "--json", out, "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(proc.returncode, 1)
                with open(out) as fh:
                    data = json.load(fh)
                self.assertEqual(data["summary"]["files_scanned"], 1)
                self.assertEqual(data["summary"]["ignored"], 3,
                                 "JSON summary should count the 3 "
                                 "ignored files")
            finally:
                os.unlink(out)

            # --exclude combines with the ignore file
            proc, data = run_scan_full(d, "--exclude", "app.py")
            findings = data["findings"]
            self.assertEqual(data["summary"]["files_scanned"], 0)
            self.assertIn("scanned 0", proc.stderr)
            self.assertEqual(findings, [],
                             "--exclude did not combine with "
                             ".loophaltignore")

            # removing the file restores every finding
            os.unlink(ignore)
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            for name in ("app.py", "skipme.py", "app.min.js",
                         os.path.join("generated", "gen.py")):
                self.assertTrue(
                    any(p.endswith(name) for p in paths),
                    f"{name} findings did not return after removing "
                    f".loophaltignore")

    def test_exclude_directory_spellings(self):
        """Issue #494: --exclude takes a directory as its bare name, with
        a trailing slash, as a path from the scanned root, and as that
        path with a trailing slash, as .loophaltignore does. A pattern
        that names no directory excludes nothing, and a glob still
        matches file names."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "src", "generated"))
            for rel in (("src", "top.py"), ("src", "generated", "g.py"),
                        ("src", "bundle.min.js")):
                with open(os.path.join(d, *rel), "w") as fh:
                    fh.write(vuln)

            def reported(pattern):
                proc, data = run_scan_full(d, "--exclude", pattern)
                self.assertIsNotNone(data, proc.stderr)
                return {os.path.basename(f["path"])
                        for f in data["findings"]}

            everything = {"top.py", "g.py", "bundle.min.js"}
            for pattern in ("generated", "generated/", "src/generated",
                            "src/generated/"):
                with self.subTest(pattern=pattern):
                    self.assertEqual(reported(pattern),
                                     everything - {"g.py"})
            with self.subTest(pattern="*.min.js"):
                self.assertEqual(reported("*.min.js"),
                                 everything - {"bundle.min.js"})
            for pattern in ("other/", "other/generated", "gen/"):
                with self.subTest(pattern=pattern):
                    self.assertEqual(reported(pattern), everything)

    def test_exclude_repeated_flags(self):
        """Issue #577: repeated --exclude flags must accumulate rather than
        overwriting earlier values, while keeping comma-separated values
        and config excludes working (both file scan and stdin)."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            for sub in ("sub", "keep", "extra", "other"):
                os.makedirs(os.path.join(d, sub))
                with open(os.path.join(d, sub, "evil.py"), "w") as fh:
                    fh.write(vuln)

            proc, data = run_scan_full(d, "--exclude", "sub",
                                       "--exclude", "keep")
            self.assertIsNotNone(data, proc.stderr)
            found_dirs = {os.path.basename(os.path.dirname(f["path"]))
                          for f in data["findings"]}
            self.assertEqual(found_dirs, {"extra", "other"})

            # Comma-separated + repeated flags combine
            proc, data = run_scan_full(d, "--exclude", "sub,keep",
                                       "--exclude", "extra")
            self.assertIsNotNone(data, proc.stderr)
            found_dirs = {os.path.basename(os.path.dirname(f["path"]))
                          for f in data["findings"]}
            self.assertEqual(found_dirs, {"other"})

            # Repeated --exclude also merges with .loophalt.json exclude
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"exclude": ["other"]}, fh)
            proc, data = run_scan_full(d, "--exclude", "sub",
                                       "--exclude", "keep",
                                       "--exclude", "extra")
            self.assertIsNotNone(data, proc.stderr)
            self.assertEqual(data["findings"], [])

            # Stdin path honours repeated --exclude flags too
            stdin_out = os.path.join(d, "stdin.json")
            stdin_proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "-",
                 "--stdin-filename", os.path.join(d, "sub", "evil.py"),
                 "--exclude", "other.py", "--exclude", "evil.py",
                 "--json", stdin_out, "--no-color"],
                input=vuln, text=True, capture_output=True)
            self.assertEqual(stdin_proc.returncode, 0, stdin_proc.stderr)
            with open(stdin_out) as fh:
                stdin_data = json.load(fh)
            self.assertEqual(stdin_data["findings"], [])
            self.assertEqual(stdin_data["summary"]["files_scanned"], 0)
            self.assertIn("scanned 0", stdin_proc.stderr)

    def test_loophaltignore_negation(self):
        """Issue #45: a '!pattern' line in .loophaltignore re-includes
        a file inside an ignored directory — the last matching pattern
        wins — while the rest of the directory stays ignored and
        counted; a later ignore pattern can re-ignore the file."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "generated"))
            with open(os.path.join(d, "generated", "gen.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "generated", "keep.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loophaltignore"), "w") as fh:
                fh.write("generated/\n!generated/keep.py\n")
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            self.assertTrue(
                any(p.endswith(os.path.join("generated", "keep.py"))
                    for p in paths),
                "negated generated/keep.py was not scanned")
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing under negation")
            self.assertFalse(
                any(p.endswith(os.path.join("generated", "gen.py"))
                    for p in paths),
                "generated/gen.py should stay ignored")
            self.assertEqual(code, 1)

            code, data = scan_json(d)
            self.assertEqual(data["summary"]["ignored"], 1,
                             "JSON summary should count only "
                             "generated/gen.py as ignored")

            # last matching pattern wins: a later ignore pattern for
            # keep.py re-ignores it
            with open(os.path.join(d, ".loophaltignore"), "w") as fh:
                fh.write("generated/\n!generated/keep.py\n"
                         "generated/keep.py\n")
            code, findings = scan(d)
            paths = {f["path"] for f in findings}
            self.assertFalse(
                any("keep.py" in p for p in paths),
                "keep.py should be ignored again when a later "
                "pattern re-ignores it")

    def test_loophaltignore_explicit_file(self):
        """Issue #155: a file passed directly on the command line
        follows .loophaltignore (and --exclude) instead of bypassing
        them; a '!pattern' re-includes it; and the 'scanned 0 files'
        warning says the files were ignored instead of claiming
        nothing scannable was found."""
        vuln = ("import hashlib\n"
                "h = hashlib.sha1(password.encode()).hexdigest()\n")
        with tempfile.TemporaryDirectory() as d:
            secret = os.path.join(d, "secret.py")
            with open(secret, "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loophaltignore"), "w") as fh:
                fh.write("secret.py\n")

            # explicit file: skipped, counted, exit 0
            proc, report = run_scan_full(secret)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["summary"]["ignored"], 1,
                             "JSON summary should count the explicitly "
                             "passed ignored file")
            self.assertIn("1 file(s) skipped by .loophaltignore",
                          proc.stdout)
            self.assertIn("scanned 0", proc.stderr)
            self.assertIn("all scannable files were ignored/excluded",
                          proc.stderr)
            self.assertNotIn("(nothing scannable found)", proc.stderr)

            # dir scan of the same tree: same warning distinction
            proc, report = run_scan_full(d)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertIn("scanned 0", proc.stderr)
            self.assertNotIn("(nothing scannable found)", proc.stderr)

            # '!pattern' re-includes the explicit file
            with open(os.path.join(d, ".loophaltignore"), "w") as fh:
                fh.write("secret.py\n!secret.py\n")
            code, findings = scan(secret)
            self.assertEqual(code, 1)
            self.assertTrue(
                any(f["rule_id"] == "CRY002" for f in findings),
                "negated secret.py was not scanned when passed "
                "explicitly")

            # --exclude skips the explicit file too (ignore file
            # removed, so only --exclude can skip it)
            os.unlink(os.path.join(d, ".loophaltignore"))
            proc, report = run_scan_full(secret, "--exclude",
                                         "secret.py")
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])

    def test_fail_on_threshold(self):
        """--fail-on sets the exit-code threshold: a medium-only tree
        exits 0 by default, 1 with --fail-on medium, and 0 with
        --fail-on never; a critical finding still fails --fail-on high."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)

            def scan(path, *extra):
                env = os.environ.copy()
                env["PYTHONIOENCODING"] = "utf-8"
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan", path, "--no-color",
                     *extra],
                    capture_output=True, text=True, cwd=ROOT, env=env)
                self.assertNotIn("Traceback", proc.stderr)
                return proc

            proc = scan(d)
            self.assertEqual(proc.returncode, 0, "default should ignore medium")
            self.assertIn("SEC001", proc.stdout,
                          "default scan should report the medium finding")
            proc = scan(d, "--fail-on", "medium")
            self.assertEqual(proc.returncode, 1,
                             "--fail-on medium should fail on medium")
            self.assertIn("SEC001", proc.stdout,
                          "threshold failure must come from a finding")
            self.assertIn("Loophalt found", proc.stdout)
            self.assertEqual(scan(d, "--fail-on", "high").returncode, 0)
            self.assertEqual(scan(d, "--fail-on", "never").returncode, 0)

        clean = os.path.join(FIX, "py_clean.py")
        for threshold in ("critical", "high", "medium", "never"):
            proc = scan(clean, "--fail-on", threshold)
            self.assertEqual(proc.returncode, 0,
                             f"clean fixture should pass --fail-on {threshold}")
            self.assertIn("No loophalts found", proc.stdout)

        target = os.path.join(FIX, "py_vuln.py")
        proc = scan(target, "--fail-on", "critical")
        self.assertEqual(proc.returncode, 1,
                         "critical fixture should fail --fail-on critical")
        self.assertIn("Loophalt found", proc.stdout)
        self.assertIn("CMD002", proc.stdout,
                      "critical threshold failure must be caused by a finding")

    def test_severity_validation(self):
        """An unsupported --severity fails fast with a clean CLI error
        (no traceback), and a bad severity level in .loophalt.json is
        ignored with a warning naming the rule — never a crash."""
        target = os.path.join(FIX, "py_vuln.py")
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", target,
             "--severity", "low", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2,
                         "--severity low should be an argparse error")
        self.assertIn("invalid choice", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "low",
                                        "SEC002": ["high"]}}, fh)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", d, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertNotIn("Traceback", proc.stderr,
                             "bad config severity crashed the scan")
            self.assertIn("SEC001", proc.stderr,
                          "warning should name the offending rule id")
            self.assertIn("SEC002", proc.stderr,
                          "warning should name the offending rule id")

    def test_baseline_roundtrip(self):
        """--write-baseline records findings; --baseline then hides them."""
        target = os.path.join(FIX, "py_vuln.py")
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "baseline did not suppress known findings")
            self.assertEqual(code, 0)

            sys.path.insert(0, ROOT)
            import loophalt
            direct_findings = loophalt.scan_file(target)
            loophalt.write_baseline(direct_findings, base)
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "rootless baseline did not match its original "
                             "path spelling")
            self.assertEqual(code, 0)
        finally:
            os.unlink(base)

    def test_write_baseline_rejects_diff(self):
        """Issue #496: a diff-scoped baseline must not be written."""
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan",
                 os.path.join(FIX, "py_vuln.py"), "--diff", "HEAD",
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("cannot be combined with --diff", proc.stderr)
            self.assertFalse(os.path.exists(base))

    def test_baseline_path_spellings(self):
        """Issue #69: equivalent root spellings suppress known findings,
        while a finding added after baseline creation remains visible."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        temp_root = tempfile.TemporaryDirectory(dir=ROOT)
        proj = os.path.join(temp_root.name, "proj")
        os.mkdir(proj)
        with open(os.path.join(proj, "known.py"), "w") as fh:
            fh.write(vuln)
        abs_root = os.path.abspath(proj)
        rel_root = os.path.relpath(proj, ROOT)
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", abs_root,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            self.assertTrue(data["entries"][0]["path"].endswith(
                os.path.join("proj", "known.py")))
            self.assertEqual(data["entries"][0]["normalized_path"],
                             "known.py")
            with open(os.path.join(proj, "new.py"), "w") as fh:
                fh.write(vuln)
            code, findings = scan(os.path.join(".", rel_root),
                                  "--baseline", base)
            self.assertEqual(len(findings), 1,
                             "baseline must suppress only known findings")
            self.assertTrue(findings[0]["path"].endswith("new.py"),
                            "finding added after baseline was not retained")
            self.assertEqual(code, 1)
        finally:
            os.unlink(base)
            temp_root.cleanup()

    def test_baseline_single_file_root(self):
        """A scan root that is a single file keeps its filename in the
        baseline key, so a baseline from a.py must not hide the same
        finding in b.py."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "a.py")
            b = os.path.join(d, "b.py")
            for p in (a, b):
                with open(p, "w") as fh:
                    fh.write(vuln)
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", a,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(all(entry["normalized_path"] == "a.py"
                                for entry in data["entries"]))
            _, findings = scan(a, "--baseline", base)
            self.assertEqual(findings, [],
                             "baseline did not suppress its own file")
            _, findings = scan(b, "--baseline", base)
            self.assertEqual(len(findings), 1,
                             "baseline from a.py hid a finding in b.py")

    def test_config_parser_edge_cases(self):
        """Issue #51: a broken .loophalt.json warns on stderr and is
        ignored — the scan still completes with the same findings and
        no traceback. Covers malformed JSON, a JSON array, wrong-type
        exclude / disable / severity values, a severity override for
        an unknown rule id, and --config pointing at a directory."""
        vuln = ('API_KEY = "sk-live-abcdef1234567890"\n'
                'DB_PASSWORD = "hunter2hunter2"\n')  # loophalt: skip=SEC002
        cases = [
            ("malformed JSON", "{not json", "cannot read config"),
            ("JSON array", '["SEC001"]', "not a JSON object"),
            ("exclude as a string",
             json.dumps({"exclude": "skipme.py"}), "exclude"),
            ("disable as a string",
             json.dumps({"disable": "SEC002"}), "disable"),
            ("severity for an unknown rule",
             json.dumps({"severity": {"NOPE999": "medium"}}), "NOPE999"),
            ("severity not an object",
             json.dumps({"severity": "high"}), "severity"),
        ]
        for label, content, needle in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as d:
                    with open(os.path.join(d, "app.py"), "w") as fh:
                        fh.write(vuln)
                    with open(os.path.join(d, "skipme.py"), "w") as fh:
                        fh.write(vuln)
                    _, base = scan(d)
                    base_keys = sorted(
                        (f["rule_id"], os.path.basename(f["path"]),
                         f["line"], f["severity"]) for f in base)
                    with open(os.path.join(d, ".loophalt.json"),
                              "w") as fh:
                        fh.write(content)
                    proc, data = run_scan_full(d)
                    self.assertIsNotNone(
                        data, "broken config stopped the JSON report")
                    self.assertNotIn("Traceback", proc.stderr,
                                     f"{label}: scan crashed")
                    self.assertIn("warning", proc.stderr,
                                  f"{label}: broken config did not warn")
                    self.assertIn(needle, proc.stderr,
                                  f"{label}: warning did not name the "
                                  f"problem ({needle!r})")
                    got_keys = sorted(
                        (f["rule_id"], os.path.basename(f["path"]),
                         f["line"], f["severity"])
                        for f in data["findings"])
                    self.assertEqual(
                        got_keys, base_keys,
                        f"{label}: findings changed under broken config")
                    if label == "exclude as a string":
                        self.assertTrue(
                            any(f["rule_id"] == "SEC001" and
                                f["path"].endswith("skipme.py")
                                for f in data["findings"]),
                            "string exclude must not exclude anything")
                    if label == "disable as a string":
                        self.assertIn(
                            "SEC002", rule_ids(data["findings"]),
                            "string disable must not disable anything")
                    if label == "severity for an unknown rule":
                        sec1 = [f for f in data["findings"]
                                if f["rule_id"] == "SEC001"]
                        base_sec1 = [f for f in base
                                     if f["rule_id"] == "SEC001"]
                        self.assertEqual(
                            [f["severity"] for f in sec1],
                            [f["severity"] for f in base_sec1],
                            "unknown-rule severity must not change "
                            "any finding")

        with self.subTest(case="--config is a directory"):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "app.py"), "w") as fh:
                    fh.write(vuln)
                _, base = scan(d)
                base_keys = sorted(
                    (f["rule_id"], os.path.basename(f["path"]),
                     f["line"], f["severity"]) for f in base)
                cfgdir = os.path.join(d, "cfgdir")
                os.mkdir(cfgdir)
                proc, data = run_scan_full(d, "--config", cfgdir)
                self.assertIsNotNone(
                    data, "--config directory stopped the JSON report")
                self.assertNotIn("Traceback", proc.stderr,
                                 "--config directory crashed the scan")
                self.assertIn("warning", proc.stderr,
                              "--config directory did not warn")
                self.assertIn("cannot read config", proc.stderr)
                got_keys = sorted(
                    (f["rule_id"], os.path.basename(f["path"]),
                     f["line"], f["severity"])
                    for f in data["findings"])
                self.assertEqual(got_keys, base_keys,
                                 "--config directory changed findings")

    def test_loophaltignore_edge_cases(self):
        """Issue #51: CRLF line endings, blank lines and '#' comments
        interleaved with patterns, and a pattern naming a file that
        does not exist must never crash a scan — ignored files stay
        skipped and the rest scan as normal."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "app.min.js"), "w") as fh:
                fh.write(vuln)
            os.mkdir(os.path.join(d, "generated"))
            with open(os.path.join(d, "generated", "gen.py"),
                      "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loophaltignore"), "wb") as fh:
                fh.write(b"# ignore generated output\r\n"
                         b"\r\n"
                         b"skipme.py\r\n"
                         b"# vendored files\r\n"
                         b"\r\n"
                         b"*.min.js\r\n"
                         b"generated/\r\n")
            proc, data = run_scan_full(d)
            self.assertIsNotNone(
                data, "CRLF .loophaltignore stopped the JSON report")
            self.assertNotIn("Traceback", proc.stderr,
                             "CRLF .loophaltignore crashed the scan")
            self.assertEqual(proc.returncode, 1)
            paths = {f["path"] for f in data["findings"]}
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing under CRLF .loophaltignore")
            self.assertFalse(
                any("skipme.py" in p or "app.min.js" in p or
                    "generated" in p for p in paths),
                f"ignored files still scanned: {sorted(paths)}")
            self.assertEqual(data["summary"]["ignored"], 3,
                             "JSON summary should count the 3 ignored "
                             "files under a CRLF ignore file")

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(d, ".loophaltignore"), "w") as fh:
                fh.write("skipme.py\nno-such-file.py\n")
            proc, data = run_scan_full(d)
            self.assertIsNotNone(
                data, "nonexistent ignore pattern stopped the report")
            self.assertNotIn("Traceback", proc.stderr,
                             "nonexistent ignore pattern crashed the "
                             "scan")
            paths = {f["path"] for f in data["findings"]}
            self.assertTrue(
                any(p.endswith("app.py") for p in paths),
                "app.py findings missing with a nonexistent pattern")
            self.assertFalse(
                any("skipme.py" in p for p in paths),
                "skipme.py was not ignored")
            self.assertEqual(data["summary"]["ignored"], 1,
                             "a pattern naming no file must not inflate "
                             "the ignored count")

    def test_baseline_edge_cases(self):
        """Issue #51: a baseline whose entries miss keys exits 2 with
        a clear 'cannot read baseline' message and no traceback,
        while extra keys in entries (or at the top level) are ignored
        and suppression still works."""
        target = os.path.join(FIX, "py_vuln.py")
        missing_key_cases = [
            ("entry missing path and snippet",
             [{"rule_id": "SEC001"}]),
            ("entry missing rule_id",
             [{"path": "py_vuln.py", "snippet": "x"}]),
        ]
        for label, entries in missing_key_cases:
            with self.subTest(case=label):
                with tempfile.NamedTemporaryFile(
                        suffix=".json", delete=False, mode="w") as tmp:
                    json.dump({"tool": "loophalt", "version": "1.2.0",
                               "entries": entries}, tmp)
                    base = tmp.name
                try:
                    proc = subprocess.run(
                        [sys.executable, SCANNER, "scan", target,
                         "--baseline", base, "--no-color"],
                        capture_output=True, text=True, cwd=ROOT)
                    self.assertEqual(proc.returncode, 2,
                                     f"{label}: bad baseline did not "
                                     f"exit 2")
                    self.assertIn("cannot read baseline", proc.stderr,
                                  f"{label}: no clear baseline error")
                    self.assertNotIn("Traceback", proc.stderr,
                                     f"{label}: bad baseline crashed "
                                     f"with a traceback")
                finally:
                    os.unlink(base)

        # Sourcery follow-up to PRs #65/#67: malformed baseline shapes
        # (a top-level array, a non-list "entries", a non-object entry)
        # must exit 2 with a clear message, not a traceback.
        malformed_shape_cases = [
            ("top-level JSON array", '["SEC001"]'),
            ("entries as a string",
             json.dumps({"tool": "loophalt", "version": "1.2.0",
                         "format": 2, "entries": "x"})),
            ("entries holding a number",
             json.dumps({"tool": "loophalt", "version": "1.2.0",
                         "format": 2, "entries": [123]})),
        ]
        for label, content in malformed_shape_cases:
            with self.subTest(case=label):
                with tempfile.NamedTemporaryFile(
                        suffix=".json", delete=False, mode="w") as tmp:
                    tmp.write(content)
                    base = tmp.name
                try:
                    proc = subprocess.run(
                        [sys.executable, SCANNER, "scan", target,
                         "--baseline", base, "--no-color"],
                        capture_output=True, text=True, cwd=ROOT)
                    self.assertEqual(proc.returncode, 2,
                                     f"{label}: bad baseline did not "
                                     f"exit 2")
                    self.assertIn("cannot read baseline", proc.stderr,
                                  f"{label}: no clear baseline error")
                    self.assertNotIn("Traceback", proc.stderr,
                                     f"{label}: bad baseline crashed "
                                     f"with a traceback")
                finally:
                    os.unlink(base)

        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            for entry in data["entries"]:
                entry["extra_key"] = "ignored"
            data["extra_top_level"] = True
            with open(base, "w") as fh:
                json.dump(data, fh)
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "extra baseline keys broke suppression")
            self.assertEqual(code, 0)

            data["format"] = 3
            with open(base, "w") as fh:
                json.dump(data, fh)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("unsupported baseline format 3", proc.stderr)
            self.assertNotIn("older loophalt", proc.stderr)
        finally:
            os.unlink(base)

    def test_html_report(self):
        with tempfile.NamedTemporaryFile(suffix=".html",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan",
                 os.path.join(FIX, "js_vuln.js"),
                 "--html", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                page = fh.read()
            self.assertIn("Loophalt", page)
            self.assertIn("SEC001", page)
            self.assertNotIn("http://", page.replace(
                "http://www.w3.org", ""),
                "HTML report must not reference external assets")
        finally:
            os.unlink(out)

    def test_html_report_escapes_control_characters(self):
        """A snippet carrying a C0 control lands escaped, never raw (#772).

        Control characters other than tab/LF/CR are parse errors in HTML;
        html.escape leaves them untouched, so the byte used to land raw in
        the <pre> block while the JUnit writer already sanitised it (#204).
        """
        with tempfile.TemporaryDirectory() as work:
            target = os.path.join(work, "ctrl.py")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write('password = "ctrl\x01secret"\n')
            out = os.path.join(work, "out.html")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--html", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out, "rb") as fh:
                page = fh.read()
            raw = [b for b in page
                   if b < 0x20 and b not in (0x09, 0x0a, 0x0d)]
            self.assertEqual(
                raw, [], "HTML report embeds raw control bytes")
            self.assertIn(b"\\x01", page,
                          "the finding must stay visible as an escape")
            self.assertIn(b"ctrl", page,
                          "the snippet text must still be there")

    def test_junit_report(self):
        with tempfile.NamedTemporaryFile(suffix=".xml",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            target = os.path.join(FIX, "js_vuln.js")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--junit", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            suite = ET.parse(out).getroot()
            self.assertEqual(suite.tag, "testsuite")
            cases = suite.findall("testcase")
            _, findings = scan(target)
            self.assertEqual(len(cases), len(findings),
                             "JUnit testcase count != JSON findings count")
            self.assertEqual(suite.get("tests"), str(len(findings)))
            self.assertEqual(suite.get("failures"), str(len(findings)))
            for case in cases:
                failure = case.find("failure")
                self.assertIsNotNone(failure, "testcase has no <failure>")
                self.assertEqual(case.get("classname"),
                                 failure.get("type"))
                self.assertIn(case.get("classname"),
                              failure.get("message"),
                              "failure message must name the rule")
                self.assertIn("[", failure.get("message"),
                              "failure message must include the severity")
            # clean fixture: an empty suite
            with tempfile.NamedTemporaryFile(suffix=".xml",
                                             delete=False) as tmp2:
                clean_out = tmp2.name
            try:
                proc = subprocess.run(
                    [sys.executable, SCANNER, "scan",
                     os.path.join(FIX, "js_clean.js"),
                     "--junit", clean_out, "--no-color"],
                    capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(proc.returncode, 0)
                clean_suite = ET.parse(clean_out).getroot()
                self.assertEqual(clean_suite.get("tests"), "0")
                self.assertEqual(clean_suite.get("failures"), "0")
                self.assertEqual(clean_suite.findall("testcase"), [])
            finally:
                os.unlink(clean_out)
        finally:
            os.unlink(out)

    def test_junit_report_with_control_character_in_source(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "control.py")
            out = os.path.join(d, "report.xml")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("app.run(debug=True)  # \x01 control character\n")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--junit", out, "--no-color", "--fail-on", "medium"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            suite = ET.parse(out).getroot()
            self.assertEqual(suite.get("tests"), "1")
            failure = suite.find("testcase/failure")
            self.assertIn(r"\x01", failure.text)
            self.assertIn("DBG001", failure.get("type"))

    def test_junit_report_escapes_invalid_xml_characters_in_all_fields(self):
        sys.path.insert(0, ROOT)
        import loophalt

        invalid = [chr(n) for n in range(32) if n not in (9, 10, 13)]
        invalid += ["\ud800", "\udfff", "\ufffe", "\uffff"]
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.xml")
            for char in invalid:
                with self.subTest(codepoint=ord(char)):
                    text = "before" + char + "after"
                    finding = loophalt.Finding(text, text, text, text, 7,
                                               text, text, text)
                    original = finding.to_dict()
                    loophalt.write_junit([finding], out)
                    suite = ET.parse(out).getroot()
                    case = suite.find("testcase")
                    failure = case.find("failure")
                    escaped = ("\\x%02x" if ord(char) < 256 else
                               "\\u%04x") % ord(char)
                    safe = "before" + escaped + "after"
                    self.assertEqual(case.get("classname"), safe)
                    self.assertEqual(case.get("name"), safe + ":7")
                    self.assertEqual(failure.get("type"), safe)
                    self.assertEqual(failure.get("message"),
                                     f"[{safe}] {safe}: {safe}")
                    self.assertEqual(failure.text,
                                     f"{safe}:7: {safe}\n{safe}\nFix: {safe}\n{safe}")
                    self.assertEqual(finding.to_dict(), original)

    def test_junit_report_preserves_valid_xml_characters(self):
        sys.path.insert(0, ROOT)
        import loophalt

        text = "\t\n\r <&>\"' café汉字🙂\x7f\x85\ud7ff\ue000\ufffd\U00010000\U0010ffff"
        finding = loophalt.Finding(text, "high", text, text, 7,
                                   text, text, text)
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "report.xml")
            loophalt.write_junit([finding], out)
            case = ET.parse(out).getroot().find("testcase")
            # XML parsers normalize CR to LF (XML spec); ElementTree
            # only escapes CR as &#13; in attributes from Python 3.9,
            # so on 3.8 the round-trip returns \n instead of \r.
            expected = (text if sys.version_info >= (3, 9)
                        else text.replace("\r", "\n"))
            self.assertEqual(case.get("classname"), expected)
            self.assertEqual(case.get("name"), expected + ":7")
            self.assertIn(text.replace("\r", "\n"), case.findtext("failure"))

    def test_gitlab_output(self):
        """--gitlab emits a schema-15.x SAST report (issue #26): one
        vulnerability per finding, stable hashed ids, GitLab severity
        names, rule identifiers and file/start_line locations."""
        target = os.path.join(FIX, "py_vuln.py")
        code, report = scan_gitlab(target)
        self.assertEqual(code, 1)
        self.assertEqual(report["version"], "15.0.0")
        self.assertTrue(report["schema"].endswith(
            "sast-report-format.json"))
        scan_block = report["scan"]
        self.assertEqual(scan_block["type"], "sast")
        self.assertEqual(scan_block["status"], "success")
        self.assertEqual(scan_block["scanner"]["id"], "loophalt")
        self.assertEqual(scan_block["scanner"]["name"], "Loophalt")
        self.assertTrue(scan_block["scanner"]["version"])
        # schema 15.x requires scan.analyzer with id/name/version/
        # vendor, and pins start_time/end_time to
        # yyyy-mm-ddThh:mm:ss with no "Z" or offset suffix
        analyzer = scan_block["analyzer"]
        self.assertEqual(analyzer["id"], "loophalt")
        self.assertEqual(analyzer["name"], "Loophalt")
        self.assertTrue(analyzer["version"])
        self.assertTrue(analyzer["vendor"]["name"])
        ts_pattern = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$"
        self.assertRegex(scan_block["start_time"], ts_pattern)
        self.assertRegex(scan_block["end_time"], ts_pattern)
        _, findings = scan(target)
        vulns = report["vulnerabilities"]
        self.assertEqual(len(vulns), len(findings),
                         "GitLab vulnerability count != JSON findings count")
        expected_sev = {"critical": "Critical", "high": "High",
                        "medium": "Medium"}
        by_key = {(f["rule_id"], f["path"], f["line"]): f
                  for f in findings}
        seen_ids = set()
        for vuln in vulns:
            with self.subTest(vuln=vuln.get("id")):
                for key in ("id", "category", "name", "message",
                            "severity", "scanner", "identifiers",
                            "location"):
                    self.assertIn(key, vuln, f"missing {key}")
                self.assertEqual(vuln["category"], "sast")
                self.assertIn(vuln["severity"],
                              ("Critical", "High", "Medium"))
                self.assertEqual(vuln["scanner"]["id"], "loophalt")
                rule_id = vuln["identifiers"][0]["value"]
                self.assertEqual(
                    vuln["identifiers"][0]["type"], "loophalt_rule")
                self.assertTrue(vuln["identifiers"][0]["url"].endswith(
                    "#rule-" + rule_id.lower()))
                loc = vuln["location"]
                f = by_key[(rule_id, loc["file"], loc["start_line"])]
                self.assertEqual(vuln["severity"],
                                 expected_sev[f["severity"]],
                                 "severity mapping is wrong")
                self.assertTrue(vuln["name"].strip())
                self.assertTrue(vuln["message"].strip())
                # id is the stable hash of rule|path|snippet, with
                # the path root-relative to the working directory
                # (issue #380): the scan runs from ROOT, so an
                # absolute target still hashes its relative path
                key = "|".join((f["rule_id"],
                                os.path.relpath(f["path"], ROOT),
                                f["snippet"]))
                self.assertEqual(
                    vuln["id"],
                    hashlib.sha256(key.encode("utf-8")).hexdigest())
                self.assertNotIn(vuln["id"], seen_ids,
                                 "vulnerability ids must be unique")
                seen_ids.add(vuln["id"])
        # ids are stable across scans
        _, report2 = scan_gitlab(target)
        self.assertEqual(
            {v["id"] for v in report2["vulnerabilities"]}, seen_ids,
            "vulnerability ids must be stable across scans")
        # clean fixture: an empty vulnerabilities list, scan block intact
        clean_code, clean_report = scan_gitlab(
            os.path.join(FIX, "py_clean.py"))
        self.assertEqual(clean_code, 0)
        self.assertEqual(clean_report["vulnerabilities"], [])
        self.assertEqual(clean_report["scan"]["type"], "sast")
        self.assertEqual(clean_report["scan"]["status"], "success")

    def test_gitlab_duplicate_findings_get_unique_ids(self):
        """The same construct flagged on two lines shares a baseline
        key (rule, path, snippet); the report must still give each
        vulnerability a unique id, with the first keeping the plain
        baseline hash and the ids stable across scans."""
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "dup.py")
            with open(target, "w") as fh:
                fh.write("def a(x):\n    eval(x)\n"
                         "def b(x):\n    eval(x)\n")
            code, report = scan_gitlab(target)
            self.assertEqual(code, 1)
            vulns = report["vulnerabilities"]
            self.assertEqual(len(vulns), 2)
            ids = [v["id"] for v in vulns]
            self.assertEqual(len(set(ids)), 2,
                             "duplicate findings share a GitLab id")
            self.assertEqual(
                sorted(v["location"]["start_line"] for v in vulns),
                [2, 4])
            # per-line mapping: the first occurrence (line 2) keeps
            # the plain baseline hash, the duplicate (line 4) hashes
            # the key plus its occurrence rank
            key = "|".join(("EVAL001", target, "eval(x)"))
            by_line = {v["location"]["start_line"]: v["id"]
                       for v in vulns}
            self.assertEqual(
                by_line[2],
                hashlib.sha256(key.encode("utf-8")).hexdigest())
            self.assertEqual(
                by_line[4],
                hashlib.sha256(f"{key}|2".encode("utf-8")).hexdigest())
            # the same line-to-id mapping on a second scan
            _, report2 = scan_gitlab(target)
            self.assertEqual(
                {v["location"]["start_line"]: v["id"]
                 for v in report2["vulnerabilities"]},
                by_line)

    def test_gitlab_ids_stable_across_path_spellings(self):
        """GitLab vulnerability ids do not change with the path
        spelling the scan was invoked with (issue #380): the same
        file scanned by a relative, absolute or `./`-prefixed path
        gets identical ids, and the relative spelling keeps the ids
        it had before the fix (hash of rule|supplied path|snippet),
        so existing GitLab-tracked vulnerabilities survive."""
        rel = os.path.join("tests", "fixtures", "py_vuln.py")
        target = os.path.join(FIX, "py_vuln.py")
        code_rel, report_rel = scan_gitlab(rel)
        code_abs, report_abs = scan_gitlab(target)
        code_dot, report_dot = scan_gitlab("./" + rel)
        self.assertEqual(code_rel, 1)
        self.assertEqual(code_abs, 1)
        self.assertEqual(code_dot, 1)
        ids_rel = {v["id"] for v in report_rel["vulnerabilities"]}
        ids_abs = {v["id"] for v in report_abs["vulnerabilities"]}
        ids_dot = {v["id"] for v in report_dot["vulnerabilities"]}
        self.assertEqual(len(ids_rel), len(report_rel["vulnerabilities"]),
                         "relative-spelling ids are not unique")
        self.assertEqual(ids_rel, ids_abs,
                         "relative and absolute spellings give "
                         "different GitLab ids")
        self.assertEqual(ids_rel, ids_dot,
                         "relative and ./-prefixed spellings give "
                         "different GitLab ids")
        # the relative spelling keeps its pre-fix ids: the id is the
        # hash of rule|supplied path|snippet
        _, findings = scan(rel)
        by_key = {(f["rule_id"], f["path"], f["line"]): f
                  for f in findings}
        for vuln in report_rel["vulnerabilities"]:
            loc = vuln["location"]
            f = by_key[(vuln["identifiers"][0]["value"],
                        loc["file"], loc["start_line"])]
            key = "|".join((f["rule_id"], f["path"], f["snippet"]))
            self.assertEqual(
                vuln["id"],
                hashlib.sha256(key.encode("utf-8")).hexdigest(),
                "relative-spelling GitLab id changed")

    def test_gitlab_writer_accepts_one_shot_iterable(self):
        """write_gitlab materializes findings once: a generator
        input must not silently produce an empty report."""
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "dup.py")
            findings = [
                loophalt.Finding(
                    "EVAL001", "high", "eval of user input", target,
                    line, "eval(x)", "why", "fix")  # loophalt: skip=EVAL001
                for line in (2, 4)]
            out = os.path.join(d, "report.json")
            loophalt.write_gitlab((f for f in findings), out)
            with open(out) as fh:
                report = json.load(fh)
            vulns = report["vulnerabilities"]
            self.assertEqual(len(vulns), 2)
            self.assertEqual(len({v["id"] for v in vulns}), 2)


class TestNosqlPhp(unittest.TestCase):
    """NOSQL001 on PHP: MongoDB library calls only, scalar casts silent."""

    def _nosql_ids(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.php")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    def test_superglobal_operator_injection_flagged(self):
        got = self._nosql_ids(
            "<?php\n"
            "$client = new MongoDB\\Client('mongodb://localhost');\n"
            "$users = $client->app->users;\n"
            "$users->findOne(['user' => $_POST['u']]);\n")
        self.assertIn("NOSQL001", got,
                      f"expected rules not fired: {sorted(['NOSQL001'])} "
                      f"(got {sorted(got)})")

    def test_scalar_cast_variable_not_flagged(self):
        got = self._nosql_ids(
            "<?php\n"
            "use MongoDB\\Collection;\n"
            "$uid = (int) $_GET['id'];\n"
            "$users->find(['_id' => $uid]);\n"
            "$users->find(['_id' => (int) $_GET['id']]);\n")
        self.assertNotIn("NOSQL001", got)

    def test_non_mongo_repository_not_flagged(self):
        got = self._nosql_ids(
            "<?php\n"
            "$repo = $em->getRepository(User::class);\n"
            "$repo->find($_GET['id']);\n")
        self.assertNotIn("NOSQL001", got)


class TestNosqlGo(unittest.TestCase):
    """NOSQL001 on Go (issue #157): mongo-driver queries only, filter
    variables resolved to their last assignment."""

    def _nosql_ids(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.go")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    _IMPORTS = ("package main\n"
                "import (\n"
                "\t\"context\"\n"
                "\t\"net/http\"\n"
                "\t\"go.mongodb.org/mongo-driver/bson\"\n"
                "\t\"go.mongodb.org/mongo-driver/mongo\"\n"
                ")\n"
                "var users *mongo.Collection\n")

    def test_filter_variable_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func login(w http.ResponseWriter, r *http.Request) {\n"
            "\tusername := r.FormValue(\"username\")\n"
            "\tpassword := r.FormValue(\"password\")\n"
            "\tfilter := bson.M{\"username\": username, "
            "\"password\": password}\n"
            "\tusers.FindOne(context.Background(), filter)\n"
            "}\n")
        self.assertIn("NOSQL001", got,
                      f"expected NOSQL001 (got {sorted(got)})")

    def test_inline_tainted_filter_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func searchUsers(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tusers.Find(context.Background(), bson.M{\"name\": q})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_literal_filter_not_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func control(w http.ResponseWriter, r *http.Request) {\n"
            "\tusers.FindOne(context.Background(), "
            "bson.M{\"_id\": \"507f1f77bcf86cd799439011\"})\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)

    def test_rebuilt_filter_not_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func rebuilt(w http.ResponseWriter, r *http.Request) {\n"
            "\tusername := r.FormValue(\"username\")\n"
            "\tfilter := bson.M{\"username\": username}\n"
            "\tfilter = bson.M{\"username\": \"fixed\"}\n"
            "\tusers.FindOne(context.Background(), filter)\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)

    def test_non_mongo_find_not_flagged(self):
        got = self._nosql_ids(
            "package main\n"
            "import \"net/http\"\n"
            "type Repo struct{}\n"
            "func (r *Repo) Find(x interface{}) {}\n"
            "var repo *Repo\n"
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\trepo.Find(q)\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)

    def test_req_receiver_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, req *http.Request) {\n"
            "\tq := req.FormValue(\"q\")\n"
            "\tusers.Find(context.Background(), bson.M{\"name\": q})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_request_receiver_url_query_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, request *http.Request) {\n"
            "\tq := request.URL.Query().Get(\"q\")\n"
            "\tusers.Find(context.Background(), bson.M{\"name\": q})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_url_query_get_inline_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tusers.Find(context.Background(), "
            "bson.M{\"name\": r.URL.Query().Get(\"q\")})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_multiline_filter_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tfilter := bson.M{\n"
            "\t\t\"name\": q,\n"
            "\t}\n"
            "\tusers.Find(context.Background(), filter)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_multiline_call_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tusers.Find(\n"
            "\t\tcontext.Background(),\n"
            "\t\tbson.M{\"name\": q},\n"
            "\t)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_map_index_write_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tfilter := bson.M{}\n"
            "\tfilter[\"name\"] = q\n"
            "\tusers.Find(context.Background(), filter)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_alias_chain_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tf1 := bson.M{\"name\": q}\n"
            "\tf2 := f1\n"
            "\tusers.Find(context.Background(), f2)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_conditional_taint_retained(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request, "
            "cond bool) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tfilter := bson.M{\"name\": q}\n"
            "\tif cond {\n"
            "\t\tfilter = bson.M{\"name\": \"fixed\"}\n"
            "\t}\n"
            "\tusers.Find(context.Background(), filter)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_filter_built_before_reassignment_flagged(self):
        # Taint is read as of the filter's assignment line: a variable
        # reassigned to clean data after the filter was built does not
        # clean the filter.
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tusername := r.FormValue(\"username\")\n"
            "\tfilter := bson.M{\"username\": username}\n"
            "\tusername = \"fixed\"\n"
            "\tusers.FindOne(context.Background(), filter)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_scalar_cast_inline_not_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tusers.FindOne(context.Background(), "
            "bson.M{\"n\": strconv.Atoi(r.FormValue(\"n\"))})\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)

    def test_scalar_cast_var_not_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tn := strconv.Atoi(r.FormValue(\"n\"))\n"
            "\tusers.FindOne(context.Background(), bson.M{\"n\": n})\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)

    def test_find_one_and_update_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tfilter := bson.M{\"name\": q}\n"
            "\tusers.FindOneAndUpdate(context.Background(), filter, "
            "bson.M{\"$set\": bson.M{\"x\": 1}})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_find_one_and_delete_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tusers.FindOneAndDelete(context.Background(), "
            "bson.M{\"name\": q})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_find_one_and_replace_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tusers.FindOneAndReplace(context.Background(), "
            "bson.M{\"name\": q}, bson.M{\"name\": \"x\"})\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_where_in_variable_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tfilter := bson.M{\"$where\": \"this.x > 1\"}\n"
            "\tusers.FindOne(context.Background(), filter)\n"
            "}\n")
        self.assertIn("NOSQL001", got)

    def test_tainted_update_doc_not_flagged(self):
        # Only the filter argument is checked: a tainted update
        # document with a literal filter stays silent.
        got = self._nosql_ids(
            self._IMPORTS +
            "func f(w http.ResponseWriter, r *http.Request) {\n"
            "\tq := r.FormValue(\"q\")\n"
            "\tusers.UpdateOne(context.Background(), "
            "bson.M{\"_id\": \"fixed\"}, "
            "bson.M{\"$set\": bson.M{\"name\": q}})\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)

    def test_cross_function_param_not_flagged(self):
        # A same-named filter tainted in another function must not
        # flag a clean filter parameter here.
        got = self._nosql_ids(
            self._IMPORTS +
            "func a(w http.ResponseWriter, r *http.Request) {\n"
            "\tfilter := bson.M{\"u\": r.FormValue(\"u\")}\n"
            "\t_ = filter\n"
            "}\n"
            "func b(filter bson.M) {\n"
            "\tusers.FindOne(context.Background(), filter)\n"
            "}\n")
        self.assertNotIn("NOSQL001", got)


class TestNosqlCs(unittest.TestCase):
    """NOSQL001 on C# (issue #473): MongoDB.Driver queries only."""

    def _nosql_ids(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.cs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    _IMPORTS = ("using MongoDB.Bson;\n"
                "using MongoDB.Driver;\n"
                "var client = new MongoClient(\"mongodb://localhost\");\n"
                "var users = client.GetDatabase(\"app\")"
                ".GetCollection<User>(\"users\");\n")

    def test_bson_document_parse_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "var found = users.Find(BsonDocument.Parse("
            "Request.Query[\"filter\"])).FirstOrDefault();\n")
        self.assertIn("NOSQL001", got,
                      f"expected NOSQL001 (got {sorted(got)})")

    def test_builders_filter_tainted_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "var id = Request.Query[\"id\"];\n"
            "var byId = users.Find(Builders<User>.Filter"
            ".Eq(u => u.Id, id)).FirstOrDefault();\n")
        self.assertIn("NOSQL001", got)

    def test_update_one_tainted_filter_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "var id = Request.Query[\"id\"];\n"
            "users.UpdateOne(Builders<User>.Filter"
            ".Eq(u => u.Id, id), "
            "Builders<User>.Update.Set(u => u.Name, \"x\"));\n")
        self.assertIn("NOSQL001", got)

    def test_literal_filter_not_flagged(self):
        got = self._nosql_ids(
            self._IMPORTS +
            "var safe = users.Find(Builders<User>.Filter"
            ".Eq(u => u.Id, \"507f1f77bcf86cd799439011\"))"
            ".FirstOrDefault();\n")
        self.assertNotIn("NOSQL001", got)

    def test_no_driver_reference_not_flagged(self):
        got = self._nosql_ids(
            "var id = Request.Query[\"id\"];\n"
            "var repo = new Repo();\n"
            "var found = repo.Find(id);\n")
        self.assertNotIn("NOSQL001", got)


class TestLog001Cs(unittest.TestCase):
    """LOG001 on C# (issue #590): ILogger / Serilog calls writing a
    password/token/secret to the log."""

    def _log_findings(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.cs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "LOG001"]

    def test_ilogger_password_flagged_medium(self):
        got = self._log_findings(
            '_logger.LogInformation('
            '"User login with password {Password}", password);\n')
        self.assertEqual([f["severity"] for f in got], ["medium"],
                         f"expected one medium LOG001 (got {got})")

    def test_serilog_token_flagged(self):
        got = self._log_findings(
            'Log.Warning("Auth token {Token} rejected", token);\n')
        self.assertEqual(len(got), 1,
                         f"expected one LOG001 (got {got})")

    def test_interpolated_secret_flagged(self):
        got = self._log_findings(
            '_logger.LogError($"login failed for {password}");\n')
        self.assertEqual(len(got), 1,
                         f"expected one LOG001 (got {got})")

    def test_non_sensitive_value_not_flagged(self):
        got = self._log_findings(
            '_logger.LogInformation('
            '"User {User} logged in", username);\n')
        self.assertEqual(got, [])

    def test_sensitive_word_in_message_only_not_flagged(self):
        # The word "password" in the message template alone, with no
        # sensitive value logged, is not a leak.
        got = self._log_findings(
            '_logger.LogInformation("Password reset requested");\n')
        self.assertEqual(got, [])


class TestDeser004Cs(unittest.TestCase):
    """DESER004 on C# (issue #505): every unsafe .NET deserializer,
    not just BinaryFormatter."""

    def _deser_findings(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.cs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "DESER004"]

    def test_net_data_contract_serializer_flagged_high(self):
        got = self._deser_findings(
            "var obj = new NetDataContractSerializer()"
            ".ReadObject(Request.InputStream);\n")
        self.assertEqual([f["severity"] for f in got], ["high"],
                         f"expected one high DESER004 (got {got})")

    def test_los_formatter_viewstate_flagged_high(self):
        got = self._deser_findings(
            "var obj = new LosFormatter()"
            ".Deserialize(Request[\"viewstate\"]);\n")
        self.assertEqual([f["severity"] for f in got], ["high"],
                         f"expected one high DESER004 (got {got})")

    def test_soap_formatter_variable_flagged_high(self):
        got = self._deser_findings(
            "var soap = new SoapFormatter();\n"
            "var stream = Request.Body;\n"
            "var obj = soap.Deserialize(stream);\n")
        self.assertEqual([f["severity"] for f in got], ["high"],
                         f"expected one high DESER004 (got {got})")

    def test_dynamic_data_flagged_medium(self):
        got = self._deser_findings(
            "var data = File.ReadAllBytes(\"data.bin\");\n"
            "var obj = new LosFormatter()"
            ".Deserialize(new MemoryStream(data));\n")
        self.assertEqual([f["severity"] for f in got], ["medium"],
                         f"expected one medium DESER004 (got {got})")

    def test_constant_payload_not_flagged(self):
        got = self._deser_findings(
            "var obj = new LosFormatter().Deserialize(\"aGVsbG8=\");\n")
        self.assertEqual(got, [])

    def test_safe_serializer_not_flagged(self):
        got = self._deser_findings(
            "var stream = Request.Body;\n"
            "var user = JsonSerializer.Deserialize<User>(stream);\n")
        self.assertEqual(got, [])


class TestXpath001(unittest.TestCase):
    """XPATH001 (issue #161): XPath injection via user input in queries
    (Python lxml, JS document.evaluate, PHP DOMXPath::query, Ruby
    Nokogiri — issue #357)."""

    def _xpath_ids(self, source, suffix):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app" + suffix)
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    def test_py_concat_flagged(self):
        got = self._xpath_ids(
            "from lxml import etree\n"
            "username = request.args.get(\"user\")\n"
            "tree = etree.parse(\"users.xml\")\n"
            "result = tree.xpath(\"//user[username/text()='\" + username + \"']/email/text()\")\n",
            ".py")
        self.assertIn("XPATH001", got)

    def test_py_fstring_and_tainted_var_flagged(self):
        got = self._xpath_ids(
            "from lxml import etree\n"
            "username = request.args.get(\"user\")\n"
            "tree = etree.parse(\"users.xml\")\n"
            "a = tree.xpath(f\"//user[username/text()='{username}']/email/text()\")\n"
            "b = tree.xpath(username)\n",
            ".py")
        self.assertIn("XPATH001", got)

    def test_py_literal_and_bound_var_silent(self):
        got = self._xpath_ids(
            "from lxml import etree\n"
            "username = request.args.get(\"user\")\n"
            "tree = etree.parse(\"users.xml\")\n"
            "a = tree.xpath(\"//user[username/text()='alice']/email/text()\")\n"
            "b = tree.xpath(\"//user[username/text()=$u]/email/text()\", u=username)\n",
            ".py")
        self.assertNotIn("XPATH001", got)

    def test_py_no_lxml_import_silent(self):
        # A .xpath( call with no lxml import is not an lxml sink.
        got = self._xpath_ids(
            "username = request.args.get(\"user\")\n"
            "result = tree.xpath(\"//user[username/text()='\" + username + \"']/email/text()\")\n",
            ".py")
        self.assertNotIn("XPATH001", got)

    def test_js_evaluate_concat_flagged_literal_silent(self):
        got = self._xpath_ids(
            "const user = req.query.user;\n"
            "document.evaluate(\"//user[username='\" + user + \"']/email\", document, null, XPathResult.ANY_TYPE, null);\n",
            ".js")
        self.assertIn("XPATH001", got)
        got = self._xpath_ids(
            "document.evaluate(\"//user[username='alice']/email\", document, null, XPathResult.ANY_TYPE, null);\n",
            ".js")
        self.assertNotIn("XPATH001", got)

    def test_php_domxpath_flagged_and_not_sqli004(self):
        got = self._xpath_ids(
            "<?php\n"
            "$user = $_GET['user'];\n"
            "$doc = new DOMDocument();\n"
            "$doc->load('users.xml');\n"
            "$xpath = new DOMXPath($doc);\n"
            "$result = $xpath->query(\"//user[username='\" . $user . \"']/email\");\n",
            ".php")
        self.assertIn("XPATH001", got)
        self.assertNotIn("SQLI004", got)

    def test_php_domxpath_literal_silent(self):
        got = self._xpath_ids(
            "<?php\n"
            "$doc = new DOMDocument();\n"
            "$doc->load('users.xml');\n"
            "$xpath = new DOMXPath($doc);\n"
            "$safe = $xpath->query(\"//user[username='alice']/email\");\n",
            ".php")
        self.assertNotIn("XPATH001", got)
        self.assertNotIn("SQLI004", got)

    def test_php_non_domxpath_query_still_sqli004(self):
        # The SQLI004 exclusion must only cover DOMXPath receivers.
        got = self._xpath_ids(
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$result = $db->query(\"SELECT * FROM users WHERE id = \" . $id);\n",
            ".php")
        self.assertIn("SQLI004", got)
        self.assertNotIn("XPATH001", got)

    def test_php_sqli004_fires_alongside_domxpath_same_line(self):
        # Regression (PR #276 review): the DOMXPath exclusion is scoped
        # to the DOMXPath sink call, so a mysqli_query SQLi sharing the
        # line with a literal DOMXPath query must still fire SQLI004.
        got = self._xpath_ids(
            "<?php\n"
            "$doc = new DOMDocument();\n"
            "$doc->load('users.xml');\n"
            "$xp = new DOMXPath($doc);\n"
            "mysqli_query($db, \"SELECT * FROM users WHERE id=\" . $_GET['id']); $xp->query(\"//user\");\n",
            ".php")
        self.assertIn("SQLI004", got)
        self.assertNotIn("XPATH001", got)

    def test_php_db_query_after_domxpath_same_line(self):
        # Same scoping, other order: a literal DOMXPath query first on
        # the line must not hide a database ->query() after it.
        got = self._xpath_ids(
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$doc = new DOMDocument();\n"
            "$doc->load('users.xml');\n"
            "$xp = new DOMXPath($doc);\n"
            "$xp->query(\"//user\"); $db->query(\"SELECT * FROM users WHERE id = \" . $id);\n",
            ".php")
        self.assertIn("SQLI004", got)
        self.assertNotIn("XPATH001", got)

    def test_php_xpath_fires_after_db_query_same_line(self):
        # Mirror case: a literal database ->query() first on the line
        # must not hide a DOMXPath injection after it.
        got = self._xpath_ids(
            "<?php\n"
            "$user = $_GET['user'];\n"
            "$doc = new DOMDocument();\n"
            "$doc->load('users.xml');\n"
            "$xp = new DOMXPath($doc);\n"
            "$db->query(\"SELECT * FROM users WHERE id = 1\"); $xp->query(\"//user[username='\" . $user . \"']/email\");\n",
            ".php")
        self.assertIn("XPATH001", got)
        self.assertNotIn("SQLI004", got)

    def test_rb_issue_example_flagged(self):
        # The issue's vulnerable example, verbatim.
        got = self._xpath_ids(
            "require 'nokogiri'\n"
            "doc = Nokogiri::XML(File.read('users.xml'))\n"
            "q = params[:q]\n"
            "results = doc.xpath(\"//user[name='#{q}']\")\n",
            ".rb")
        self.assertIn("XPATH001", got)

    def test_rb_issue_clean_example_silent(self):
        # The issue's clean example, verbatim.
        got = self._xpath_ids(
            "require 'nokogiri'\n"
            "doc = Nokogiri::XML(File.read('users.xml'))\n"
            "results = doc.xpath(\"//user[@role='admin']\")\n",
            ".rb")
        self.assertNotIn("XPATH001", got)

    def test_rb_all_sinks_flagged(self):
        got = self._xpath_ids(
            "require 'nokogiri'\n"
            "doc = Nokogiri::XML(File.read('users.xml'))\n"
            "q = params[:q]\n"
            "a = doc.xpath(q)\n"
            "b = doc.xpath(\"//user[name='\" + q + \"']\")\n"
            "c = doc.search(\"//user[name='#{q}']\")\n"
            "d = doc.at_xpath(\"//user[name='#{params[:q]}']\")\n"
            "e = doc.at(\"//user[name='#{q}']\")\n",
            ".rb")
        self.assertIn("XPATH001", got)

    def test_rb_single_quoted_interp_silent(self):
        # '#{...}' in a single-quoted literal is plain text.
        got = self._xpath_ids(
            "require 'nokogiri'\n"
            "doc = Nokogiri::XML(File.read('users.xml'))\n"
            "q = params[:q]\n"
            "results = doc.xpath('//user[name=\'#{q}\']')\n",
            ".rb")
        self.assertNotIn("XPATH001", got)

    def test_rb_no_nokogiri_silent(self):
        # A .xpath( call with no Nokogiri usage is not a Nokogiri sink.
        got = self._xpath_ids(
            "q = params[:q]\n"
            "results = doc.xpath(\"//user[name='#{q}']\")\n",
            ".rb")
        self.assertNotIn("XPATH001", got)

    def test_rb_ldap_search_not_xpath(self):
        # .search is a generic name: Net::LDAP#search must not fire
        # XPATH001 even in a file that also uses Nokogiri.
        got = self._xpath_ids(
            "require 'nokogiri'\n"
            "doc = Nokogiri::XML(File.read('users.xml'))\n"
            "ldap = Net::LDAP.new(host: 'ldap.example.com')\n"
            "ldap.search(filter: \"(uid=#{params[:user]})\")\n",
            ".rb")
        self.assertNotIn("XPATH001", got)

    def test_ruby_xpath001_fixture_lines(self):
        """Issue #357: every XPATH001-marked line in ruby_vuln.rb fires
        XPATH001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        xpath_lines = {f["line"] for f in findings
                       if f["rule_id"] == "XPATH001"}
        with open(os.path.join(FIX, "ruby_vuln.rb"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# XPATH001" in line
        }
        self.assertEqual(
            xpath_lines, expected_lines,
            "XPATH001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - xpath_lines)}, "
            f"extra {sorted(xpath_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "XPATH001"}, {"high"})


class TestLdapCs(unittest.TestCase):
    """LDAP001 on C# (issue #569): DirectorySearcher.Filter built from
    user input, plus the SearchRequest filter argument."""

    def _ldap_ids(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.cs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    def _ldap_findings(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.cs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "LDAP001"]

    _IMPORTS = ("using System.DirectoryServices;\n"
                "using System.DirectoryServices.Protocols;\n")

    def test_issue_fixture_flagged_with_taint(self):
        # The issue's exact fixture: concat of a Request.Query value
        # into .Filter fires LDAP001 (high) with a taint note.
        got = self._ldap_findings(
            self._IMPORTS +
            "var uid = Request.Query[\"uid\"];\n"
            "using var searcher = new DirectorySearcher(entry);\n"
            "searcher.Filter = \"(uid=\" + uid + \")\";\n"
            "var result = searcher.FindOne();\n")
        self.assertEqual(len(got), 1,
                         f"expected exactly one LDAP001 (got {got})")
        self.assertEqual(got[0]["severity"], "high")
        self.assertIn("uid", got[0].get("taint_flow") or "",
                      f"expected a taint note naming uid (got {got[0]})")

    def test_interpolated_and_formatted_flagged(self):
        got = self._ldap_ids(
            self._IMPORTS +
            "var uid = Request.Query[\"uid\"];\n"
            "using var searcher = new DirectorySearcher(entry);\n"
            "searcher.Filter = $\"(uid={uid})\";\n")
        self.assertIn("LDAP001", got)
        got = self._ldap_ids(
            self._IMPORTS +
            "var uid = Request.Query[\"uid\"];\n"
            "using var searcher = new DirectorySearcher(entry);\n"
            "searcher.Filter = string.Format(\"(uid={0})\", uid);\n")
        self.assertIn("LDAP001", got)

    def test_search_request_filter_flagged(self):
        # System.DirectoryServices.Protocols: the filter is the 2nd
        # argument of new SearchRequest(dn, filter, scope, attrs).
        got = self._ldap_ids(
            self._IMPORTS +
            "var uid = Request.Query[\"uid\"];\n"
            "var req = new SearchRequest(\"dc=example,dc=com\", "
            "\"(uid=\" + uid + \")\", SearchScope.Subtree, null);\n")
        self.assertIn("LDAP001", got)

    def test_static_filter_silent(self):
        got = self._ldap_ids(
            self._IMPORTS +
            "using var searcher = new DirectorySearcher(entry);\n"
            "searcher.Filter = \"(objectClass=user)\";\n"
            "var result = searcher.FindOne();\n")
        self.assertNotIn("LDAP001", got)

    def test_no_directoryservices_silent(self):
        # A .Filter = assignment in a file with no DirectoryServices
        # usage is not an LDAP sink — .Filter exists on other types.
        got = self._ldap_ids(
            "var uid = Request.Query[\"uid\"];\n"
            "var searcher = new Searcher();\n"
            "searcher.Filter = \"(uid=\" + uid + \")\";\n")
        self.assertNotIn("LDAP001", got)

    def test_search_request_static_filter_silent(self):
        got = self._ldap_ids(
            self._IMPORTS +
            "var req = new SearchRequest(\"dc=example,dc=com\", "
            "\"(objectClass=user)\", SearchScope.Subtree, null);\n")
        self.assertNotIn("LDAP001", got)

    def test_sink_in_comment_or_string_silent(self):
        got = self._ldap_ids(
            self._IMPORTS +
            "// searcher.Filter = \"(uid=\" + uid + \")\";\n"
            "var note = \"searcher.Filter = \\\"(uid=*)\\\"\";\n")
        self.assertNotIn("LDAP001", got)

    def test_cs_ldap001_fixture_lines(self):
        """Issue #569: every LDAP001-marked line in cs_vuln.cs fires
        LDAP001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "cs_vuln.cs"))
        ldap_lines = {f["line"] for f in findings
                      if f["rule_id"] == "LDAP001"}
        with open(os.path.join(FIX, "cs_vuln.cs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// LDAP001" in line
        }
        self.assertEqual(
            ldap_lines, expected_lines,
            "LDAP001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - ldap_lines)}, "
            f"extra {sorted(ldap_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "LDAP001"}, {"high"})


class TestLdapRs(unittest.TestCase):
    """LDAP001 on Rust (issue #707): ldap3 .search / .search_ext with a
    filter built from user input."""

    def _ldap_ids(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.rs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return rule_ids(findings)

    def _ldap_findings(self, source):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app.rs")
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "LDAP001"]

    _IMPORTS = "use ldap3::{LdapConn, Scope};\n"

    def test_issue_fixture_flagged_with_taint(self):
        # The issue's exact fixture: format! of a tainted username into
        # the filter (multi-line call) fires LDAP001 (high) with a
        # taint note. The finding lands on the `.search(` line.
        got = self._ldap_findings(
            self._IMPORTS +
            "async fn lookup(conn: &mut LdapConn) {\n"
            "    let username = std::env::args().nth(1).unwrap();\n"
            "    let (rs, _res) = conn.search(&base, Scope::Subtree,\n"
            "        &format!(\"(uid={})\", username), vec![\"cn\"]).await?;\n"
            "}\n")
        self.assertEqual(len(got), 1,
                         f"expected exactly one LDAP001 (got {got})")
        self.assertEqual(got[0]["severity"], "high")
        self.assertEqual(got[0]["line"], 4)
        self.assertIn("username", got[0].get("taint_flow") or "",
                      f"expected a taint note naming username (got {got[0]})")

    def test_search_ext_and_concat_flagged(self):
        # search_ext with the filter held in a format!-built variable,
        # and a direct concatenation, both fire.
        got = self._ldap_ids(
            self._IMPORTS +
            "async fn lookup(conn: &mut LdapConn) {\n"
            "    let username = std::env::args().nth(1).unwrap();\n"
            "    let filter = format!(\"(uid={})\", username);\n"
            "    let (_rs, _res) = conn.search_ext(&base, Scope::Subtree,\n"
            "        &filter, vec![\"cn\"]).await?;\n"
            "}\n")
        self.assertIn("LDAP001", got)
        got = self._ldap_ids(
            self._IMPORTS +
            "async fn lookup(conn: &mut LdapConn, username: &str) {\n"
            "    let (_rs, _res) = conn.search(&base, Scope::Subtree,\n"
            "        &(\"(uid=\".to_owned() + username + \")\"),\n"
            "        vec![\"cn\"]).await?;\n"
            "}\n")
        self.assertIn("LDAP001", got)

    def test_static_filter_silent(self):
        got = self._ldap_ids(
            self._IMPORTS +
            "async fn lookup(conn: &mut LdapConn) {\n"
            "    let (_rs, _res) = conn.search(&base, Scope::Subtree,\n"
            "        \"(objectClass=user)\", vec![\"cn\"]).await?;\n"
            "}\n")
        self.assertNotIn("LDAP001", got)
        # A static filter held in a variable stays silent too.
        got = self._ldap_ids(
            self._IMPORTS +
            "async fn lookup(conn: &mut LdapConn) {\n"
            "    let filter = \"(objectClass=user)\";\n"
            "    let (_rs, _res) = conn.search_ext(&base, Scope::Subtree,\n"
            "        &filter, vec![\"cn\"]).await?;\n"
            "}\n")
        self.assertNotIn("LDAP001", got)

    def test_no_ldap3_silent(self):
        # A .search( call in a file with no ldap3 usage is not an LDAP
        # sink — .search exists on other types too.
        got = self._ldap_ids(
            "async fn lookup(db: &mut Db) {\n"
            "    let username = std::env::args().nth(1).unwrap();\n"
            "    let (_rs, _res) = db.search(&base, Scope::Subtree,\n"
            "        &format!(\"(uid={})\", username), vec![\"cn\"]).await?;\n"
            "}\n")
        self.assertNotIn("LDAP001", got)

    def test_sink_in_comment_or_string_silent(self):
        got = self._ldap_ids(
            self._IMPORTS +
            "async fn lookup(conn: &mut LdapConn) {\n"
            "    let username = std::env::args().nth(1).unwrap();\n"
            "    // let (_rs, _res) = conn.search(&base, Scope::Subtree, &format!(\"(uid={})\", username), vec![\"cn\"]).await?;\n"
            "    let note = \"conn.search(&base, Scope::Subtree, &format!(\\\"(uid={})\\\", username), vec![\\\"cn\\\"])\";\n"
            "}\n")
        self.assertNotIn("LDAP001", got)

    def test_rs_ldap001_fixture_lines(self):
        """Issue #707: every LDAP001-marked line in rs_vuln.rs fires
        LDAP001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        ldap_lines = {f["line"] for f in findings
                      if f["rule_id"] == "LDAP001"}
        with open(os.path.join(FIX, "rs_vuln.rs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// LDAP001" in line
        }
        self.assertEqual(
            ldap_lines, expected_lines,
            "LDAP001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - ldap_lines)}, "
            f"extra {sorted(ldap_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "LDAP001"}, {"high"})


class TestCookieSecureExplicitOff(unittest.TestCase):
    """COOKIE001 (issue #163): cookies with Secure explicitly disabled
    (secure: false / secure=False / 'secure' => false) must fire, while
    secure: true controls and non-cookie `secure: false` lines stay
    silent. The Python `httponly=False` form of the explicit-off check
    is covered too, since the same branch now accepts `=` separators."""

    def _cookie_findings(self, source, suffix):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app" + suffix)
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "COOKIE001"]

    def test_secure_explicitly_off_js(self):
        got = self._cookie_findings(
            "const express = require('express');\n"
            "const app = express();\n"
            "app.get('/c', (req, res) => {\n"
            "  res.cookie('session', 'abc123', "
            "{ httpOnly: true, secure: false });\n"
            "});\n", ".js")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie Secure explicitly off", 4)])

    def test_secure_explicitly_off_py(self):
        got = self._cookie_findings(
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.route('/c')\n"
            "def cookies():\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('session', 'abc123', "
            "httponly=True, secure=False)\n"
            "    return resp\n", ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie Secure explicitly off", 6)])

    def test_secure_explicitly_off_php(self):
        got = self._cookie_findings(
            "<?php\n"
            "setcookie('session', $sid, "
            "['httponly' => true, 'secure' => false]);\n", ".php")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie Secure explicitly off", 2)])

    def test_secure_true_controls_stay_silent(self):
        for source, suffix in (
                ("const express = require('express');\n"
                 "const app = express();\n"
                 "app.get('/c', (req, res) => {\n"
                 "  res.cookie('session', 'abc123', "
                 "{ httpOnly: true, secure: true, sameSite: 'lax' });\n"
                 "});\n", ".js"),
                ("from flask import Flask, make_response\n"
                 "app = Flask(__name__)\n"
                 "@app.route('/c')\n"
                 "def cookies():\n"
                 "    resp = make_response('ok')\n"
                 "    resp.set_cookie('session', 'abc123', "
                 "httponly=True, secure=True, samesite='Lax')\n"
                 "    return resp\n", ".py"),
                ("<?php\n"
                 "setcookie('session', $sid, "
                 "['httponly' => true, 'secure' => true, "
                 "'samesite' => 'Lax']);\n", ".php")):
            with self.subTest(suffix=suffix):
                self.assertEqual(self._cookie_findings(source, suffix), [])

    def test_secure_false_off_cookie_line_stays_silent(self):
        got = self._cookie_findings(
            "const opts = { secure: false };\n", ".js")
        self.assertEqual(got, [])

    def test_rails_cookies_issue_209(self):
        """COOKIE001 (issue #209): Rails cookies[...] assignments fire
        when HttpOnly/Secure are explicitly off or never mentioned,
        for plain, signed, encrypted and permanent jars."""
        got = self._cookie_findings(
            "cookies[:session] = { value: token, httponly: false, "
            "secure: false }\n"
            "cookies[:prefs] = params[:prefs]\n"
            "cookies[:remember] = { value: user.id, httponly: false }\n"
            "cookies.signed[:auth] = { value: token, secure: false }\n"
            "cookies.encrypted[:secret] = { value: token }\n"
            "cookies.permanent[:theme] = { value: theme }\n",
            ".rb")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie HttpOnly explicitly off", 1),
                          ("Cookie set without HttpOnly flag", 2),
                          ("Cookie set without SameSite flag", 2),
                          ("Cookie HttpOnly explicitly off", 3),
                          ("Cookie Secure explicitly off", 4),
                          ("Cookie set without HttpOnly flag", 5),
                          ("Cookie set without SameSite flag", 5),
                          ("Cookie set without HttpOnly flag", 6),
                          ("Cookie set without SameSite flag", 6)])

    def test_rails_cookie_reads_stay_silent(self):
        """COOKIE001 (issue #209): plain cookie reads are not writes —
        `token = cookies[:session]`, `if cookies[:remember]` and
        `session_id = cookies.encrypted[:token]` must stay silent,
        as must comparisons and deletes."""
        got = self._cookie_findings(
            "token = cookies[:session]\n"
            "if cookies[:remember]\n"
            "  puts 'remember me'\n"
            "end\n"
            "session_id = cookies.encrypted[:token]\n"
            "if cookies[:session] == 'abc'\n"
            "  puts 'match'\n"
            "end\n"
            "cookies.delete(:session)\n",
            ".rb")
        self.assertEqual(got, [])

    def test_rails_cookies_fully_flagged_stay_silent(self):
        """COOKIE001 (issue #209): a Rails cookie with HttpOnly,
        Secure and SameSite all set stays silent (plain and signed)."""
        got = self._cookie_findings(
            "cookies[:session] = { value: token, httponly: true, "
            "secure: true, same_site: :lax }\n"
            "cookies.signed[:auth] = { value: token, httponly: true, "
            "secure: true, same_site: :lax }\n",
            ".rb")
        self.assertEqual(got, [])

    def test_httponly_explicitly_off_py(self):
        got = self._cookie_findings(
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.route('/c')\n"
            "def cookies():\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('session', 'abc123', "
            "httponly=False, secure=True)\n"
            "    return resp\n", ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie HttpOnly explicitly off", 6)])


class TestCookieSameSite(unittest.TestCase):
    """COOKIE001 (issue #477): a cookie set with HttpOnly and Secure
    but no SameSite must fire, while an explicit SameSite stays
    silent; SameSite=None without Secure fires, with Secure it stays
    silent."""

    def _cookie_findings(self, source, suffix):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app" + suffix)
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "COOKIE001"]

    def test_missing_samesite_py(self):
        got = self._cookie_findings(
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.route('/c')\n"
            "def cookies():\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('session', token, "
            "httponly=True, secure=True)\n"
            "    return resp\n", ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie set without SameSite flag", 6)])

    def test_missing_samesite_js(self):
        got = self._cookie_findings(
            "const express = require('express');\n"
            "const app = express();\n"
            "app.get('/c', (req, res) => {\n"
            "  res.cookie('session', 'abc123', "
            "{ httpOnly: true, secure: true });\n"
            "});\n", ".js")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie set without SameSite flag", 4)])

    def test_missing_samesite_php(self):
        got = self._cookie_findings(
            "<?php\n"
            "setcookie('session', $sid, "
            "['httponly' => true, 'secure' => true]);\n", ".php")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie set without SameSite flag", 2)])

    def test_samesite_none_without_secure_py(self):
        got = self._cookie_findings(
            "from flask import Flask, make_response\n"
            "app = Flask(__name__)\n"
            "@app.route('/c')\n"
            "def cookies():\n"
            "    resp = make_response('ok')\n"
            "    resp.set_cookie('session', token, "
            "httponly=True, samesite='None')\n"
            "    return resp\n", ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie set with SameSite=None without "
                           "Secure flag", 6)])

    def test_samesite_none_without_secure_php(self):
        got = self._cookie_findings(
            "<?php\n"
            "setcookie('session', $sid, "
            "['httponly' => true, 'samesite' => 'None']);\n", ".php")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie set with SameSite=None without "
                           "Secure flag", 2)])

    def test_samesite_none_without_secure_js(self):
        got = self._cookie_findings(
            "const express = require('express');\n"
            "const app = express();\n"
            "app.get('/c', (req, res) => {\n"
            "  res.cookie('session', 'abc123', "
            "{ httpOnly: true, sameSite: 'none' });\n"
            "});\n", ".js")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Cookie set with SameSite=None without "
                           "Secure flag", 4)])

    def test_samesite_present_stays_silent(self):
        for source, suffix in (
                ("from flask import Flask, make_response\n"
                 "app = Flask(__name__)\n"
                 "@app.route('/c')\n"
                 "def cookies():\n"
                 "    resp = make_response('ok')\n"
                 "    resp.set_cookie('session', token, "
                 "httponly=True, secure=True, samesite='Lax')\n"
                 "    return resp\n", ".py"),
                ("from flask import Flask, make_response\n"
                 "app = Flask(__name__)\n"
                 "@app.route('/c')\n"
                 "def cookies():\n"
                 "    resp = make_response('ok')\n"
                 "    resp.set_cookie('session', token, "
                 "httponly=True, secure=True, samesite='None')\n"
                 "    return resp\n", ".py"),
                ("const express = require('express');\n"
                 "const app = express();\n"
                 "app.get('/c', (req, res) => {\n"
                 "  res.cookie('session', 'abc123', "
                 "{ httpOnly: true, secure: true, sameSite: 'none' });\n"
                 "});\n", ".js"),
                ("<?php\n"
                 "setcookie('session', $sid, "
                 "['httponly' => true, 'secure' => true, "
                 "'samesite' => 'None']);\n", ".php")):
            with self.subTest(suffix=suffix):
                self.assertEqual(self._cookie_findings(source, suffix), [])


class TestLog002(unittest.TestCase):
    """LOG002 (issue #572): user input concatenated or interpolated
    into a log message fires (medium, CWE-117) with a taint note;
    a %-args call, a structured extra={...} field, a bare variable
    and a value sanitised on a nearby line stay silent."""

    def _log_findings(self, source, suffix):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "app" + suffix)
            with open(path, "w") as fh:
                fh.write(source)
            _, findings = scan(path)
        return [f for f in findings if f["rule_id"] == "LOG002"]

    def test_py_concat_and_fstring_fire(self):
        got = self._log_findings(
            "import logging\n"
            "from flask import request\n"
            "username = request.form[\"username\"]\n"
            "logging.info(\"Login attempt for user: \" + username)\n"
            "logging.info(f\"Login attempt for user: {username}\")\n"
            "logging.info(\"Login attempt for user: %s\" % username)\n",
            ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 4),
                          ("Log injection via unsanitised user input", 5),
                          ("Log injection via unsanitised user input", 6)])
        self.assertEqual(got[0]["severity"], "medium")
        self.assertEqual(got[0]["cwe"], "CWE-117")
        self.assertIn("request.form[\"username\"] -> username",
                      got[0]["taint_flow"])

    def test_py_percent_args_structured_and_bare_stay_silent(self):
        got = self._log_findings(
            "import logging\n"
            "from flask import request\n"
            "username = request.form[\"username\"]\n"
            "logging.info(\"Login attempt for user: %s\", username)\n"
            "logging.info(\"login\", extra={\"user\": username})\n"
            "logging.info(username)\n",
            ".py")
        self.assertEqual(got, [])

    def test_py_sanitised_stays_silent(self):
        got = self._log_findings(
            "import logging, re\n"
            "from flask import request\n"
            "username = request.form[\"username\"]\n"
            "clean = username.replace(\"\\n\", \"\")\n"
            "logging.info(\"Login attempt for user: \" + clean)\n"
            "scrubbed = re.sub(r\"[\\r\\n]\", \"\", username)\n"
            "logging.info(\"Login attempt for user: \" + scrubbed)\n"
            "if username not in [\"alice\", \"bob\"]:\n"
            "    raise ValueError(\"unknown user\")\n"
            "logging.info(\"Login attempt for user: \" + username)\n",
            ".py")
        self.assertEqual(got, [])

    def test_py_sanitised_then_retainted_fires(self):
        got = self._log_findings(
            "import logging\n"
            "from flask import request\n"
            "username = request.form[\"username\"]\n"
            "clean = username.replace(\"\\n\", \"\")\n"
            "logging.info(\"Login attempt for user: \" + clean)\n"
            "username = request.form[\"username\"]\n"
            "logging.info(\"Login attempt for user: \" + username)\n",
            ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 7)])

    def test_py_prebuilt_message_fires(self):
        got = self._log_findings(
            "import logging\n"
            "from flask import request\n"
            "username = request.form[\"username\"]\n"
            "msg = \"Login attempt for user: \" + username\n"
            "logging.info(msg)\n",
            ".py")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 5)])

    def test_py_commented_sink_stays_silent(self):
        got = self._log_findings(
            "import logging\n"
            "from flask import request\n"
            "username = request.form[\"username\"]\n"
            "# logging.info(\"Login attempt for user: \" + username)\n",
            ".py")
        self.assertEqual(got, [])

    def test_js_concat_and_template_fire(self):
        got = self._log_findings(
            "function login(req) {\n"
            "  const username = req.query.username;\n"
            "  console.log('Login attempt for user: ' + username);\n"
            "  console.log(`Login attempt for user: ${username}`);\n"
            "  console.log('Login attempt for user: %s', username);\n"
            "}\n",
            ".js")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 3),
                          ("Log injection via unsanitised user input", 4)])

    def test_go_concat_fires_percent_args_silent(self):
        got = self._log_findings(
            "package main\n"
            "import (\n"
            "  \"log\"\n"
            "  \"net/http\"\n"
            ")\n"
            "func login(w http.ResponseWriter, r *http.Request) {\n"
            "  username := r.FormValue(\"username\")\n"
            "  log.Printf(\"Login attempt for user: \" + username)\n"
            "  log.Printf(\"Login attempt for user: %s\", username)\n"
            "}\n",
            ".go")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 8)])

    def test_php_concat_and_interp_fire_allowlist_silent(self):
        got = self._log_findings(
            "<?php\n"
            "$username = $_GET['username'];\n"
            "error_log(\"Login attempt for user: \" . $username);\n"
            "error_log(\"Login attempt for user: $username\");\n"
            "$cmd = $_POST['cmd'] ?? '';\n"
            "$allowed = ['resize', 'rotate'];\n"
            "if (in_array($cmd, $allowed, true)) {\n"
            "    error_log(\"action: \" . $cmd);\n"
            "}\n",
            ".php")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 3),
                          ("Log injection via unsanitised user input", 4)])

    def test_rb_interp_and_puts_fire(self):
        got = self._log_findings(
            "username = params[:username] # tainted\n"
            "Rails.logger.info(\"Login attempt for user: #{username}\")\n"
            "puts \"Login attempt for user: #{username}\"\n"
            "logger.info(username)\n",
            ".rb")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 2),
                          ("Log injection via unsanitised user input", 3)])

    def test_rb_allowlist_guard_stays_silent(self):
        got = self._log_findings(
            "cmd = params[:cmd] || ''\n"
            "allowed = %w[resize rotate]\n"
            "if allowed.include?(cmd)\n"
            "  puts \"action: #{cmd}\"\n"
            "end\n",
            ".rb")
        self.assertEqual(got, [])

    def test_cs_interp_concat_and_serilog_fire(self):
        got = self._log_findings(
            "public class LoginController {\n"
            "  public void Login() {\n"
            "    var username = Request.Query[\"username\"];\n"
            "    _logger.LogInformation($\"User login: {username}\");\n"
            "    _logger.LogWarning(\"User login: \" + username);\n"
            "    Log.Information($\"Login failed for {username}\");\n"
            "  }\n"
            "}\n",
            ".cs")
        self.assertEqual([(f["title"], f["line"]) for f in got],
                         [("Log injection via unsanitised user input", 4),
                          ("Log injection via unsanitised user input", 5),
                          ("Log injection via unsanitised user input", 6)])
        self.assertEqual(got[0]["severity"], "medium")
        self.assertEqual(got[0]["cwe"], "CWE-117")

    def test_cs_structured_sanitised_and_bare_stay_silent(self):
        got = self._log_findings(
            "public class LoginController {\n"
            "  public void Login() {\n"
            "    var username = Request.Query[\"username\"];\n"
            "    _logger.LogInformation(\"User login: {Username}\","
            " username);\n"
            "    _logger.LogInformation(\"User login: \" + "
            "username.Replace(\"\\n\", \"\"));\n"
            "    _logger.LogInformation(username);\n"
            "  }\n"
            "}\n",
            ".cs")
        self.assertEqual(got, [])


class TestPrecommit(unittest.TestCase):
    """pre-commit hook (issue #53): the hooks file parses, the hook
    entry is executable, and the entry fails on vulnerable fixtures
    while passing clean ones. This is the local simulation of
    `pre-commit try-repo . loophalt --files <fixture>`, since pre-commit
    itself is a dev-side tool and is not installed in CI."""

    HOOKS_FILE = os.path.join(ROOT, ".pre-commit-hooks.yaml")
    ENTRY = os.path.join(ROOT, "scripts", "loophalt-pre-commit.sh")

    def test_hooks_yaml_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed; cannot parse YAML")
        with open(self.HOOKS_FILE) as fh:
            data = yaml.safe_load(fh)
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 1)
        hook = data[0]
        self.assertEqual(hook["id"], "loophalt")
        self.assertEqual(hook["name"], "Loophalt security scan")
        self.assertEqual(hook["language"], "python")
        self.assertEqual(hook["entry"], "loophalt scan")
        for tag in ("javascript", "jsx", "ts", "tsx", "python", "go",
                    "php", "rust", "csharp", "terraform", "yaml", "dockerfile"):
            self.assertIn(tag, hook["types_or"],
                          f"types_or is missing {tag}")

    def test_hooks_yaml_structure_without_yaml(self):
        """The hook definition is present even where PyYAML is missing."""
        with open(self.HOOKS_FILE) as fh:
            text = fh.read()
        for needle in ("id: loophalt", "name: Loophalt security scan",
                       "entry: loophalt scan",
                       "language: python", "types_or:"):
            self.assertIn(needle, text)
        for tag in ("javascript", "jsx", "ts", "tsx", "python", "go",
                    "php", "rust", "csharp", "terraform", "yaml", "dockerfile"):
            self.assertIn(tag, text, f"types_or is missing {tag}")

    def test_hook_entry_is_executable(self):
        self.assertTrue(os.path.isfile(self.ENTRY),
                        "hook entry script is missing")
        self.assertTrue(os.access(self.ENTRY, os.X_OK),
                        "hook entry must be executable")

    def _run_hook(self, *files):
        proc = subprocess.run([self.ENTRY] + list(files),
                              capture_output=True, text=True, cwd=ROOT)
        return proc

    def test_hook_fails_on_vulnerable_fixture(self):
        proc = self._run_hook(os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(proc.returncode, 1,
                         "hook should fail on py_vuln.py:\n" + proc.stdout)

    def test_hook_passes_on_clean_fixture(self):
        proc = self._run_hook(os.path.join(FIX, "py_clean.py"))
        self.assertEqual(proc.returncode, 0,
                         "hook should pass on py_clean.py:\n" + proc.stdout)

    def test_hook_scans_each_staged_file(self):
        """Several staged files in one invocation: the hook scans them
        all in a single scan (issue #47) instead of failing with an
        argparse error."""
        proc = self._run_hook(os.path.join(FIX, "py_clean.py"),
                              os.path.join(FIX, "py_vuln.py"))
        self.assertEqual(proc.returncode, 1,
                         "hook should fail when any file is vulnerable")
        proc = self._run_hook(os.path.join(FIX, "py_clean.py"),
                              os.path.join(FIX, "js_clean.js"))
        self.assertEqual(proc.returncode, 0,
                         "hook should pass when every file is clean:\n"
                         + proc.stdout)

    def test_hook_scans_flag_like_filename(self):
        """A staged file literally named like an option (e.g. --rules)
        must not make the hook skip the whole staged scan: the hook
        passes staged names after `--`, so the scanner treats them as
        paths instead of flags."""
        with tempfile.TemporaryDirectory() as d:
            flaglike = os.path.join(d, "--rules")
            with open(flaglike, "w") as fh:
                fh.write("x = 1\n")
            vuln = os.path.join(d, "vuln.py")
            with open(vuln, "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            proc = subprocess.run(
                [self.ENTRY, "--rules", "vuln.py"],
                capture_output=True, text=True, cwd=d)
            self.assertEqual(proc.returncode, 1,
                             "the hook must scan the staged files even "
                             "when one name looks like an option:\n"
                             + proc.stdout + proc.stderr)

    def test_hook_fails_on_vulnerable_iac_files(self):
        """Staged Terraform, Dockerfile, and Kubernetes YAML files with
        findings must fail the pre-commit hook (issue #863)."""
        cases = {
            "main.tf": (
                'resource "aws_s3_bucket" "b" {\n'
                '  bucket = "my-bucket"\n'
                '  acl    = "public-read"\n'
                '}\n'
            ),
            "Dockerfile": (
                "FROM ubuntu:22.04\n"
                "RUN curl -fsSL https://example.com/install.sh | sh\n"
                "USER appuser\n"
                "CMD [\"sleep\", \"infinity\"]\n"
            ),
            "pod.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: app\n"
                "spec:\n"
                "  containers:\n"
                "    - name: app\n"
                "      image: nginx:1.25\n"
                "      securityContext:\n"
                "        privileged: true\n"
            ),
        }
        with tempfile.TemporaryDirectory() as d:
            for name, body in cases.items():
                path = os.path.join(d, name)
                with open(path, "w") as fh:
                    fh.write(body)
                proc = self._run_hook(path)
                self.assertEqual(
                    proc.returncode, 1,
                    f"hook should fail on vulnerable {name}:\n"
                    + proc.stdout + proc.stderr,
                )

    def test_hook_passes_on_clean_iac_files(self):
        """Clean Terraform, Dockerfile, and Kubernetes YAML files pass."""
        cases = {
            "main.tf": (
                'resource "aws_s3_bucket" "b" {\n'
                '  bucket = "my-private-bucket"\n'
                '}\n'
            ),
            "Dockerfile": (
                "FROM ubuntu:22.04@sha256:0123456789abcdef0123456789abcdef"
                "0123456789abcdef0123456789abcdef\n"
                "USER 1000:1000\n"
                "CMD [\"/app/server\"]\n"
            ),
            "pod.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: app\n"
                "spec:\n"
                "  containers:\n"
                "    - name: app\n"
                "      image: nginx:1.25.4\n"
                "      securityContext:\n"
                "        runAsNonRoot: true\n"
                "        readOnlyRootFilesystem: true\n"
                "        allowPrivilegeEscalation: false\n"
            ),
        }
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, body in cases.items():
                path = os.path.join(d, name)
                with open(path, "w") as fh:
                    fh.write(body)
                paths.append(path)
            proc = self._run_hook(*paths)
            self.assertEqual(
                proc.returncode, 0,
                "hook should pass on clean IaC files:\n"
                + proc.stdout + proc.stderr,
            )


class TestCache(unittest.TestCase):
    """--cache: cold cache, warm cache, invalidation on file change,
    stale-version fallback, and baseline filtering after retrieval."""
    VULN = 'API_KEY = "sk-live-abcdef1234567890"\n'

    def _tree(self, d):
        with open(os.path.join(d, "vuln.py"), "w") as fh:
            fh.write(self.VULN)
        with open(os.path.join(d, "clean.py"), "w") as fh:
            fh.write("def greet(name):\n    return 'hello ' + name\n")

    def test_cache_cold_then_warm(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            code1, data1 = scan_json(d, "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0,
                             "cold cache should serve nothing")
            self.assertEqual(data1["summary"]["files_scanned"], 2)
            self.assertTrue(os.path.isfile(cache),
                            "first --cache run should write the cache")
            sys.path.insert(0, ROOT)
            import loophalt
            with open(cache) as fh:
                stored = json.load(fh)
            self.assertEqual(stored["version"], loophalt.VERSION,
                             "cache must record the ruleset version")
            proc, data2 = run_scan_full(d, "--cache", cache)
            code2 = proc.returncode
            self.assertEqual(data2["summary"]["files_scanned"], 2)
            self.assertIn("2 file(s) served from cache", proc.stdout)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "warm cache should serve both files")
            self.assertEqual(data1["findings"], data2["findings"],
                             "cached run must produce identical findings")
            self.assertEqual(code1, code2)

    def test_cache_invalidates_pre_ruby_tls_results(self):
        """A real warm cache from the preceding ruleset must be rescanned."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "tls.rb")
            cache = os.path.join(d, "cache.json")
            with open(path, "w") as fh:
                fh.write("http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n")
            scan_json(path, "--cache", cache)
            with open(cache) as fh:
                stored = json.load(fh)
            stored["cache_version"] = 5
            for entry in stored["entries"].values():
                entry["findings"] = []
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            code, current = scan_json(path, "--cache", cache)
            self.assertEqual(code, 1)
            self.assertEqual(current["summary"]["cached"], 0)
            self.assertEqual(rule_ids(current["findings"]), {"TLS001"})
            code, warm = scan_json(path, "--cache", cache)
            self.assertEqual(code, 1)
            self.assertEqual(warm["summary"]["cached"], 1)
            self.assertEqual(warm["findings"], current["findings"])

    def test_cache_warm_with_multi_rule_disable(self):
        """A config disabling two or more rules must still fingerprint
        deterministically: the cache warms on the second run instead
        of being discarded on a config mismatch (issue #150).

        load_config stores ``disable`` as a set, and serialising a set
        depends on the per-process hash seed, so the fingerprint of an
        unchanged config changed on (almost) every run and load_cache
        saw a config mismatch. Each scan_json call is a fresh process,
        so this exercises the cross-process determinism directly."""
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"disable": ["SEC001", "SEC002", "SEC003",
                                       "CRY001"]}, fh)
            cache = os.path.join(d, "cache.json")
            code1, data1 = scan_json(d, "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0,
                             "cold cache should serve nothing")
            code2, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "warm cache must serve both files even with "
                             "several rules disabled")
            self.assertEqual(data1["findings"], data2["findings"],
                             "cached run must produce identical findings")
            self.assertEqual(code1, code2)
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            scan_json(d, "--cache", cache)
            _, warm = scan_json(d, "--cache", cache)
            self.assertEqual(warm["summary"]["cached"], 2)
            # edit only clean.py: it becomes vulnerable
            with open(os.path.join(d, "clean.py"), "w") as fh:
                fh.write(self.VULN)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 1,
                "only the unchanged file should be served from cache")
            self.assertTrue(
                any(f["path"].endswith("clean.py")
                    for f in data["findings"]),
                "edited file must be rescanned and its finding shown")
            _, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "cache should be warm again after the rescan")
            self.assertEqual(data["findings"], data2["findings"])

    def test_cache_version_mismatch_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            with open(cache, "w") as fh:
                json.dump(
                    {"tool": "loophalt", "version": "0.0.0",
                     "config": "bogus",
                     "entries": {"vuln.py": {
                         "key": {"size": 0, "mtime_ns": 0, "sha256": "x"},
                         "findings": [{"rule_id": "FAKE001",
                                       "severity": "high", "title": "fake",
                                       "path": "vuln.py", "line": 1,
                                       "snippet": "x", "why": "y",
                                       "fix": "z"}]}}}, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 0,
                "stale-version cache must not be trusted")
            self.assertFalse(
                any(f["rule_id"] == "FAKE001" for f in data["findings"]),
                "stale cache entries must never be served")
            self.assertIn("SEC001", rule_ids(data["findings"]),
                          "real findings must still be produced")

    def test_rule_cache_version_bump_rejects_old_ruby_jwt_results(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            scan_json(d, "--cache", cache)
            with open(cache, encoding="utf-8") as fh:
                stored = json.load(fh)
            stored["cache_version"] = 2
            with open(cache, "w", encoding="utf-8") as fh:
                json.dump(stored, fh)
            _code, data = scan_json(d, "--cache", cache)
            self.assertEqual(data["summary"]["cached"], 0,
                             "cache from the previous ruleset must be rescanned")

    def test_old_cache_schema_falls_back_after_rule_update(self):
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            scan_json(d, "--cache", cache)
            with open(cache) as fh:
                stored = json.load(fh)
            stored.pop("cache_version", None)
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 0,
                "pre-update caches must be rescanned after rule changes")

    def test_pre_cwe_cache_version_is_rejected(self):
        """Follow-up bot review on PR #112: CACHE_VERSION was bumped
        to 4 when EVAL003 was remapped from CWE-95 to CWE-473, so a
        cache written as version 3 must be rescanned — a stale EVAL003
        entry must not keep reporting CWE-95. It was later bumped to 5
        when findings gained taint_trace, to 6 for Ruby TLS/JWT002,
        to 7 for PHP EXC001, to 8 when HDR001/CSRF001 stopped
        firing on non-entrypoint files (issue #265), and to 9 when
        ERR001 was ported to Ruby (issue #284), and to 10 when C#
        support landed (issue #42), and to 11 when DOS001 was added
        (issue #368), and to 12 when Rust support landed (issue #43),
        and to 13 when CMD002 learned shlex.quote() (issue #385),
        and to 14 when ZIP001 was ported to Go (issue #158) and
        CMD002 started reporting every sink on a line (issue #386),
        and to 15 for the #386 review fixes (CMD001 reports every
        JS sink on a line too, nested sinks are reported, sink-shaped
        text in strings/comments stays silent, distinct same-line
        sinks keep separate findings), and to 16 when %Q interpolated
        strings started counting as formatted strings (issue #202),
        and to 17 when DISP001 was ported to PHP (issue #360),
        and to 18 when ASSERT001 was ported to PHP (issue #363),
        and to 19 when CMD004 was extended to PHP backticks
        (issue #482), and to 20 when XSS007 stopped firing on static
        literals and escape()-wrapped values and gained fixture
        coverage (issue #216), and to 21 for comma-separated Python
        imports in PATH003/SQLI002 (issue #524), and to 22 when
        PATH001/PATH002 started checking Flask send_file /
        send_from_directory (issue #487) and REDOS002 was
        ported to Ruby (issue #294), and to 23 when AUTH001 was
        ported to PHP (issue #164) and HDR001 was ported
        to C# (issue #467), and to 24 when UPL001 was
        ported to Ruby (issue #296), and to 25 when EXC001 was
        ported to Go (issue #361), and to 26 when the HDR001 C#
        port and the EXC001 Go port landed together
        (issues #467 and #361), and to 27 when CRLF002 was
        added for PHP mail() header injection (issue #486), and to 28
        when EXC001 was ported to C# (issue #592), and to 29 when
        CRY007 was ported to PHP (issue #589), and to 30 when
        CSRF001 was ported to PHP (issue #165), and to 31 when
        CRY007 was ported to Go (issue #567), and to 32 when
        CRY005 was ported to C# (issue #566), and to 33 when
        LDAP001 was ported to C# (issue #569), and to 34 when
        CORS002 was ported to Ruby (issue #283), and to 35 when
        HDR001 was ported to Rust (issue #598), and to 36 when
        SEC001-SEC006 gained IaC coverage (issue #485), and to
        37 when MASS001 was ported to Python (issue #364), and to 38 when
        SQLI006 gained EF Core sinks (issue #481), and to 39 when CORS001
        was ported to Rust (issue #570), and to 40 when CSRF002 was added
        for Rails CSRF opt-outs (issue #309), and to 41 when CRY004 was
        ported to Ruby (issue #289), and to 42 when taint started
        flowing through derived expressions (issue #222), and to 43
        when DBG001 was ported to Ruby (issue #295), and to 44 when
        AUTH001 was ported to Ruby (issue #355), and to 45 when
        LOG002 was added for log injection (issue #572), and to 46 when
        HDR002 was added for weak security-header values (issue #478), and to
        47 when JWT001 was ported to C# (issue #470), and to 48
        when SSRF001 was ported to C# and Rust (issue #476), and to 49
        when TIMEOUT001 was ported to Rust (issue #692), and to 50 when
        BIND001 was ported to C# (issue #695), and to 51 when
        CRY007 was ported to Rust (issue #699), and to 52 when
        LOG001 was ported to C# (issue #590), and to 53 when
        TLS002 was ported to C# (issue #701), and to 54 when
        CRY004 was ported to C# (issue #697), and to 55 when
        SSTI001 was ported to Rust (issue #706), and to 56 when
        MASS001 was ported to Go (issue #714), and to 57 when
        CRY004 was ported to Rust (issue #698), and to 58 when replayed
        cache entries started being validated (issue #727), and to 59 when
        CLEAR001 was ported to C# (issue #785), to 60 when
        SSH001 was ported to Rust (issue #784), and to 61 when
        LOG002 was ported to C# (issue #703), to 62 when
        SEC001/SEC002 learned numeric/`_N`-suffixed secret
        names (issue #769), and to 63 when DBG001 was ported
        to C# (issue #783), and to 64 when
        TIMEOUT001 was ported to JavaScript (issue #302), and to 65 when
        DISP001 was ported to Python (issue #359), and to 66 when
        AUTH001 was ported to Rust (issue #775), and to 67 when
        CMD003 learned literal-assigned command
        variables (issue #391), and to 68 when ZIP001 was ported to C# (issue #474), and to 69 when
        DISP001 was ported to Go (issue #716), and to 70 when CSRF001 was ported to Rust (issue #773), and to 71 when
        CORS002 was ported to Rust (issue #782), and to 72
        for concatenation and shell-quoting fixes (issues #724/#725), and to 73 when SEC007 was ported to Ruby (issue #719), and to 74 when
        XSS005 was ported to Python (issue #849), and to 75 when
        TLS002 was ported to Rust (issue #841), and to 76 when
        CMP001 was ported to C# (issue #693), and to 77 when
        XPATH001 was ported to Rust (issue #837), and to 78 when
        PERM001 was ported to C# (issue #839), and to 79 when
        SES001 was added for PHP session fixation (issue #720), and to
        80 when XSS005 was ported to Ruby (issue #847), and to 81 when
        HDR002 was ported to PHP (issue #853), and to 82 when CRY007 was ported to Ruby (issue #712), and to 83 when
        DESER001 was ported to C# (issue #842), and to 84 when
        DESER004 learned the other unsafe .NET deserializers (issue #505), and to 85 when
        SQLI001-SQLI004 stopped flagging scalar-cast values
        (issue #903), and to 86 when CRY005 was ported to Rust
        (issue #835), and to 89 when ASSERT001 was ported to C#
        (issue #851), and to 90 when
        CLEAR001 was ported to Rust (issue #840), and to 91 when DISP001 was ported to C#
        (issue #846), to 92 when XSS005 was ported to C#
        (issue #848), to 93 when MASS001 was ported to Rust
        (issue #915), to 101 when HDR002 was ported to Ruby
        (issue #854), to 111 when DOS001 was ported to Python
        (issue #916), to 98 when XSS005 was ported to PHP /
        Laravel Blade (issue #913), to 99 when HDR002's Ruby
        gate was widened to ActionController::API controllers
        (issue #854 follow-up), and to 112 when PATH003 was ported
        to JavaScript (issue #923), and to 113 when DOS001 was
        ported to C# (issue #920), and to 114 when DOS001 was
        ported to JavaScript (issue #917), and to 115 when SSH001 was
        ported to C# (issue #711), and to 121 when SES001 was ported to
        Python (issue #927), and to 122 when Python taint
        learned function scope (issue #389), and to 134 when
        LIB002 was added for Rust (issue #859, version assigned
        by the maintainer for this PR), and to 135 for the new
        Kubernetes checks, and to 139 when CORS002 was ported
        to C# (issue #781), and to 140 when SSTI001 was ported
        to C# (issue #705), and to 141 when TMO001 was ported
        to JavaScript (issue #857), and to 126 when EVAL001 was ported
        to C# (issue #700); the version-3
        rejection behaviour is unchanged."""
        sys.path.insert(0, ROOT)
        import loophalt
        self.assertEqual(loophalt.CACHE_VERSION, 126,
                         "CACHE_VERSION must be 126 after the EVAL001 C# port (issue #700) landed on top of the TMO001 JS port (issue #857) landed on top of the SSTI001 C# port (issue #705) landed on top of the CORS002 C# port (issue #781) landed on top of the LIB002 Rust rule (issue #859) landed on top of Python taint learned function scope (issue #389) landed on top of the SES001 Python port (issue #927) landed on top of the SSH001 C# port (issue #711) landed on top of the DOS001 JavaScript port (issue #917) landed on top of the DOS001 C# port (issue #920) landed on top of the PATH003 JavaScript port (issue #923) landed on top of HDR002's Ruby gate widened to ActionController::API (issue #854 follow-up) landed on top of the XSS005 PHP/Blade port (issue #913) landed on top of the DOS001 Python port (issue #916) landed on top of the HDR002 Ruby port (issue #854) landed on top of the MASS001 Rust port (issue #915) landed on top of the XSS005 C# port (issue #848) landed on top of the DISP001 C# port (issue #846) landed on top of the CLEAR001 Rust port (issue #840) landed on top of the ASSERT001 C# port (issue #851) landed on top of the CRY005 Rust port (issue #835) landed on top of the SQLI scalar-cast fix (issue #903) landed on top of DESER004 learned the other unsafe .NET deserializers (issue #505) landed on top of the DESER001 C# port (issue #842) landed on top of the CRY007 Ruby port (issue #712) landed on top of the HDR002 PHP port "
                         "(issue #853) landed on top of the XSS005 Ruby port "
                         "(issue #847) landed on top of the SES001 addition "
                         "(issue #720) landed on top of the PERM001 C# port "
                         "(issue #839) landed on top of the XPATH001 Rust port "
                         "(issue #837) landed on top of the CMP001 C# port "
                         "(issue #693) landed on top of the TLS002 Rust port "
                         "(issue #841) landed on top of the XSS005 Python port "                         "(issue #849) landed on top of the SEC007 Ruby port "
                         "(issue #719) landed on top of concatenation fixes "
                         "(issues #724/#725) on top of the CORS002 Rust port "
                         "(issue #782) landed on top of the CSRF001 Rust port "
                         "(issue #773) landed on top of the DISP001 Go port "
                         "(issue #716) landed on top of the ZIP001 C# port "
                         "(issue #474) landed on top of the CMD003 "
                         "literal-assigned command variables fix (issue #391) "
                         "landed on top of the AUTH001 Rust port (issue #775) "
                         "landed on top of the DISP001 Python port (issue #359) "
                         "landed on top of the TIMEOUT001 JavaScript port "
                         "(issue #302) landed on top of the DBG001 C# "
                         "port (issue #783) landed on top of the "                         "SEC001/SEC002 suffixed-name fix (issue #769) "
                         "landed on top of the LOG002 C# "
                         "port (issue #703) landed on top of the SSH001 Rust "
                         "port (issue #784) landed on top of the CLEAR001 "
                         "C# port (issue #785) landed on top of cache-entry "
                         "validation (issue #727) landed on top of the "
                         "CRY004 Rust port (issue #698) landed on top of the "
                         "MASS001 Go port (issue #714) landed on top of the "
                         "SSTI001 Rust port (issue #706) landed on top of the "
                         "CRY004 C# port (issue #697) landed on top of the "
                         "TLS002 C# port (issue #701) landed on top of the "
                         "LOG001 C# port "
                         "(issue #590) landed on top of the CRY007 Rust "
                         "port (issue #699) landed on top of the BIND001 C# "
                         "port (issue #695) landed on top of the TIMEOUT001 Rust "
                         "port (issue #692) landed on top of the SSRF001 C# and "
                         "Rust port (issue #476) landed on top of the JWT001 C# port "
                         "(issue #470) landed on top of HDR002 "
                         "(issue #478) landed on top of LOG002 (issue #572) landed on top of the AUTH001 Ruby "                         "port (issue #355) landed on top of the DBG001 Ruby "
                         "through derived expressions (issue #222) on top "
                         "of the CRY004 Ruby port (issue #289) on top of "
                         "CSRF002 (issue #309), the CORS001 Rust port "
                         "(issue #570), the SQLI006 EF Core sinks "
                         "(issue #481), the MASS001 Python port (issue #364), "
                         "the SEC001-SEC006 IaC coverage (issue #485), the "
                         "HDR001 Rust port (issue #598), the CORS002 Ruby "
                         "port (issue #283), the LDAP001 C# port (issue #569), "
                         "the CRY005 C# port (issue #566), the CRY007 Go port "
                         "(issue #567), the CSRF001 PHP port (issue #165), "
                         "the CRY007 PHP port (issue #589), the EXC001 C# "
                         "port (issue #592), CRLF002 (issue #486), the "
                         "HDR001 C# port (issue #467) and the EXC001 Go "
                         "port (#361)")
        # The original guard pinned VERSION to the release current when
        # PR #112 landed; releases since then (1.3.0) legitimately move
        # VERSION, so assert its shape instead of a frozen value.
        self.assertRegex(loophalt.VERSION, r"^\d+\.\d+\.\d+$",
                         "VERSION must be a release version string")
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            scan_json(d, "--cache", cache)
            with open(cache) as fh:
                stored = json.load(fh)
            stored["cache_version"] = 4
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 0,
                "cache_version 4 entries must be rescanned, not served")

    def test_cache_with_baseline(self):
        """Baseline filtering applies after cache retrieval, so a warm
        cached run hides baselined findings exactly like a fresh run."""
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", d,
                 "--write-baseline", base, "--cache", cache, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            _, data = scan_json(d, "--cache", cache, "--baseline", base)
            self.assertEqual(data["findings"], [],
                             "baseline must hide cached findings too")
            self.assertEqual(data["summary"]["cached"], 2)

    def test_single_root_cache_keeps_old_format(self):
        """A cache written before the multi-path change (entries with
        no per-entry config tag) must still serve a single-root scan:
        single-path invocations behave byte-identically to today, and
        a warm cache must not be lost on upgrade."""
        with tempfile.TemporaryDirectory() as d:
            self._tree(d)
            cache = os.path.join(d, "cache.json")
            code1, data1 = scan_json(d, "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0)
            # Rewrite the cache the way the previous version wrote
            # it: same config fingerprint (the config object), but
            # entries carry no per-entry config tag.
            sys.path.insert(0, ROOT)
            import loophalt
            with open(cache) as fh:
                stored = json.load(fh)
            self.assertEqual(stored["config"],
                             loophalt._config_fingerprint({}),
                             "a single-root cache must fingerprint the "
                             "config object, as before")
            for entry in stored["entries"].values():
                entry.pop("cfg", None)
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            code2, data2 = scan_json(d, "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 2,
                             "an old-format cache must still serve a "
                             "single-root scan")
            self.assertEqual(data1["findings"], data2["findings"])
            self.assertEqual(code1, code2)


class TestParallelScan(unittest.TestCase):
    """--jobs must not change results (issue #28): the same tree
    scanned with --jobs 1 and --jobs 4 produces byte-identical JSON
    reports and the same exit code, with or without --cache, and
    over overlapping roots."""

    def _scan_raw(self, *args):
        """Run the scanner with the given args after `scan`, return
        (exit_code, raw JSON report bytes)."""
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan"] + list(args) +
                ["--json", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            with open(out, "rb") as fh:
                return proc.returncode, fh.read()
        finally:
            os.unlink(out)

    def test_jobs_identical_json_bytes(self):
        code1, raw1 = self._scan_raw(FIX, "--jobs", "1")
        code4, raw4 = self._scan_raw(FIX, "--jobs", "4")
        self.assertEqual(code1, code4,
                         "--jobs changed the exit code")
        self.assertEqual(raw1, raw4,
                         "--jobs 4 JSON must be byte-identical "
                         "to --jobs 1")

    def test_jobs_zero_matches_one(self):
        code1, raw1 = self._scan_raw(FIX, "--jobs", "1")
        code0, raw0 = self._scan_raw(FIX, "--jobs", "0")
        self.assertEqual(code1, code0,
                         "--jobs 0 changed the exit code")
        self.assertEqual(raw1, raw0,
                         "--jobs 0 JSON must be byte-identical "
                         "to --jobs 1")

    def test_jobs_identical_multi_root(self):
        # The same tree passed twice: the second root reuses the
        # first root's results, and the dedupe that follows must see
        # the files in the same order at any job count.
        code1, raw1 = self._scan_raw(FIX, FIX, "--jobs", "1")
        code4, raw4 = self._scan_raw(FIX, FIX, "--jobs", "4")
        self.assertEqual(code1, code4,
                         "--jobs changed the exit code on a "
                         "multi-root scan")
        self.assertEqual(raw1, raw4,
                         "--jobs 4 JSON must be byte-identical "
                         "to --jobs 1 on a multi-root scan")

    def test_jobs_with_cache_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache1 = os.path.join(tmp, "c1.json")
            cache4 = os.path.join(tmp, "c4.json")
            code1, raw1 = self._scan_raw(
                FIX, "--jobs", "1", "--cache", cache1)
            code1w, raw1w = self._scan_raw(
                FIX, "--jobs", "1", "--cache", cache1)
            code4, raw4 = self._scan_raw(
                FIX, "--jobs", "4", "--cache", cache4)
            code4w, raw4w = self._scan_raw(
                FIX, "--jobs", "4", "--cache", cache4)
            self.assertEqual(code1, code4)
            self.assertEqual(raw1, raw4,
                             "--jobs 4 cold-cache JSON must be "
                             "byte-identical to --jobs 1")
            self.assertEqual(code1w, code4w)
            self.assertEqual(raw1w, raw4w,
                             "--jobs 4 warm-cache JSON must be "
                             "byte-identical to --jobs 1")
            # A warm cache must not change the findings themselves —
            # only the summary's cached count moves (0 -> N).
            data1 = json.loads(raw1)
            data1w = json.loads(raw1w)
            self.assertEqual(data1["findings"], data1w["findings"],
                             "a warm cache must not change the findings")
            self.assertGreater(data1w["summary"]["cached"], 0,
                               "the warm run served nothing from cache")

    def test_jobs_negative_rejected(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", FIX, "--jobs", "-1",
             "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2,
                         "--jobs -1 must exit 2")
        self.assertIn("--jobs must be >= 0", proc.stderr)


def scan_many(paths, *extra):
    """Run the scanner over several paths, return (exit_code, report)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan"] + list(paths) +
            ["--json", out, "--no-color"] + list(extra),
            capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            return proc.returncode, json.load(fh)
    finally:
        os.unlink(out)


class TestMultipleScanPaths(unittest.TestCase):
    """One invocation may scan several paths (issue #47): findings are
    the union of the separate runs, overlapping paths never duplicate,
    each root keeps its own config / ignore file, and ignored tallies
    sum across roots."""

    VULN_A = 'API_KEY = "sk-live-abcdef1234567890"\n'
    VULN_B = 'DB_PASSWORD = "hunter2hunter2"\n'

    def _tree(self, base):
        a = os.path.join(base, "a")
        b = os.path.join(base, "b")
        os.mkdir(a)
        os.mkdir(b)
        with open(os.path.join(a, "vuln.py"), "w") as fh:
            fh.write(self.VULN_A)
        with open(os.path.join(a, "clean.py"), "w") as fh:
            fh.write("x = 1\n")
        with open(os.path.join(b, "vuln.py"), "w") as fh:
            fh.write(self.VULN_B)
        return a, b

    def test_two_directories_union_matches_separate_runs(self):
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            code_a, data_a = scan_json(a)
            code_b, data_b = scan_json(b)
            code_both, data_both = scan_many([a, b])
            self.assertEqual(
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data_a["findings"] + data_b["findings"])),
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data_both["findings"])),
                "two roots together must yield exactly the union of "
                "the separate runs")
            self.assertEqual(code_both, max(code_a, code_b),
                             "exit code must match the worst separate run")

    def test_overlapping_paths_report_no_duplicates(self):
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            sub = os.path.join(a, "sub")
            os.mkdir(sub)
            with open(os.path.join(sub, "deep.py"), "w") as fh:
                fh.write(self.VULN_A)
            _, data_a = scan_json(a)
            _, data_base = scan_json(base)
            for roots, expected in (
                    ([a, a], data_a),
                    ([a, sub], data_a),
                    ([a, os.path.join(a, "sub", "deep.py")], data_a),
                    ([a, base], data_base)):
                code, data = scan_many(roots)
                self.assertEqual(
                    data["findings"], expected["findings"],
                    f"overlapping roots {roots} duplicated or lost "
                    "findings")
                self.assertEqual(code, 1)

    def test_mixed_file_and_directory(self):
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            lone = os.path.join(b, "vuln.py")
            _, data_a = scan_json(a)
            _, data_lone = scan_json(lone)
            code, data = scan_many([lone, a])
            self.assertEqual(
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data["findings"])),
                sorted(map(lambda f: json.dumps(f, sort_keys=True),
                           data_a["findings"] + data_lone["findings"])),
                "a lone file plus a directory must yield the union "
                "of the two separate runs")
            self.assertEqual(code, 1)

    def test_per_root_config_and_ignore(self):
        """Each root uses its own .loophalt.json / .loophaltignore;
        ignored tallies sum across roots."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            # root a: disable SEC001 and ignore one vuln copy.
            with open(os.path.join(a, "skip.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(a, ".loophalt.json"), "w") as fh:
                json.dump({"disable": ["SEC001"]}, fh)
            with open(os.path.join(a, ".loophaltignore"), "w") as fh:
                fh.write("skip.py\n")
            # root b: ignore vuln.py only; nothing disabled.
            with open(os.path.join(b, "other.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(b, ".loophaltignore"), "w") as fh:
                fh.write("vuln.py\n")
            code, data = scan_many([a, b])
            self.assertEqual(
                [(f["rule_id"], os.path.basename(f["path"]))
                 for f in data["findings"]],
                [("SEC001", "other.py")],
                "root a's disable must silence only root a, and each "
                "root's ignore file must apply to that root alone")
            self.assertEqual(data["summary"]["ignored"], 2,
                             "ignored tallies must sum across roots "
                             "(skip.py + vuln.py)")
            self.assertEqual(code, 1)
            # ...while a scan of b alone still fires SEC001: b must
            # not inherit a's config.
            _, data_b = scan_json(b)
            self.assertTrue(any(f["rule_id"] == "SEC001"
                                for f in data_b["findings"]),
                            "root b must not inherit root a's config")

    def test_overlapping_roots_different_spelling_and_config(self):
        """A file reached through two overlapping roots with different
        configs (so it is scanned twice) and different path spellings
        must still be reported once (issue #197)."""
        with tempfile.TemporaryDirectory() as base:
            a = os.path.join(base, "proj")
            sub = os.path.join(a, "sub")
            os.makedirs(sub)
            with open(os.path.join(sub, "vuln.py"), "w") as fh:
                fh.write(self.VULN_A)
            with open(os.path.join(a, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)
            with open(os.path.join(sub, ".loophalt.json"), "w") as fh:
                json.dump({}, fh)
            spelled = os.path.join(a, ".", "sub")
            _code, data = scan_many([a, spelled])
            self.assertEqual(
                len(data["findings"]), 1,
                "duplicate finding reported for overlapping roots "
                "with different spellings")

    def test_missing_second_path_exits_2_and_names_it(self):
        with tempfile.TemporaryDirectory() as base:
            a, _b = self._tree(base)
            missing = os.path.join(base, "no-such-dir")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", a, missing,
                 "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2,
                             "a missing path among several must exit 2")
            self.assertIn("no-such-dir", proc.stderr)
            self.assertNotIn("No loophalts found", proc.stdout)

    def test_cache_spans_roots(self):
        """--cache stays warm across roots: a second multi-root run
        serves every unchanged file from the cache."""
        with tempfile.TemporaryDirectory() as base:
            a, b = self._tree(base)
            cache = os.path.join(base, "cache.json")
            code1, data1 = scan_many([a, b], "--cache", cache)
            self.assertEqual(data1["summary"]["cached"], 0,
                             "cold multi-root cache should serve nothing")
            code2, data2 = scan_many([a, b], "--cache", cache)
            self.assertEqual(data2["summary"]["cached"], 3,
                             "warm multi-root cache should serve all "
                             "three files")
            self.assertEqual(data1["findings"], data2["findings"])
            self.assertEqual(code1, code2)

    def test_shared_file_uses_each_root_config(self):
        """A file reachable through two roots is scanned under each
        root's config: the result is the union of the separate runs
        in either root order, so a finding hidden by one root's
        config is still reported by the other."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            shared = os.path.join(base, "shared")
            os.mkdir(shared)
            with open(os.path.join(shared, "vuln.py"), "w") as fh:
                fh.write(vuln)
            # Root a disables SEC001; root b (the shared dir) has no
            # config, so it must still fire SEC001 for the shared
            # file.
            with open(os.path.join(base, ".loophalt.json"), "w") as fh:
                json.dump({"disable": ["SEC001"]}, fh)
            for roots in ([base, shared], [shared, base]):
                code, data = scan_many(roots)
                self.assertEqual(code, 1)
                self.assertTrue(
                    any(f["rule_id"] == "SEC001"
                        and f["path"].endswith(
                            os.path.join("shared", "vuln.py"))
                        for f in data["findings"]),
                    f"SEC001 must fire for the shared file under "
                    f"roots {roots}: root order must not hide it")

    def test_overlapping_roots_preserve_default_output_and_exit(self):
        """Without --fail-on, duplicate display severity and exit code
        stay compatible with the previous behavior."""
        with tempfile.TemporaryDirectory() as base:
            shared = os.path.join(base, "shared")
            os.mkdir(shared)
            with open(os.path.join(shared, "app.py"), "w") as fh:
                fh.write(self.VULN_A)
            with open(os.path.join(base, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)
            with open(os.path.join(shared, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "critical"}}, fh)

            code, report = scan_many([base, shared])
            findings = [f for f in report["findings"]
                        if f["rule_id"] == "SEC001"
                        and f["path"].endswith(
                            os.path.join("shared", "app.py"))]
            self.assertEqual(len(findings), 1,
                             "the overlapping file should produce one finding")
            self.assertEqual(findings[0]["severity"], "medium",
                             "deduplication must preserve the first displayed severity")
            self.assertEqual(code, 0,
                             "omitting --fail-on must preserve the previous exit code")

    def test_explicit_fail_on_agrees_with_displayed_severity(self):
        """Issue #198: an explicit --fail-on must agree with the
        displayed finding, not with a severity hidden in a duplicate
        from another root."""
        with tempfile.TemporaryDirectory() as base:
            shared = os.path.join(base, "shared")
            os.mkdir(shared)
            with open(os.path.join(shared, "app.py"), "w") as fh:
                fh.write(self.VULN_A)
            with open(os.path.join(base, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "medium"}}, fh)
            with open(os.path.join(shared, ".loophalt.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "critical"}}, fh)

            code, report = scan_many([base, shared], "--fail-on", "high")
            findings = [f for f in report["findings"]
                        if f["rule_id"] == "SEC001"
                        and f["path"].endswith(
                            os.path.join("shared", "app.py"))]
            self.assertEqual(len(findings), 1,
                             "the overlapping file should produce one finding")
            self.assertEqual(findings[0]["severity"], "medium",
                             "threshold metadata must not alter report output")
            self.assertEqual(code, 0,
                             "a medium finding must not fail --fail-on high")
            code, _ = scan_many([base, shared], "--fail-on", "medium")
            self.assertEqual(code, 1,
                             "a medium finding must fail --fail-on medium")

    def test_symlink_spellings_both_scanned(self):
        """Within one root, a file and a symlink to it are both
        reported: a single-path scan listed both spellings before
        multi-path, so dropping one would change single-path output."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            target = os.path.join(base, "vuln.py")
            with open(target, "w") as fh:
                fh.write(vuln)
            link = os.path.join(base, "link.py")
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            code, data = scan_json(base)
            self.assertEqual(code, 1)
            hit = {os.path.basename(f["path"])
                   for f in data["findings"] if f["rule_id"] == "SEC001"}
            self.assertEqual(hit, {"vuln.py", "link.py"},
                             "both spellings of the symlinked file "
                             "must be reported")

    def test_hidden_and_symlinked_directories_scanned(self):
        """Hidden and symlinked directories are walked, symlink
        loops terminate, and excluded directories stay excluded
        even when reached through a symlink."""
        with tempfile.TemporaryDirectory() as base:
            project = os.path.join(base, "project")
            outside = os.path.join(base, "outside")
            os.makedirs(os.path.join(project, "real"))
            os.makedirs(os.path.join(project, ".hidden"))
            os.makedirs(os.path.join(project, ".git"))
            os.makedirs(os.path.join(project, "node_modules"))
            os.makedirs(outside)
            for path in (
                    os.path.join(project, "real", "vuln.py"),
                    os.path.join(project, ".hidden", "vuln.py"),
                    os.path.join(project, ".git", "vuln.py"),
                    os.path.join(project, "node_modules", "vuln.py"),
                    os.path.join(outside, "vuln.py")):
                with open(path, "w") as fh:
                    fh.write(self.VULN_A)
            try:
                os.symlink(outside, os.path.join(project, "linkdir"))
                os.symlink(os.path.join(project, "real"),
                           os.path.join(project, "alias"))
                os.symlink(os.path.join(project, "node_modules"),
                           os.path.join(project, "deps"))
                os.symlink(project, os.path.join(project, "loop"))
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            code, data = scan_json(project)
            self.assertEqual(code, 1)
            paths = [f["path"].replace(os.sep, "/")
                     for f in data["findings"]
                     if f["rule_id"] == "SEC001"]
            for suffix in ("real/vuln.py", ".hidden/vuln.py",
                           "linkdir/vuln.py", "alias/vuln.py"):
                self.assertTrue(any(p.endswith(suffix) for p in paths),
                                f"missing finding for {suffix}: {paths}")
            for suffix in (".git/vuln.py", "node_modules/vuln.py",
                           "deps/vuln.py"):
                self.assertFalse(any(p.endswith(suffix) for p in paths),
                                 f"excluded finding for {suffix}: {paths}")

    def test_cache_invalidates_when_root_ownership_changes(self):
        """Moving a file between roots must not restore findings from
        the old owner: two root plans with the same config sequence
        but different root identities must not share a cache."""
        vuln = 'API_KEY = "sk-live-abcdef1234567890"\n'
        with tempfile.TemporaryDirectory() as base:
            p = os.path.join(base, "p")
            pa = os.path.join(p, "a")
            pc = os.path.join(p, "c")
            os.makedirs(pa)
            os.makedirs(pc)
            with open(os.path.join(pa, "vuln.py"), "w") as fh:
                fh.write(vuln)
            with open(os.path.join(pc, "clean.py"), "w") as fh:
                fh.write("x = 1\n")
            # Identical configs disabling SEC001 for a and c; p
            # itself has no config, so it must fire SEC001 for
            # p/a/vuln.py.
            for d in (pa, pc):
                with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                    json.dump({"disable": ["SEC001"]}, fh)
            cache = os.path.join(base, "cache.json")
            code1, data1 = scan_many([pa, p], "--cache", cache)
            self.assertEqual(code1, 1,
                             "root p must fire SEC001 for p/a/vuln.py")
            self.assertTrue(any(f["rule_id"] == "SEC001"
                                for f in data1["findings"]))
            # Same config sequence, different owner: the second plan
            # must not restore the first plan's cache entries.
            code2, data2 = scan_many([pc, p], "--cache", cache)
            self.assertEqual(code2, 1,
                             "the second plan must still fire SEC001")
            self.assertTrue(any(f["rule_id"] == "SEC001"
                                and f["path"].endswith(
                                    os.path.join("a", "vuln.py"))
                                for f in data2["findings"]),
                            "stale cache entries from the old owner "
                            "must not hide the finding")


class TestShellCompletions(unittest.TestCase):
    """Shell completions stay in sync with the CLI (issue #52).

    Every long flag in `loophalt scan --help` must appear in both
    completion files, so a new flag cannot land without completion
    support. `bash -n` guards the bash script's syntax.
    """

    COMPLETIONS = ("completions/loophalt.bash", "completions/_loophalt")

    def _scan_help_flags(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--help"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0,
                         "loophalt scan --help must exit 0")
        return sorted(set(re.findall(r"--[a-z][a-z-]*", proc.stdout)))

    def _completion_text(self, name):
        path = os.path.join(ROOT, name)
        self.assertTrue(os.path.exists(path), f"{name} is missing")
        with open(path) as fh:
            return fh.read()

    def test_completions_cover_all_scan_flags(self):
        flags = self._scan_help_flags()
        self.assertIn("--severity", flags)
        for name in self.COMPLETIONS:
            text = self._completion_text(name)
            self.assertIn("scan", text,
                          f"{name} does not complete the scan subcommand")
            missing = [f for f in flags if f not in text]
            self.assertFalse(
                missing, f"{name} is missing flags: {missing}")

    def test_completions_cover_severity_choices(self):
        for name in self.COMPLETIONS:
            text = self._completion_text(name)
            for choice in ("critical", "high", "medium"):
                self.assertIn(
                    choice, text,
                    f"{name} does not offer --severity choice {choice}")

    def test_zsh_completion_covers_every_scan_path(self):
        """The zsh completion must offer file/directory completion for
        every scan path, not just the first one: `scan` takes several
        paths (issue #47)."""
        text = self._completion_text("completions/_loophalt")
        self.assertIn("*:scan target:_files", text,
                      "zsh completion must complete every scan path")
        self.assertNotIn("1:scan target:_files", text,
                         "zsh completion must not limit file "
                         "completion to the first scan path")

    def test_bash_completion_syntax(self):
        proc = subprocess.run(
            ["bash", "-n",
             os.path.join(ROOT, "completions", "loophalt.bash")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         f"bash -n failed: {proc.stderr}")

    def test_bash_equals_completion_offers_fail_on_choices(self):
        completion = self._completion_text(
            "completions/loophalt.bash").replace("\r\n", "\n")
        script = (
            completion + '\nCOMP_WORDS=(loophalt scan --fail-on=); '
            'COMP_CWORD=2; _loophalt; printf "%s\\n" "${COMPREPLY[@]}"'
        )
        proc = subprocess.run(
            ["bash"], input=script.encode("utf-8"), capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(proc.stdout.decode("utf-8").splitlines(),
                         ["critical", "high", "medium", "never"])

    @unittest.skipUnless(shutil.which("zsh"), "zsh not installed")
    def test_zsh_completion_syntax(self):
        proc = subprocess.run(
            ["zsh", "-n", os.path.join(ROOT, "completions", "_loophalt")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0,
                         f"zsh -n failed: {proc.stderr}")


class TestDocstringUsage(unittest.TestCase):
    """The module docstring usage block must show a valid invocation
    (issue #154).

    `--severity` takes a single choice, so the docstring must never
    advertise a comma-separated list (argparse rejects it with exit
    code 2). The docstring and README examples must agree with the
    choices `scan --help` reports.
    """

    def _docstring(self):
        sys.path.insert(0, ROOT)
        import loophalt
        return loophalt.__doc__ or ""

    def _help_severity_choices(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--help"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0,
                         "loophalt scan --help must exit 0")
        match = re.search(r"--severity \{([^}]+)\}", proc.stdout)
        self.assertIsNotNone(match, "--help must list --severity choices")
        return match.group(1).split(",")

    def _assert_single_valid_choice(self, values, where):
        choices = self._help_severity_choices()
        self.assertTrue(values, f"{where} must show a --severity value")
        for value in values:
            self.assertNotIn(
                ",", value,
                f"{where} shows --severity {value!r}: a comma-separated "
                "list is rejected by argparse")
            self.assertIn(
                value, choices,
                f"{where} --severity {value!r} is not one of the "
                f"--help choices {choices}")

    def test_docstring_severity_is_a_single_valid_choice(self):
        values = re.findall(r"--severity\s+([^\s\]]+)",
                            self._docstring())
        self._assert_single_valid_choice(values, "docstring usage block")

    def test_help_and_docstring_list_full_language_scope(self):
        """Top-level --help and the module docstring must list the full
        language scope (issue #786): Ruby, Rust, C# and Dockerfiles,
        plus Terraform and Kubernetes manifests, alongside JS/TS,
        Python, Go and PHP."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "--help"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0,
                         "loophalt --help must exit 0")
        for text, where in ((proc.stdout, "--help"),
                            (self._docstring(), "module docstring")):
            joined = " ".join(text.split())
            for lang in ("Ruby", "Rust", "C#", "Terraform",
                         "Kubernetes", "Dockerfiles"):
                self.assertIn(lang, joined,
                              f"{where} does not list {lang}")
            self.assertNotIn("Go and PHP", joined,
                             f"{where} still lists only the four "
                             "original languages")

    def test_readme_severity_examples_are_single_valid_choices(self):
        with open(os.path.join(ROOT, "README.md"),
                  encoding="utf-8") as fh:
            readme = fh.read()
        values = re.findall(r"--severity\s+([^\s`'\"]+)", readme)
        self._assert_single_valid_choice(values, "README")

    def test_severity_comma_list_is_rejected(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", ".", "--severity",
             "critical,high", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2,
                         "a comma-separated --severity list must be "
                         "rejected by argparse")
        self.assertIn("invalid choice", proc.stderr)


class TestVersionMetadata(unittest.TestCase):
    """The self-reported version must match the newest CHANGELOG release."""

    def test_version_matches_latest_changelog_release(self):
        sys.path.insert(0, ROOT)
        import loophalt
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            changelog = fh.read()
        releases = re.findall(r"^## (\d+\.\d+\.\d+)\b", changelog,
                              re.MULTILINE)
        self.assertTrue(releases,
                        "CHANGELOG.md has no versioned release heading")
        latest = max(releases,
                     key=lambda v: tuple(int(p) for p in v.split(".")))
        self.assertEqual(
            loophalt.VERSION, latest,
            f"VERSION is {loophalt.VERSION} but the newest CHANGELOG "
            f"release is {latest}")


class TestScanTargetValidation(unittest.TestCase):
    """A missing scan target must not look like a clean scan (issue #68):
    exit 2 and name the path; a target with nothing scannable warns but
    keeps normal scan semantics."""

    def test_diff_scan_reports_only_changed_lines(self):
        """--diff REF keeps findings on changed lines and drops the
        pre-existing ones on untouched lines (diff-aware scan)."""
        import shutil as _shutil
        if _shutil.which("git") is None:
            self.skipTest("git not available")
        base = tempfile.mkdtemp()
        try:
            def git(*a):
                subprocess.run(["git", "-C", base] + list(a),
                               capture_output=True, text=True, check=True)
            git("init", "-q", ".")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            app = os.path.join(base, "app.py")
            with open(app, "w") as fh:
                fh.write('import subprocess\nx = 1\n'
                         'subprocess.call("ls " + y, shell=True)\n')
            git("add", "-A")
            git("commit", "-qm", "base")
            with open(app, "w") as fh:
                fh.write('import subprocess\nx = 1\n'
                         'subprocess.call("ls " + y, shell=True)\n'
                         'z = 2\npassword = "hunter2secret"\n')
            code, report = scan_json(base)
            self.assertEqual(len(report["findings"]), 2,
                             "full scan sees both findings")
            code, report = scan_json(base, "--diff", "HEAD")
            findings = report["findings"]
            self.assertEqual(len(findings), 1,
                             "--diff keeps only the changed-line finding")
            self.assertEqual(findings[0]["rule_id"], "SEC002")
            self.assertEqual(findings[0]["line"], 5)
        finally:
            shutil.rmtree(base)

    def test_diff_scan_includes_untracked_files(self):
        """Issue #490: a file that was never `git add`ed is new in full,
        so --diff reports its findings. A file .gitignore ignores, at the
        top or in a nested directory, stays out, and what --diff reported
        for tracked changes does not change."""
        sys.path.insert(0, ROOT)
        import loophalt
        if shutil.which("git") is None:
            self.skipTest("git not available")
        vuln = 'import os\nimport sys\nos.system(sys.argv[1])\n'
        with tempfile.TemporaryDirectory() as base:
            base = os.path.realpath(base)

            def git(*args):
                subprocess.run(["git", "-C", base] + list(args),
                               capture_output=True, text=True, check=True)

            def write(rel, text):
                path = os.path.join(base, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as fh:
                    fh.write(text)
                return path

            git("init", "-q", ".")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            old = write("old.py", 'x = "safe"\n')
            write(".gitignore", "*.gen.py\nscratch/\n")
            git("add", "-A")
            git("commit", "-qm", "base")

            # tracked change only: the map is what it was before
            write("old.py", 'x = "safe"\ny = 2\n')
            self.assertEqual(loophalt._changed_lines(base, "HEAD"),
                             {old: {2}})

            new = write("newfile.py", vuln)
            nested = write("pkg/new_nested.py", vuln + "z = 1")
            write("a.gen.py", vuln)
            write("scratch/sub/b.py", vuln)
            write("notes.txt", "not source\n")
            self.assertEqual(loophalt._changed_lines(base, "HEAD"),
                             {old: {2}, new: {1, 2, 3},
                              nested: {1, 2, 3, 4}})

            code, report = scan_json(base, "--diff", "HEAD")
            self.assertEqual(
                sorted((os.path.relpath(f["path"], base), f["rule_id"],
                        f["line"]) for f in report["findings"]),
                [("newfile.py", "CMD002", 3),
                 ("pkg/new_nested.py", "CMD002", 3)])
            # the full scan sees the ignored files, so they were left out
            # by --diff and not by the scanner
            code, full = scan_json(base)
            paths = {os.path.relpath(f["path"], base)
                     for f in full["findings"]}
            self.assertIn("a.gen.py", paths)
            self.assertIn(os.path.join("scratch", "sub", "b.py"), paths)

            # once the file is staged it is reported as before
            git("add", "newfile.py")
            code, report = scan_json(base, "--diff", "HEAD")
            self.assertIn("newfile.py",
                          {os.path.relpath(f["path"], base)
                           for f in report["findings"]})

    def test_history_scan_finds_removed_secret(self):
        """--history scans committed blobs, so a secret that was
        committed and later removed is still reported (path@sha)."""
        import shutil as _shutil
        if _shutil.which("git") is None:
            self.skipTest("git not available")
        base = tempfile.mkdtemp()
        try:
            def git(*a):
                subprocess.run(["git", "-C", base] + list(a),
                               capture_output=True, text=True, check=True)
            git("init", "-q", ".")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            app = os.path.join(base, "app.py")
            with open(app, "w") as fh:
                fh.write('password = "oldsecret123"\nx = 1\n')
            git("add", "-A")
            git("commit", "-qm", "add app with secret")
            with open(app, "w") as fh:
                fh.write("x = 1\n")
            git("add", "-A")
            git("commit", "-qm", "remove secret")
            code, report = scan_json(base)
            self.assertEqual(report["findings"], [],
                             "working tree is clean after removal")
            code, report = scan_json(base, "--history")
            self.assertEqual(len(report["findings"]), 1)
            f = report["findings"][0]
            self.assertEqual(f["rule_id"], "SEC002")
            self.assertTrue(f["path"].startswith("app.py@"),
                            f"history finding is labelled path@sha: {f['path']}")
        finally:
            shutil.rmtree(base)

    def test_history_rejects_diff(self):
        """Issue #493: --history --diff can never report anything —
        history findings live under a temp tree the diff filter cannot
        match, so the combination silently reported a clean history
        (exit 0). Reject it with a usage error instead, and keep each
        flag working on its own."""
        if shutil.which("git") is None:
            self.skipTest("git not available")
        base = tempfile.mkdtemp()
        try:
            def git(*a):
                subprocess.run(["git", "-C", base] + list(a),
                               capture_output=True, text=True, check=True)
            git("init", "-q", ".")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            app = os.path.join(base, "vuln.py")
            with open(app, "w") as fh:
                fh.write("import os, sys\nos.system(sys.argv[1])\n")
            git("add", "-A")
            git("commit", "-qm", "add vuln")
            # line 2 changed vs HEAD, so --diff HEAD sees it too
            with open(app, "w") as fh:
                fh.write("import os, sys\n"
                         "os.system(sys.argv[1])  # comment\n")
            proc, report = run_scan_full(base, "--history")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(len(report["findings"]), 1)
            self.assertEqual(report["findings"][0]["rule_id"], "CMD002")
            proc, report = run_scan_full(base, "--diff", "HEAD")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(len(report["findings"]), 1)
            self.assertEqual(report["findings"][0]["rule_id"], "CMD002")
            proc, report = run_scan_full(base, "--history",
                                         "--diff", "HEAD")
            self.assertEqual(proc.returncode, 2)
            self.assertIsNone(report)
            self.assertIn("--history cannot be combined with --diff",
                          proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
        finally:
            shutil.rmtree(base)

    def test_history_scan_accepts_a_file_inside_the_repo(self):
        """A file target audits the whole repository's committed history,
        just as a directory target does, not the uncommitted file."""
        if shutil.which("git") is None:
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as base:
            def git(*args):
                subprocess.run(["git", "-C", base] + list(args),
                               capture_output=True, text=True, check=True)
            git("init", "-q", ".")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            os.mkdir(os.path.join(base, "nested"))
            app = os.path.join(base, "nested", "app.py")
            secret = os.path.join(base, "secret.py")
            with open(app, "w") as fh:
                fh.write("x = 1\n")
            with open(secret, "w") as fh:
                fh.write('password = "oldsecret123"\n')  # loophalt:ignore SEC002
            git("add", "nested/app.py", "secret.py")
            git("commit", "-qm", "add files")
            with open(secret, "w") as fh:
                fh.write("x = 1\n")
            git("add", "secret.py")
            git("commit", "-qm", "remove secret")
            # This new secret belongs only to the working tree and must
            # not be included in any history scan.
            with open(app, "w") as fh:
                fh.write('password = "uncommittedsecret123"\n')  # loophalt:ignore SEC002
            proc, expected = run_scan_full(base, "--history")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(len(expected["findings"]), 1)
            finding = expected["findings"][0]
            self.assertEqual(finding["rule_id"], "SEC002")
            self.assertTrue(finding["path"].startswith("secret.py@"))
            for target in (app, os.path.relpath(app, ROOT),
                           os.path.dirname(app), secret):
                with self.subTest(target=target):
                    proc, report = run_scan_full(target, "--history")
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    self.assertIsNotNone(report)
                    self.assertEqual(report["findings"], expected["findings"])

    def test_history_file_outside_a_repo_fails_cleanly(self):
        if shutil.which("git") is None:
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as base:
            app = os.path.join(base, "app.py")
            with open(app, "w") as fh:
                fh.write("x = 1\n")
            # TMPDIR may be inside a checkout. Keep Git from discovering
            # a repository above this fixture, including through symlinks.
            with mock.patch.dict(os.environ, {
                    "GIT_CEILING_DIRECTORIES": os.path.dirname(
                        os.path.realpath(base))}):
                proc, report = run_scan_full(app, "--history")
            self.assertEqual(proc.returncode, 2)
            self.assertIsNone(report)
            self.assertIn("--history:", proc.stderr)
            self.assertIn("not a git repository", proc.stderr.lower())
            self.assertNotIn("Traceback", proc.stderr)

    def test_missing_path_exits_2_and_names_the_path(self):
        base = tempfile.mkdtemp()
        missing = os.path.join(base, "no-such-dir")
        try:
            proc, report = run_scan_full(missing)
            self.assertEqual(
                proc.returncode, 2,
                "a missing scan path must exit 2, not look clean")
            self.assertIsNone(
                report, "no JSON report should be written for a missing "
                        "path")
            self.assertIn("no-such-dir", proc.stderr)
            self.assertNotIn("No loophalts found", proc.stdout)
        finally:
            shutil.rmtree(base)

    def test_empty_directory_warns_zero_files(self):
        empty = tempfile.mkdtemp()
        try:
            proc, report = run_scan_full(empty)
            self.assertEqual(proc.returncode, 0)
            self.assertIsNotNone(report)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["summary"]["files_scanned"], 0)
            self.assertIn("scanned 0", proc.stderr)
        finally:
            shutil.rmtree(empty)

    def test_unsupported_file_warns_zero_files(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "notes.xyz"), "w",
                      encoding="utf-8") as fh:
                fh.write("hello\n")
            proc, report = run_scan_full(d)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["summary"]["files_scanned"], 0)
            self.assertIn("scanned 0", proc.stderr)
        finally:
            shutil.rmtree(d)

    def test_real_scan_does_not_warn_zero(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "clean.py"), "w",
                      encoding="utf-8") as fh:
                fh.write("x = 1\n")
            proc, report = run_scan_full(d)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["summary"]["files_scanned"], 1)
            self.assertNotIn("scanned 0", proc.stderr)
        finally:
            shutil.rmtree(d)


class TestStdinScan(unittest.TestCase):
    """`scan -` reads piped code (issue #143): the full rule set,
    inline suppressions, config and exit-code contract behave exactly
    as for a file scan, with the synthetic filename in reports."""

    def test_eval_via_stdin_reports_eval001(self):
        """The issue's acceptance criterion: piped eval(x) reports
        EVAL001 and exits per the normal contract."""
        code, findings = scan_stdin("eval(x)\n", "--stdin-lang", "py")
        self.assertEqual(code, 1, "critical EVAL001 must exit 1")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "EVAL001")
        self.assertEqual(findings[0]["path"], "<stdin>")
        self.assertEqual(findings[0]["line"], 1)

    def test_clean_snippet_via_stdin_exits_zero(self):
        proc, report = run_scan_stdin("x = 1\n", "--stdin-lang", "py")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["files_scanned"], 1)
        self.assertIn("No loophalts found", proc.stdout)

    def test_stdin_filename_guesses_language_and_path(self):
        code, findings = scan_stdin("eval(x)\n",
                                    "--stdin-filename", "app.py")
        self.assertEqual(code, 1)
        self.assertEqual(findings[0]["rule_id"], "EVAL001")
        self.assertEqual(findings[0]["path"], "app.py")

    def test_stdin_lang_wins_over_filename(self):
        # --stdin-lang states the language even when the filename
        # would guess another one; the filename still names the report.
        # The input must distinguish the languages: eval(x) fires
        # EVAL001 in both Python and JS, so it would pass even if
        # --stdin-lang were ignored (PR #417 review fix). rand() for
        # a token fires RAND005 only in Ruby.
        code, findings = scan_stdin("token = rand(1000000)\n",
                                    "--stdin-lang", "rb",
                                    "--stdin-filename", "app.py")
        self.assertEqual(code, 0, "RAND005 is medium, below the "
                         "default --fail-on high")
        self.assertEqual([f["rule_id"] for f in findings], ["RAND005"])
        self.assertEqual(findings[0]["path"], "app.py")

    def test_stdin_csharp_rule_via_stdin_lang(self):
        # a language added after the issue was filed (C#, #42) works
        # through --stdin-lang exactly like the original four.
        code, findings = scan_stdin(
            'var cmd = new SqlCommand("SELECT * FROM t WHERE id = " + id);\n',
            "--stdin-lang", "cs")
        self.assertEqual(code, 1)
        self.assertEqual(
            [f["rule_id"] for f in findings], ["SQLI006"],
            "C# SQL injection must flag through stdin")
        self.assertEqual(findings[0]["path"], "<stdin>")

    def test_stdin_without_language_exits_2(self):
        proc, report = run_scan_stdin("eval(x)\n")
        self.assertEqual(proc.returncode, 2)
        self.assertIsNone(report, "no JSON report on a usage error")
        self.assertIn("--stdin-lang", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_stdin_filename_with_unknown_extension_exits_2(self):
        proc, report = run_scan_stdin("eval(x)\n",
                                      "--stdin-filename", "notes.xyz")
        self.assertEqual(proc.returncode, 2)
        self.assertIsNone(report)
        self.assertIn("--stdin-lang", proc.stderr)

    def test_stdin_cannot_combine_with_file_paths(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "-", SCANNER,
             "--stdin-lang", "py", "--no-color"],
            input="eval(x)\n", capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot be combined", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_write_baseline_rejects_stdin(self):
        """Issue #495: stdin --write-baseline must not write a baseline
        no later file scan can match."""
        sample = "import os, sys\nos.system(sys.argv[1])\n"
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "stdin_base.json")
            src = os.path.join(d, "stdin_real.py")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "-",
                 "--stdin-filename", src,
                 "--write-baseline", base, "--no-color"],
                input=sample, capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--write-baseline cannot be used with stdin",
                          proc.stderr)
            self.assertNotIn("Baseline written", proc.stdout)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertFalse(os.path.exists(base))

            with open(src, "w", encoding="utf-8") as fh:
                fh.write(sample)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", src,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Baseline written", proc.stdout)
            self.assertTrue(os.path.isfile(base))

    def test_stdin_inline_suppression_is_honoured(self):
        code, findings = scan_stdin(
            "eval(x)  # loophalt:ignore EVAL001\n", "--stdin-lang", "py")
        self.assertEqual(code, 0)
        self.assertEqual(findings, [])

    def test_stdin_severity_filter_applies_to_whole_run(self):
        # SEC002 is high: --severity critical filters it from the
        # report and the exit code, exactly as for a file scan.
        code, findings = scan_stdin(
            'password = "hunter2secret"\n', "--stdin-lang", "py",
            "--severity", "critical")
        self.assertEqual(code, 0)
        self.assertEqual(findings, [])

    def test_stdin_config_disable_from_filename_directory(self):
        # .loophalt.json in --stdin-filename's directory disables the
        # rule, as it would for the file itself.
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, ".loophalt.json"), "w") as fh:
                json.dump({"disable": ["EVAL001"]}, fh)
            code, findings = scan_stdin(
                "eval(x)\n", "--stdin-filename",
                os.path.join(d, "app.py"))
            self.assertEqual(code, 0)
            self.assertEqual(findings, [])
        finally:
            shutil.rmtree(d)

    def test_stdin_sarif_report_uses_valid_uri(self):
        # `<stdin>` is not a valid URI reference (SARIF 2.1.0
        # §3.14.3), so stdin findings are reported under the plain
        # relative reference "stdin" (PR #417 review fix).
        with tempfile.NamedTemporaryFile(suffix=".sarif",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "-",
                 "--sarif", out, "--no-color", "--stdin-lang", "py"],
                input="eval(x)\n", capture_output=True, text=True,
                cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                sarif = json.load(fh)
            results = sarif["runs"][0]["results"]
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["ruleId"], "EVAL001")
            loc = results[0]["locations"][0]["physicalLocation"]
            self.assertEqual(
                loc["artifactLocation"]["uri"], "stdin")
        finally:
            os.unlink(out)

    def test_stdin_oversized_pipe_is_skipped_not_read(self):
        # The --max-size cap bounds the read itself (PR #417 review
        # fix): a pipe far past the cap is skipped, not slurped.
        proc, report = run_scan_stdin(
            "eval(x)\n" * 500, "--stdin-lang", "py", "--max-size", "1")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["skipped"], 1)
        self.assertEqual(report["summary"]["files_scanned"], 0)

    def test_stdin_diff_exits_2(self):
        # --diff filters findings to git-changed lines, and there is
        # no git path for piped code: refusing beats silently
        # dropping every finding and exiting 0 (PR #417 review fix).
        proc, report = run_scan_stdin(
            "eval(x)\n", "--stdin-lang", "py", "--diff", "HEAD")
        self.assertEqual(proc.returncode, 2)
        self.assertIsNone(report, "no JSON report on a usage error")
        self.assertIn("--diff", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_stdin_baseline_matches_file_baseline(self):
        # A baseline written from a file scan suppresses the same
        # content piped through stdin with that file's name (PR #417
        # review fix: the baseline root used to derive from "-").
        d = tempfile.mkdtemp()
        try:
            target = os.path.join(d, "app.py")
            with open(target, "w") as fh:
                fh.write("eval(x)\n")
            base = os.path.join(d, "base.json")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=d)
            self.assertEqual(proc.returncode, 0)
            proc, report = run_scan_stdin(
                "eval(x)\n", "--stdin-filename", target,
                "--baseline", base)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
        finally:
            shutil.rmtree(d)

    def test_stdin_shebang_on_disk_is_ignored(self):
        # The language comes from --stdin-lang or the filename's
        # extension, never from a shebang on the file at
        # --stdin-filename (PR #417 review fix): that file may be an
        # unrelated script.
        d = tempfile.mkdtemp()
        try:
            script = os.path.join(d, "script")
            with open(script, "w") as fh:
                fh.write("#!/usr/bin/env python3\n")
            code, findings = scan_stdin(
                "token = rand(1000000)\n", "--stdin-lang", "rb",
                "--stdin-filename", script)
            self.assertEqual([f["rule_id"] for f in findings],
                             ["RAND005"])
        finally:
            shutil.rmtree(d)

    def test_stdin_extensionless_filename_without_lang_exits_2(self):
        # With no extension and no on-disk shebang to consult, the
        # language must be stated (PR #417 review fix).
        d = tempfile.mkdtemp()
        try:
            script = os.path.join(d, "script")
            with open(script, "w") as fh:
                fh.write("#!/usr/bin/env python3\n")
            proc, report = run_scan_stdin(
                "token = rand(1000000)\n", "--stdin-filename", script)
            self.assertEqual(proc.returncode, 2)
            self.assertIsNone(report)
            self.assertIn("--stdin-lang", proc.stderr)
        finally:
            shutil.rmtree(d)

    def test_stdin_excluded_filename_is_skipped(self):
        # An excluded --stdin-filename is skipped like an ignored
        # file, before any piped bytes are read (PR #417 review fix).
        proc, report = run_scan_stdin(
            "eval(x)\n", "--stdin-filename", "app.py",
            "--exclude", "app.py")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["ignored"], 1)
        self.assertEqual(report["summary"]["files_scanned"], 0)

    def test_stdin_loophaltignore_skips_filename(self):
        # .loophaltignore in the filename's directory applies to a
        # stdin scan exactly as to a file scan (PR #417 review fix).
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, ".loophaltignore"), "w") as fh:
                fh.write("app.py\n")
            proc, report = run_scan_stdin(
                "eval(x)\n", "--stdin-filename",
                os.path.join(d, "app.py"))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["summary"]["ignored"], 1)
        finally:
            shutil.rmtree(d)

    def test_stdin_binary_input_is_skipped(self):
        # Piped bytes with a NUL in the first 8 KB are skipped like a
        # binary file (PR #417 review fix).
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "-",
                 "--json", out, "--no-color", "--stdin-lang", "py"],
                input=b"eval(x)\n\x00\x01\x02binary\n" * 200,
                capture_output=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(out) as fh:
                report = json.load(fh)
            self.assertEqual(report["findings"], [])
            self.assertEqual(report["summary"]["skipped"], 1)
            self.assertEqual(report["summary"]["files_scanned"], 0)
        finally:
            os.unlink(out)

    def test_stdin_fix_dry_with_fifo_filename_does_not_block(self):
        # --fix-dry used to read --stdin-filename off disk before
        # overwriting it with the piped lines, so a FIFO filename
        # blocked forever (PR #417 review fix). The suggestion must
        # also use the Ruby value: the old code dispatched on the
        # report path, so a Ruby TLS002 finding piped through stdin
        # got the Python "TLSv1.2".
        d = tempfile.mkdtemp()
        fifo = os.path.join(d, "app.rb")
        try:
            os.mkfifo(fifo)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", "-",
                 "--no-color", "--stdin-lang", "rb",
                 "--stdin-filename", fifo, "--fix-dry"],
                input='ctx.ssl_version = "TLSv1"\n',
                capture_output=True, text=True, cwd=ROOT, timeout=15)
            self.assertEqual(proc.returncode, 0)
            # Assert on the suggested diff only: the rule's own fix
            # prose legitimately mentions "TLSv1.2".
            suggested = proc.stdout.split("Suggested fixes", 1)[1]
            self.assertIn('"TLSv1_2"', suggested)
            self.assertNotIn("TLSv1.2", suggested)
        finally:
            os.unlink(fifo)
            shutil.rmtree(d)


class TestSSRFHttpClients(unittest.TestCase):
    """SSRF001 must cover httpx (Python) and https/http.get (Node)."""

    PY_SAMPLE = (
        "import httpx\n"
        "from flask import request\n"
        "\n"
        "@app.route('/tainted')\n"
        "def tainted():\n"
        "    url = request.args.get('url')\n"
        "    return httpx.get(url).text\n"  # loophalt: skip=SSRF001
        "\n"
        "@app.route('/literal')\n"
        "def literal():\n"
        "    return httpx.get('https://example.com/status').text\n"
    )

    JS_SAMPLE = (
        "const https = require('https');\n"
        "const http = require('http');\n"
        "app.get('/tainted', (req, res) => {\n"
        "  const target = req.query.url;\n"
        "  https.get(target, (r) => r.pipe(res));\n"
        "  http.get(target, (r) => r.pipe(res));\n"
        "});\n"
        "app.get('/literal', (req, res) => {\n"
        "  https.get('https://example.com/status', (r) => r.pipe(res));\n"
        "  http.get('http://example.com/status', (r) => r.pipe(res));\n"
        "});\n"
    )

    def _ssrf_lines(self, sample, suffix):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "sample" + suffix)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(sample)
            _, findings = scan(path)
            return sorted(f["line"] for f in findings
                          if f["rule_id"] == "SSRF001")
        finally:
            shutil.rmtree(d)

    def test_httpx_and_node_http_get_flagged_only_when_dynamic(self):
        py_lines = self._ssrf_lines(self.PY_SAMPLE, ".py")
        js_lines = self._ssrf_lines(self.JS_SAMPLE, ".js")
        self.assertEqual(py_lines, [7],
                         f"httpx.get(tainted) must fire on line 7 only, "
                         f"got lines {py_lines}")
        self.assertEqual(js_lines, [5, 6],
                         f"https/http.get(tainted) must fire on lines 5-6 "
                         f"only, got lines {js_lines}")

    def test_aiohttp_session_and_go_client_flagged_only_when_dynamic(self):
        aio_sample = (
            "import aiohttp\n"
            "from flask import request\n"
            "\n"
            "@app.route('/tainted')\n"
            "async def tainted():\n"
            "    url = request.args.get('url')\n"
            "    async with aiohttp.ClientSession() as session:\n"
            "        async with session.get(url) as resp:\n"
            "            return await resp.text()\n"
            "\n"
            "@app.route('/literal')\n"
            "async def literal():\n"
            "    async with aiohttp.ClientSession() as session:\n"
            "        async with session.get('https://example.com/s') as resp:\n"
            "            return await resp.text()\n"
        )
        go_sample = (
            "package main\n"
            "\n"
            "import (\n"
            "\t\"net/http\"\n"
            ")\n"
            "\n"
            "var client = &http.Client{}\n"
            "\n"
            "func tainted(w http.ResponseWriter, r *http.Request) {\n"
            "\ttarget := r.FormValue(\"url\")\n"
            "\tresp, err := client.Get(target)\n"
            "\t_, _ = resp, err\n"
            "}\n"
            "\n"
            "func literal(w http.ResponseWriter, r *http.Request) {\n"
            "\tresp, err := client.Get(\"https://example.com/s\")\n"
            "\t_, _ = resp, err\n"
            "}\n"
            "\n"
            "type svc struct{ client *http.Client }\n"
            "\n"
            "func (s *svc) fetch(r *http.Request) {\n"
            "\ttarget := r.FormValue(\"url\")\n"
            "\tresp, err := s.client.Get(target)\n"
            "\t_, _ = resp, err\n"
            "}\n"
        )
        aio_lines = self._ssrf_lines(aio_sample, ".py")
        go_lines = self._ssrf_lines(go_sample, ".go")
        self.assertEqual(aio_lines, [8],
                         f"aiohttp session.get(tainted) must fire on line 8 "
                         f"only, got lines {aio_lines}")
        self.assertEqual(go_lines, [11, 24],
                         f"http.Client client.Get(tainted) must fire on lines "
                         f"11 and 24 (selector receiver s.client) only, got "
                         f"lines {go_lines}")

    def test_ruby_http_clients_flagged_only_when_dynamic(self):
        rb_sample = (
            "require 'open-uri'\n"
            "require 'net/http'\n"
            "\n"
            "url = params[:url]\n"
            "body = Net::HTTP.get(URI(url))\n"
            "feed_body = URI.open(params[:feed]).read\n"
            "resp = HTTParty.get(params[:endpoint])\n"
            "RestClient.get(params[:url])\n"
            "Faraday.get(\"https://api.example.com/#{params[:path]}\")\n"
            "data = open(params[:feed])\n"
            "Net::HTTP.post(URI(url), \"x=1\")\n"
            "parsed = URI.parse(url).open.read\n"
            "body2 = Net::HTTP.get(URI(\"https://api.example.com/status\"))\n"
            "resp2 = HTTParty.get(\"https://api.example.com/v1/ping\")\n"
            "# Net::HTTP.get(URI(url))\n"
        )
        rb_lines = self._ssrf_lines(rb_sample, ".rb")
        self.assertEqual(rb_lines, [5, 6, 7, 8, 9, 10, 11, 12],
                         f"Ruby SSRF sinks must fire on lines 5-12 only, "
                         f"got lines {rb_lines}")

    def test_csharp_and_rust_http_clients_flagged_only_when_dynamic(self):
        cs_sample = (
            "using System.Net.Http;\n"
            "\n"
            "public class Fetch\n"
            "{\n"
            "    public async Task Get(HttpRequest Request)\n"
            "    {\n"
            "        var http = new HttpClient();\n"
            "        var target = Request.Query[\"url\"];\n"
            "        var resp = await http.GetAsync(target);\n"
            "        var resp2 = await http.PostAsync(Request.Query[\"endpoint\"], null);\n"
            "        var resp3 = await http.GetStringAsync(\"https://api.example.com/\" + target);\n"
            "        var safe = await http.GetAsync(\"https://api.example.com/health\");\n"
            "        var other = new OtherClient();\n"
            "        var miss = await other.GetAsync(target);\n"
            "        // var hidden = await http.GetAsync(target);\n"
            "    }\n"
            "}\n"
        )
        rs_sample = (
            "use std::env;\n"
            "\n"
            "async fn fetch() {\n"
            "    let target = std::env::args().nth(1).unwrap();\n"
            "    let body = reqwest::get(&target).await.unwrap();\n"
            "    let direct = reqwest::post(&std::env::args().nth(2).unwrap()).await.unwrap();\n"
            "    let http = reqwest::Client::new();\n"
            "    let resp = http.get(&target).send().await.unwrap();\n"
            "    let chained = reqwest::Client::new().get(&target).send().await.unwrap();\n"
            "    let safe = reqwest::get(\"https://api.example.com/health\").await.unwrap();\n"
            "    let other = OtherClient::new();\n"
            "    let miss = other.get(&target).send().await.unwrap();\n"
            "    // let hidden = reqwest::get(&target).await.unwrap();\n"
            "}\n"
        )
        cs_lines = self._ssrf_lines(cs_sample, ".cs")
        rs_lines = self._ssrf_lines(rs_sample, ".rs")
        self.assertEqual(cs_lines, [9, 10, 11],
                         f"HttpClient GetAsync/PostAsync/GetStringAsync "
                         f"with a tainted URL must fire on lines 9-11 only, "
                         f"got lines {cs_lines}")
        self.assertEqual(rs_lines, [5, 6, 8, 9],
                         f"reqwest::get/post, a Client::new() variable and "
                         f"a Client::new() chain with a tainted URL must "
                         f"fire on lines 5, 6, 8 and 9 only, got lines "
                         f"{rs_lines}")

    def test_tls002_csharp_version_pins(self):
        """Issue #701: TLS002 ported to C# — SslProtocols.Tls /
        Tls10 / Tls11 and SecurityProtocolType.Tls / Tls11 fire;
        Tls12 / Tls13 stay silent."""
        sample = (
            "using System.Net;\n"
            "using System.Net.Security;\n"
            "\n"
            "public class Tls\n"
            "{\n"
            "    public void Old()\n"
            "    {\n"
            "        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;\n"
            "        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;\n"
            "        var opts = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls };\n"
            "        var handler = new HttpClientHandler();\n"
            "        handler.SslProtocols = SslProtocols.Tls10;\n"
            "        var modern = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };\n"
            "        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;\n"
            "        handler.SslProtocols = SslProtocols.Tls13;\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            target = os.path.join(tmpdir, "sample.cs")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(sample)
            _, findings = scan(target)
        lines = sorted(f["line"] for f in findings
                       if f["rule_id"] == "TLS002")
        self.assertEqual(lines, [8, 9, 10, 12],
                         f"TLS002 must fire on the Tls/Tls10/Tls11 pins "
                         f"only, got lines {lines}")


class TestRuleExceptionDiagnostics(unittest.TestCase):
    """A crashing rule must not kill a scan, but must not be silent
    either: with LOOPHALT_DEBUG set it is reported on stderr (issue #103)."""

    def test_crashing_rule_reported_with_debug(self):
        import io
        from contextlib import redirect_stderr
        sys.path.insert(0, ROOT)
        import loophalt

        def rule_crash(ctx):
            raise ValueError("boom")

        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("x = 1\n")
            path = tmp.name
        lang = loophalt.detect_lang(path)
        entry = ("CRASH999", (lang,), rule_crash)
        errors = getattr(loophalt, "_rule_errors", [])
        saved_errors = list(errors)
        old_env = os.environ.get("LOOPHALT_DEBUG")
        loophalt.RULES.append(entry)
        os.environ["LOOPHALT_DEBUG"] = "1"
        err = io.StringIO()
        try:
            with redirect_stderr(err):
                loophalt.scan_file(path)
        finally:
            loophalt.RULES.remove(entry)
            errors[:] = saved_errors  # drop the synthetic CRASH999 entry
            if old_env is None:
                os.environ.pop("LOOPHALT_DEBUG", None)
            else:
                os.environ["LOOPHALT_DEBUG"] = old_env
            os.unlink(path)
        self.assertIn("CRASH999", err.getvalue(),
                      "no debug diagnostic for crashing rule on stderr")

    def test_crashing_rule_makes_scan_incomplete(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        sys.path.insert(0, ROOT)
        import loophalt

        def rule_crash(ctx):
            raise ValueError("boom")

        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("x = 1\n")
            path = tmp.name
        lang = loophalt.detect_lang(path)
        entry = ("CRASH999", (lang,), rule_crash)
        errors = loophalt._rule_errors
        saved_errors = list(errors)
        try:
            clean_out = io.StringIO()
            clean_err = io.StringIO()
            with redirect_stdout(clean_out), redirect_stderr(clean_err):
                clean_result = loophalt.main(["scan", path, "--no-color"])
            self.assertEqual(clean_result, 0)
            self.assertEqual(clean_out.getvalue(), "✓ No loophalts found.\n")
            self.assertEqual(clean_err.getvalue(), "")

            loophalt.RULES.append(entry)
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                result = loophalt.main(["scan", path, "--no-color",
                                        "--fail-on", "never"])
        finally:
            if entry in loophalt.RULES:
                loophalt.RULES.remove(entry)
            errors[:] = saved_errors
            os.unlink(path)

        self.assertEqual(result, 2,
                         "a crashed rule must fail even with --fail-on never")
        self.assertIn("No loophalts found.", out.getvalue())
        self.assertIn("scan incomplete", err.getvalue())
        self.assertIn("CRASH999", err.getvalue())
        self.assertIn(repr(path), err.getvalue())

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "sample.py")
            with open(path, "w", encoding="utf-8") as sample:
                sample.write("x = 1\n")
            baseline = os.path.join(tmpdir, "baseline.json")
            out = io.StringIO()
            err = io.StringIO()
            loophalt.RULES.append(entry)
            try:
                with redirect_stdout(out), redirect_stderr(err):
                    result = loophalt.main([
                        "scan", path, "--no-color", "--write-baseline",
                        baseline])
            finally:
                loophalt.RULES.remove(entry)
                errors[:] = saved_errors
            self.assertEqual(result, 2)
            self.assertFalse(os.path.exists(baseline),
                             "an incomplete scan must not write a baseline")
            self.assertIn("scan incomplete", err.getvalue())


class TestCorpusNoRuleExceptions(unittest.TestCase):
    """Every rule runs without raising over the fixture corpus and over
    malformed input (issue #103): a crashing rule fails CI."""

    MALFORMED = {
        "empty.py": "",
        "unterminated.js": "function (((  \r\n`open\n'never closed\n",
        "mixed_eol.php": "<?php\r\n$x = 'a';\r$y = \"b\n\n",
        "long_line.go": "package main\n" + "x := " + "1+" * 50000 + "1\n",
        "unicode.ts": "const s = \"héllo 世界\";\n\t const = ;\n",
        "nul.py": "x = 1\n\x00\x00 eval(\n",
    }

    def test_no_rule_exceptions_on_corpus_or_malformed(self):
        import loophalt
        fixtures = os.path.join(ROOT, "tests", "fixtures")
        paths = [os.path.join(fixtures, n)
                 for n in sorted(os.listdir(fixtures))
                 if os.path.isfile(os.path.join(fixtures, n))]
        tmpdir = tempfile.mkdtemp()
        try:
            for name, text in self.MALFORMED.items():
                p = os.path.join(tmpdir, name)
                with open(p, "w", encoding="utf-8", newline="") as f:
                    f.write(text)
                paths.append(p)
            errors = loophalt._rule_errors
            saved = list(errors)
            del errors[:]
            try:
                for p in paths:
                    loophalt.scan_file(p)
                raised = list(errors)
            finally:
                errors[:] = saved
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        self.assertEqual(raised, [],
                         f"rules raised exceptions: {raised}")


class TestCry004JsIvPosition(unittest.TestCase):
    """CRY004 (JS) must check the IV (third) argument of createCipheriv."""

    def test_hardcoded_iv_flagged_not_key(self):
        src = ("const a = crypto.createCipheriv('aes-256-cbc', 'mysecretkey123456', iv);\n"
               "const b = crypto.createCipheriv('aes-256-cbc', key, '0123456789abcdef');\n")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        lines = sorted(f["line"] for f in findings if f["rule_id"] == "CRY004")
        self.assertIn(2, lines,
                      "CRY004 must flag a hardcoded IV in the third argument")
        self.assertNotIn(1, lines,
                         "CRY004 must not flag a hardcoded key in the second argument")

    def test_no_match_across_statements(self):
        src = "createCipheriv(x, y); f(a, 'longliteral8');\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        self.assertNotIn("CRY004", [f["rule_id"] for f in findings],
                         "CRY004 must not match across a statement boundary")

    def test_lexer_respects_nested_arguments_strings_and_comments(self):
        src = (
            "createCipheriv(\n"
            "  'aes-256-cbc', makeKey('comma, inside'),\n"
            "  '0123456789abcdef' /* comment, with punctuation */\n"
            ");\n"
            "createCipheriv('aes-256-cbc', 'key; with, punctuation', iv);\n"
            "// createCipheriv('aes-256-cbc', key, '0123456789abcdef');\n"
        )
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        lines = [f["line"] for f in findings if f["rule_id"] == "CRY004"]
        self.assertEqual(lines, [1],
                         "only the actual hardcoded third argument should match")

    def test_static_template_iv_is_reported_but_interpolation_is_not(self):
        tick = chr(96)
        src = (
            "createCipheriv('aes-256-cbc', key, " + tick
            + "0123456789abcdef" + tick + ");\n"
            "createCipheriv('aes-256-cbc', key, " + tick
            + "prefix$" + "{iv}suffix" + tick + ");\n"
        )
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.js")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        lines = [f["line"] for f in findings if f["rule_id"] == "CRY004"]
        self.assertEqual(lines, [1])


class TestCry004Ruby(unittest.TestCase):
    """Issue #289: CRY004 ported to Ruby — a fixed string assigned
    to OpenSSL::Cipher#iv= reuses one IV for every message."""

    def _cry004_lines(self, src):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.rb")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "CRY004"), findings

    def test_fixed_iv_strings_flagged(self):
        q = chr(39)  # keep the Python CRY004 pattern off this file
        src = (
            "cipher = OpenSSL::Cipher.new('aes-256-cbc')\n"
            "cipher.iv = \"0123456789abcdef\"\n"
            "cipher.iv = " + q + "0123456789abcdef" + q + "\n"
            "cipher.iv = %q{0123456789abcdef}\n"
            "cipher.iv=\"0123456789abcdef\"\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [2, 3, 4, 5])

    def test_random_and_dynamic_ivs_stay_clean(self):
        src = (
            "cipher = OpenSSL::Cipher.new('aes-256-cbc')\n"
            "cipher.iv = SecureRandom.random_bytes(16)\n"
            "cipher.iv = OpenSSL::Random.random_bytes(16)\n"
            "cipher.iv = derived_iv\n"
            "cipher.iv = \"#{iv_prefix}0123456789\"\n"
            "cipher.iv = \"short\"\n"
            "iv = \"0123456789abcdef\"\n"
            "cipher.iv = iv\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [])

    def test_comparison_and_lookalike_setters_stay_clean(self):
        src = (
            "raise 'bad iv' if cipher.iv == \"0123456789abcdef\"\n"
            "obj.div = \"0123456789abcdef\"\n"
            "obj.ivx = \"0123456789abcdef\"\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [])

    def test_gcm_iv_reports_nonce_cwe(self):
        src = (
            "cipher = OpenSSL::Cipher.new('aes-256-gcm')\n"
            "cipher.iv = \"0123456789abcdef\"\n"
        )
        _, findings = self._cry004_lines(src)
        cry = [f for f in findings if f["rule_id"] == "CRY004"]
        self.assertEqual(len(cry), 1)
        self.assertEqual(cry[0]["cwe"], "CWE-323")


class TestCry004Csharp(unittest.TestCase):
    """Issue #697: CRY004 ported to C# — fixed bytes assigned to
    SymmetricAlgorithm.IV reuse one IV for every message."""

    def _cry004_lines(self, src):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.cs")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "CRY004"), findings

    def test_fixed_iv_assignments_flagged(self):
        src = (
            "using var aes = Aes.Create();\n"
            "aes.IV = Encoding.UTF8.GetBytes(\"0123456789abcdef\");\n"
            "aes.IV = Encoding.ASCII.GetBytes(@\"0123456789abcdef\");\n"
            "aes.IV = Convert.FromBase64String(\"AAECAwQFBgcICQoLDA0ODw==\");\n"
            "aes.IV = Convert.FromHexString(\"000102030405060708090a0b0c0d0e0f\");\n"
            "aes.IV = new byte[16] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };\n"
            "aes.IV = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10];\n"
            "var other = new AesManaged { IV = Encoding.UTF8.GetBytes(\"0123456789abcdef\") };\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [2, 3, 4, 5, 6, 7, 8])

    def test_random_and_dynamic_ivs_stay_clean(self):
        src = (
            "using var aes = Aes.Create();\n"
            "aes.GenerateIV();\n"
            "aes.IV = RandomNumberGenerator.GetBytes(16);\n"
            "aes.IV = Encoding.UTF8.GetBytes(ivText);\n"
            "aes.IV = Convert.FromBase64String(ivBase64);\n"
            "aes.IV = Encoding.UTF8.GetBytes($\"prefix-{suffix}\");\n"
            "aes.IV = Encoding.UTF8.GetBytes(\"short\");\n"
            "aes.IV = ivFromConfig;\n"
            "bool same = aes.IV == Encoding.UTF8.GetBytes(\"0123456789abcdef\");\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [])

    def test_zero_iv_is_cry005_not_cry004(self):
        src = (
            "using var aes = Aes.Create();\n"
            "aes.IV = new byte[16];\n"
            "aes.IV = new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };\n"
        )
        lines, findings = self._cry004_lines(src)
        self.assertEqual(lines, [])
        cry005 = sorted(f["line"] for f in findings
                        if f["rule_id"] == "CRY005")
        self.assertEqual(cry005, [2, 3])


class TestCry004Rust(unittest.TestCase):
    """Issue #698: CRY004 ported to Rust — fixed bytes passed as the
    IV argument to cbc::Encryptor / Decryptor construction reuse one
    IV for every message."""

    def _cry004_lines(self, src):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.rs")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "CRY004"), findings

    def test_fixed_iv_literals_flagged(self):
        src = (
            "fn f(key: &GenericArray<u8, U16>, iv: &GenericArray<u8, U16>) {\n"
            "    let _e1 = cbc::Encryptor::<Aes128>::new(key.into(), GenericArray::from_slice(b\"1234567890123456\"));\n"
            "    let _e2 = cbc::Decryptor::<Aes128>::new(key.into(), b\"1234567890123456\".into());\n"
            "    let _e3 = Encryptor::new(key.into(), [0u8; 16].into());\n"
            "    let _e4 = cbc::Encryptor::<Aes128>::new_from_slices(key.as_slice(), b\"1234567890123456\");\n"
            "    let _e5 = Encryptor::new(key.into(), [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8].into());\n"
            "    let _e6 = cbc::Encryptor::new(key, [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08].into());\n"
            "}\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [2, 3, 4, 5, 6, 7])

    def test_random_and_dynamic_ivs_stay_clean(self):
        src = (
            "fn f(key: &GenericArray<u8, U16>, iv: &GenericArray<u8, U16>) {\n"
            "    let _ok1 = cbc::Encryptor::<Aes128>::new(key.into(), iv);\n"
            "    let mut rng_iv = [0u8; 16];\n"
            "    OsRng.fill_bytes(&mut rng_iv);\n"
            "    let _ok2 = cbc::Encryptor::<Aes128>::new(key.into(), rng_iv.into());\n"
            "    let _ok3 = cbc::Decryptor::<Aes128>::new(key.into(), b\"short\".into());\n"
            "    let _ok4 = cbc::Encryptor::<Aes128>::new(b\"0123456789abcdef\".into(), iv);\n"
            "    let _ok5 = cbc::Encryptor::<Aes128>::new(key.into(), iv); // b\"1234567890123456\"\n"
            "}\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [])

    def test_short_and_multiline_ivs_stay_clean(self):
        # A short (< 8 byte) array is not a full IV, and a call split
        # across lines is out of scope for the per-line pattern table.
        src = (
            "fn f(key: &GenericArray<u8, U16>) {\n"
            "    let _o1 = cbc::Encryptor::new(key, [1u8, 2u8, 3u8].into());\n"
            "    let _o2 = cbc::Encryptor::<Aes128>::new(\n"
            "        key,\n"
            "        GenericArray::from_slice(b\"1234567890123456\"),\n"
            "    );\n"
            "}\n"
        )
        lines, _ = self._cry004_lines(src)
        self.assertEqual(lines, [])


class TestCry005Rust(unittest.TestCase):
    """Issue #835: CRY005 ported to Rust — a zero IV (all-zero array
    repeat) passed to cbc::Encryptor / Decryptor construction, or ECB
    mode via the ecb crate.
    """

    def _cry005_lines(self, src):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cipher.rs")
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "CRY005"), findings

    def test_zero_iv_variable_and_inline_flagged(self):
        src = (
            "use aes::Aes256;\n"
            "use cbc::{Encryptor, cipher::{KeyIvInit, BlockEncryptMut}};\n"
            "fn f(key: &[u8; 32]) {\n"
            "    let iv = GenericArray::from_slice(&[0u8; 16]);\n"
            "    let _c1 = Encryptor::<Aes256>::new(&key.into(), iv);\n"
            "    let _c2 = cbc::Encryptor::new(&key.into(), GenericArray::from_slice(&[0u8; 16]));\n"
            "    let zero = vec![0; 16];\n"
            "    let _c3 = cbc::Decryptor::new(&key.into(), zero.as_slice());\n"
            "    let slice_iv: &[u8] = &[0; 16];\n"
            "    let _c4 = cbc::Encryptor::new_from_slices(&key[..], slice_iv);\n"
            "}\n"
        )
        lines, _ = self._cry005_lines(src)
        self.assertEqual(lines, [5, 6, 8, 10])

    def test_ecb_flagged(self):
        src = (
            "fn f(key: &[u8; 32]) {\n"
            "    let _e1 = ecb::Encryptor::<Aes256>::new(&key.into());\n"
            "    let _e2 = Ecb::<Aes256, U16>::new(&key.into());\n"
            "    let _e3 = ecb::Decryptor::<Aes256>::new(&key.into());\n"
            "}\n"
        )
        lines, _ = self._cry005_lines(src)
        self.assertEqual(lines, [2, 3, 4])

    def test_multiline_call_flagged_on_opening_line(self):
        src = (
            "fn f(key: &[u8; 32]) {\n"
            "    let iv = GenericArray::from_slice(&[0u8; 16]);\n"
            "    let _c = cbc::Encryptor::<Aes256>::new(\n"
            "        &key.into(),\n"
            "        iv,\n"
            "    );\n"
            "}\n"
        )
        lines, _ = self._cry005_lines(src)
        self.assertEqual(lines, [3])

    def test_random_iv_gcm_and_variable_iv_stay_clean(self):
        src = (
            "fn f(key: &[u8; 32], iv: &[u8; 16]) {\n"
            "    let mut rng_iv = [0u8; 16];\n"
            "    OsRng.fill_bytes(&mut rng_iv);\n"
            "    let _ok1 = cbc::Encryptor::<Aes256>::new(&key.into(), rng_iv.into());\n"
            "    let _ok2 = Aes256Gcm::new(key.into());\n"
            "    let _ok3 = cbc::Encryptor::<Aes256>::new(&key.into(), iv.into());\n"
            "    let _ok4 = cbc::Encryptor::<Aes256>::new(&key.into(), [1u8; 16].into());\n"
            "}\n"
        )
        lines, _ = self._cry005_lines(src)
        self.assertEqual(lines, [])

    def test_comment_and_string_stay_clean(self):
        src = (
            "fn f(key: &[u8; 32]) {\n"
            "    // ecb::Encryptor::<Aes256>::new(&key.into()) in a comment is not code\n"
            "    let note = \"ecb::Encryptor::<Aes256>::new(&key.into()) in a string is not code\";\n"
            "    let _ = note;\n"
            "}\n"
        )
        lines, _ = self._cry005_lines(src)
        self.assertEqual(lines, [])

    def test_rs_cry005_fixture_lines(self):
        """Issue #835: every CRY005-marked line in rs_vuln.rs fires
        CRY005, and no other line in the fixture does. The `_e3` /
        `_c2` lines carry a dual `CRY004, CRY005` marker because an
        inline zero repeat is both rules' case, so the marker match is
        a trailing-comment search rather than an exact `// CRY005`.
        """
        _code, findings = scan(os.path.join(FIX, "rs_vuln.rs"))
        hit_lines = {f["line"] for f in findings
                     if f["rule_id"] == "CRY005"}
        with open(os.path.join(FIX, "rs_vuln.rs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if re.search(r"//.*\bCRY005\b", line)
        }
        self.assertEqual(
            hit_lines, expected_lines,
            "rs_vuln.rs: CRY005 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hit_lines)}, "
            f"extra {sorted(hit_lines - expected_lines)}")
        self.assertEqual({f["severity"] for f in findings
                          if f["rule_id"] == "CRY005"}, {"medium"})
        _code, findings = scan(os.path.join(FIX, "rs_clean.rs"))
        self.assertEqual([f for f in findings if f["rule_id"] == "CRY005"],
                         [],
                         "CRY005 must stay silent on rs_clean.rs")


class TestDbg001Ruby(unittest.TestCase):
    """Issue #295: DBG001 ported to Ruby — Rails debug pages left on
    and debugger calls left in shipped code."""

    def _dbg001_lines(self, src, name="app.rb", subdir=None):
        with tempfile.TemporaryDirectory() as d:
            folder = os.path.join(d, subdir) if subdir else d
            os.makedirs(folder, exist_ok=True)
            path = os.path.join(folder, name)
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "DBG001")

    def test_debug_setting_and_debugger_calls_flagged(self):
        src = (
            "config.consider_all_requests_local = true\n"
            "binding.pry\n"
            "byebug\n"
            "debugger\n"
            "x = 1; binding.irb\n"
        )
        self.assertEqual(self._dbg001_lines(src), [1, 2, 3, 4, 5])

    def test_false_and_env_gated_settings_stay_clean(self):
        src = (
            "config.consider_all_requests_local = false\n"
            "config.consider_all_requests_local = Rails.env.development?\n"
            "config.consider_all_requests_local = ENV['DEBUG_PAGES'] == '1'\n"
            "config.consider_all_requests_local = true if Rails.env.development?\n"
        )
        self.assertEqual(self._dbg001_lines(src), [])

    def test_commented_and_quoted_debugger_calls_stay_clean(self):
        src = (
            "# binding.pry was removed before shipping\n"
            "example = 'binding.pry'\n"
            "debugger = build_debugger\n"
            "obj.debugger\n"
            "def debugger\n"
            "end\n"
        )
        self.assertEqual(self._dbg001_lines(src), [])

    def test_debugger_calls_in_test_files_stay_clean(self):
        src = "binding.pry\nbyebug\n"
        self.assertEqual(self._dbg001_lines(src, name="user_test.rb"), [])
        self.assertEqual(self._dbg001_lines(src, name="user_spec.rb"), [])
        self.assertEqual(
            self._dbg001_lines(src, name="user.rb", subdir="spec"), [])
        self.assertEqual(
            self._dbg001_lines(src, name="user.rb", subdir="test"), [])
        self.assertEqual(self._dbg001_lines(src, name="user.rb"), [1, 2])

    def test_nonprod_environment_configs_stay_clean(self):
        src = "config.consider_all_requests_local = true\n"
        self.assertEqual(
            self._dbg001_lines(src, name="development.rb",
                               subdir="environments"), [])
        self.assertEqual(
            self._dbg001_lines(src, name="production.rb",
                               subdir="environments"), [1])


class TestDbg001CSharp(unittest.TestCase):
    """Issue #783: DBG001 ported to C# — the ASP.NET Core developer
    exception page wired without an environment gate."""

    def _dbg001_lines(self, src, name="Program.cs"):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, name)
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "DBG001")

    def test_unconditional_call_flagged(self):
        src = ("var app = builder.Build();\n"
               "app.UseDeveloperExceptionPage();\n"
               "app.Run();\n")
        self.assertEqual(self._dbg001_lines(src), [2])

    def test_development_gated_call_stays_clean(self):
        src = ("if (app.Environment.IsDevelopment())\n"
               "{\n"
               "    app.UseDeveloperExceptionPage();\n"
               "}\n"
               "if (builder.Environment.IsDevelopment()) "
               "{ app.UseDeveloperExceptionPage(); }\n"
               "if (app.Environment.IsDevelopment())\n"
               "    app.UseDeveloperExceptionPage();\n")
        self.assertEqual(self._dbg001_lines(src), [])

    def test_negated_and_else_branches(self):
        negated = ("if (!app.Environment.IsDevelopment())\n"
                   "{\n"
                   "    app.UseDeveloperExceptionPage();\n"
                   "}\n")
        self.assertEqual(self._dbg001_lines(negated), [3])
        else_of_negated = (
            "if (!app.Environment.IsDevelopment())\n"
            "{\n"
            "    app.UseExceptionHandler(\"/Error\");\n"
            "}\n"
            "else\n"
            "{\n"
            "    app.UseDeveloperExceptionPage();\n"
            "}\n")
        self.assertEqual(self._dbg001_lines(else_of_negated), [])
        else_of_development = (
            "if (app.Environment.IsDevelopment()) "
            "{ app.UseRouting(); } "
            "else { app.UseDeveloperExceptionPage(); }\n")
        self.assertEqual(self._dbg001_lines(else_of_development), [1])

    def test_call_after_gated_block_and_early_return(self):
        after = ("if (app.Environment.IsDevelopment())\n"
                 "{\n"
                 "    app.UseRouting();\n"
                 "}\n"
                 "app.UseDeveloperExceptionPage();\n")
        self.assertEqual(self._dbg001_lines(after), [5])
        early = ("if (!app.Environment.IsDevelopment()) return;\n"
                 "app.UseDeveloperExceptionPage();\n")
        self.assertEqual(self._dbg001_lines(early), [])

    def test_commented_and_quoted_calls_stay_clean(self):
        src = ("// app.UseDeveloperExceptionPage();\n"
               "var example = \"app.UseDeveloperExceptionPage()\";\n")
        self.assertEqual(self._dbg001_lines(src), [])


class TestSsh001CSharp(unittest.TestCase):
    """Issue #711: SSH001 ported to C# — an SSH.NET HostKeyReceived
    handler that sets e.CanTrust = true unconditionally."""

    def _ssh001_lines(self, src, name="SshApp.cs"):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, name)
            with open(path, "w") as fh:
                fh.write(src)
            _, findings = scan(path)
        return sorted(f["line"] for f in findings
                      if f["rule_id"] == "SSH001")

    def test_lambda_handlers_flagged(self):
        src = (
            "var client = new SshClient(\"example.com\", \"alice\", \"pw\");\n"
            "client.HostKeyReceived += (sender, e) => { e.CanTrust = true; };\n"
            "client.HostKeyReceived += (sender, e) => e.CanTrust = true;\n"
            "client.HostKeyReceived += (s, args) =>\n"
            "{\n"
            "    args.CanTrust = true;\n"
            "};\n"
        )
        self.assertEqual(self._ssh001_lines(src), [2, 3, 4])

    def test_delegate_and_named_method_handlers_flagged(self):
        src = (
            "var client = new SshClient(\"example.com\", \"alice\", \"pw\");\n"
            "client.HostKeyReceived += delegate(object sender, HostKeyEventArgs e) { e.CanTrust = true; };\n"
            "client.HostKeyReceived += TrustAnyHostKey;\n"
            "client.HostKeyReceived += new EventHandler<HostKeyEventArgs>(TrustAnyHostKey);\n"
            "void TrustAnyHostKey(object sender, HostKeyEventArgs e)\n"
            "{\n"
            "    e.CanTrust = true;\n"
            "}\n"
        )
        self.assertEqual(self._ssh001_lines(src), [2, 3, 4])

    def test_fingerprint_checking_handlers_stay_clean(self):
        src = (
            "var pinned = new byte[] { 0x01 };\n"
            "var client = new SshClient(\"example.com\", \"alice\", \"pw\");\n"
            "client.HostKeyReceived += (sender, e) => { if (e.FingerPrint.SequenceEqual(pinned)) { e.CanTrust = true; } };\n"
            "client.HostKeyReceived += (sender, e) => { if (e.FingerPrint == _pinned) e.CanTrust = true; };\n"
            "client.HostKeyReceived += (sender, e) => { e.CanTrust = e.FingerPrint.SequenceEqual(pinned); };\n"
            "client.HostKeyReceived += VerifyHostKey;\n"
            "void VerifyHostKey(object sender, HostKeyEventArgs e)\n"
            "{\n"
            "    if (e.FingerPrint.SequenceEqual(_pinnedKey)) e.CanTrust = true;\n"
            "}\n"
        )
        self.assertEqual(self._ssh001_lines(src), [])

    def test_fingerprint_logged_but_unchecked_still_flagged(self):
        src = (
            "var client = new SshClient(\"example.com\", \"alice\", \"pw\");\n"
            "client.HostKeyReceived += (sender, e) => { Console.WriteLine(e.FingerPrint); e.CanTrust = true; };\n"
        )
        self.assertEqual(self._ssh001_lines(src), [2])

    def test_commented_and_quoted_handlers_stay_clean(self):
        src = (
            "// client.HostKeyReceived += (sender, e) => { e.CanTrust = true; };\n"
            "var example = \"client.HostKeyReceived += (sender, e) => { e.CanTrust = true; };\";\n"
        )
        self.assertEqual(self._ssh001_lines(src), [])

    def test_cs_ssh001_fixture_lines(self):
        """Every SSH001-marked line in cs_vuln.cs fires SSH001, and no
        other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "cs_vuln.cs"))
        ssh_lines = {f["line"] for f in findings
                     if f["rule_id"] == "SSH001"}
        with open(os.path.join(FIX, "cs_vuln.cs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// SSH001" in line
        }
        self.assertEqual(
            ssh_lines, expected_lines,
            "SSH001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - ssh_lines)}, "
            f"extra {sorted(ssh_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "SSH001"}, {"high"})


class TestCWE(unittest.TestCase):
    """Issue #31: every rule carries a CWE id, surfaced in --rules,
    JSON findings, SARIF taxa/rule metadata, the HTML report and the
    GitLab identifiers."""

    @staticmethod
    def _module():
        sys.path.insert(0, ROOT)
        import loophalt
        return loophalt

    def test_every_rule_has_well_formed_cwe(self):
        """Registry coverage: RULE_CWE maps exactly the rules in
        RULES, each to a non-empty, well-formed CWE-<number> id, and
        every mapped CWE has a SARIF taxa name."""
        mod = self._module()
        registry = {rid for rid, _langs, _fn in mod.RULES}
        self.assertEqual(set(mod.RULE_CWE), registry,
                         "RULE_CWE must cover exactly the RULES registry")
        for rid, cwe in sorted(mod.RULE_CWE.items()):
            with self.subTest(rule=rid):
                self.assertRegex(cwe, r"^CWE-\d+$",
                                 f"{rid}: malformed CWE id {cwe!r}")
                self.assertIn(cwe, mod._CWE_NAMES,
                              f"{rid}: {cwe} has no SARIF taxa name")
                self.assertEqual(mod.rule_cwe(rid), cwe)
        self.assertEqual(mod.rule_cwe("NOPE123"), "",
                         "unknown rule ids must map to no CWE")

    def test_json_findings_carry_cwe(self):
        _code, findings = scan(os.path.join(FIX, "py_vuln.py"))
        self.assertTrue(findings, "py_vuln.py produced no findings")
        for f in findings:
            with self.subTest(finding=f["rule_id"]):
                self.assertRegex(f.get("cwe", ""), r"^CWE-\d+$",
                                 f"{f['rule_id']}: JSON finding has no CWE")
        sqli = [f for f in findings if f["rule_id"] == "SQLI002"]
        self.assertTrue(sqli, "no SQLI002 finding in py_vuln.py")
        self.assertTrue(all(f["cwe"] == "CWE-89" for f in sqli),
                        "SQLI002 findings must carry CWE-89")

    def test_rules_listing_shows_cwe(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        for cwe in ("CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-502"):
            self.assertIn(cwe, proc.stdout,
                          f"--rules listing is missing {cwe}")
        # every rule line carries its CWE
        lines = [ln for ln in proc.stdout.splitlines()
                 if re.match(r"^[A-Z]+\d{3}\s", ln)]
        self.assertEqual(len(lines), len(self._module().RULES),
                         "--rules must list every rule")
        for ln in lines:
            self.assertRegex(ln, r"\bCWE-\d+\b",
                             f"--rules line has no CWE: {ln!r}")

    def test_explain_shows_cwe(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--explain", "SQLI002"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("CWE-89", proc.stdout,
                      "--explain SQLI002 must show CWE-89")

    def test_sarif_taxa_and_rule_cwe(self):
        _code, findings = scan(os.path.join(FIX, "py_vuln.py"))
        _code, sarif = scan_sarif(os.path.join(FIX, "py_vuln.py"))
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        mod = self._module()
        # CWE descriptors live in run.taxonomies (SARIF 2.1.0 keeps
        # standard taxonomies there); driver.taxa is reserved for
        # tool-defined taxonomies, so it must not carry them.
        self.assertNotIn("taxa", driver,
                         "CWE taxa must not live in driver.taxa")
        cwe_tax = [t for t in run.get("taxonomies", [])
                   if t.get("name") == "CWE"]
        self.assertEqual(len(cwe_tax), 1,
                         "SARIF run needs exactly one CWE taxonomy")
        cwe_tax = cwe_tax[0]
        guid = cwe_tax.get("guid")
        self.assertTrue(guid, "CWE taxonomy needs a guid")
        taxa = cwe_tax.get("taxa", [])
        self.assertTrue(taxa, "CWE taxonomy has no taxa")
        taxa_by_id = {t["id"]: t for t in taxa}
        self.assertEqual(len(taxa), len(taxa_by_id),
                         "SARIF taxa ids must be unique")
        taxa_index = {t["id"]: i for i, t in enumerate(taxa)}
        for cwe, entry in taxa_by_id.items():
            with self.subTest(cwe=cwe):
                self.assertRegex(cwe, r"^CWE-\d+$")
                self.assertTrue(entry.get("name", "").strip())
                self.assertTrue(entry.get("helpUri", "").startswith(
                    "https://cwe.mitre.org/data/definitions/"))
        for rule in driver["rules"]:
            with self.subTest(rule=rule["id"]):
                cwe = rule.get("properties", {}).get("cwe", "")
                self.assertRegex(cwe, r"^CWE-\d+$",
                                 f"{rule['id']}: rule has no CWE")
                self.assertEqual(cwe, mod.rule_cwe(rule["id"]),
                                 f"{rule['id']}: rule CWE is not its mapping")
                self.assertIn(cwe, taxa_by_id,
                              f"{rule['id']}: CWE {cwe} missing from taxa")
                rels = rule.get("relationships", [])
                self.assertTrue(
                    any(r.get("target", {}).get("id") == cwe
                        and r["target"].get("index") == taxa_index[cwe]
                        and r["target"].get("toolComponent", {}).get("guid")
                        == guid
                        for r in rels),
                    f"{rule['id']}: no guid/index relationship to {cwe}")
        # Each result's taxa must be exactly its finding's CWE (id and
        # index), resolved through the taxonomy guid — not merely a
        # CWE that happens to exist in the taxonomy.
        finding_cwe = {(f["rule_id"], f["line"]): f["cwe"]
                       for f in findings}
        for result in run["results"]:
            with self.subTest(result=result["ruleId"]):
                line = result["locations"][0]["physicalLocation"][
                    "region"]["startLine"]
                expected = finding_cwe[(result["ruleId"], line)]
                refs = result.get("taxa", [])
                self.assertEqual(len(refs), 1,
                                 f"{result['ruleId']}: result needs "
                                 "exactly one taxa ref")
                ref = refs[0]
                self.assertEqual(ref.get("id"), expected,
                                 f"{result['ruleId']}: taxa id is not "
                                 "its finding's CWE")
                self.assertEqual(ref.get("index"), taxa_index[expected],
                                 f"{result['ruleId']}: taxa index is not "
                                 "its finding's CWE")
                self.assertEqual(
                    ref.get("toolComponent", {}).get("guid"), guid,
                    f"{result['ruleId']}: taxa ref lacks the CWE "
                    "taxonomy guid")

    def test_html_report_shows_cwe(self):
        with tempfile.NamedTemporaryFile(suffix=".html",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan",
                 os.path.join(FIX, "js_vuln.js"),
                 "--html", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                page = fh.read()
            self.assertRegex(page, r"CWE-798(?!\d)",
                             "HTML report must show the SEC001 CWE")
            # Boundary-aware: plain "CWE-79" also matches the "CWE-798"
            # prefix, so it would pass even with no XSS CWE present.
            self.assertRegex(page, r"CWE-79(?!\d)",
                             "HTML report must show an XSS CWE")
        finally:
            os.unlink(out)

    def test_html_report_escapes_markup_in_snippets(self):
        """Issue #373: a finding snippet carrying HTML markup must be
        escaped in the HTML report, or the report itself becomes a
        stored-XSS vector when opened in a browser."""
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "markup.js")
            out = os.path.join(d, "report.html")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(
                    "const q = req.query.q;\n"
                    "document.getElementById(\"x\").innerHTML = "
                    "\"<img src=x&y onerror=alert(1)>\" + q;\n"
                    "document.getElementById(\"y\").innerHTML = "
                    "\"<script>alert(1)</script>\" + q;\n")
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--html", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                page = fh.read()
            # Snippets are rendered escaped: angle brackets, quotes and
            # ampersands become entities ...
            self.assertIn(
                "document.getElementById(&quot;x&quot;).innerHTML = "
                "&quot;&lt;img src=x&amp;y "
                "onerror=alert(1)&gt;&quot; + q;",
                page)
            self.assertIn(
                "document.getElementById(&quot;y&quot;).innerHTML = "
                "&quot;&lt;script&gt;alert(1)&lt;/script&gt;&quot; + q;",
                page)
            # ... and the raw markup never appears as a live tag, in any
            # field (snippet, title, why/fix, taint line).
            self.assertNotIn("<img src=x&y onerror=alert(1)>", page)
            self.assertNotIn("<script>alert(1)</script>", page)
            # The taint line is escaped too: "->" becomes "-&gt;".
            self.assertIn("taint: req.query.q; -&gt; q -&gt; innerHTML",
                          page)

    def test_gitlab_identifiers_carry_cwe(self):
        _code, report = scan_gitlab(os.path.join(FIX, "py_vuln.py"))
        vulns = report["vulnerabilities"]
        self.assertTrue(vulns, "py_vuln.py produced no vulnerabilities")
        sqli = [v for v in vulns
                if v["identifiers"][0]["value"] == "SQLI002"]
        self.assertTrue(sqli, "no SQLI002 vulnerability in GitLab report")
        for vuln in sqli:
            cwe_ids = [i for i in vuln["identifiers"]
                       if i["type"] == "cwe"]
            self.assertEqual(len(cwe_ids), 1,
                             "each vulnerability needs exactly one CWE id")
            self.assertEqual(cwe_ids[0]["value"], "89")
            self.assertEqual(cwe_ids[0]["name"], "CWE-89")
            self.assertTrue(cwe_ids[0]["url"].startswith(
                "https://cwe.mitre.org/data/definitions/89"))

    def test_bot_review_cwe_remaps(self):
        """Bot review on PR #112: several rules had the wrong CWE."""
        mod = self._module()
        expected = {
            # Hard-coded private key, not a generic credential.
            "SEC003": "CWE-321",
            # MD5/SHA-1 used for password hashing.
            "CRY001": "CWE-916",
            "CRY002": "CWE-916",
            # Missing authentication, not missing authorization.
            "AUTH001": "CWE-306",
            # Template injection, not generic code injection.
            "SSTI001": "CWE-1336",
        }
        for rid, cwe in expected.items():
            with self.subTest(rule=rid):
                self.assertEqual(mod.rule_cwe(rid), cwe)

    @staticmethod
    def _scan_source(code, suffix):
        """Scan a one-off source snippet, return its JSON findings."""
        with tempfile.NamedTemporaryFile(suffix=suffix, mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return findings

    def test_exc001_js_lines(self):
        """EXC001 for JS: only an empty (or comment-only) catch body is
        flagged, on the line of the `catch`."""
        code = (
            "try { a(); } catch (e) {}\n"                        # 1 flag
            "try { a(); } catch {}\n"                            # 2 flag
            "try { a(); } catch (e) {\n"                         # 3 flag
            "  // ignored on purpose\n"
            "}\n"
            "p.catch(() => {});\n"                               # 6 flag
            "p.catch(err => { /* nothing */ });\n"               # 7 flag
            "p.catch(function (e) {});\n"                        # 8 flag
            "try { a(); } catch (e) { console.error(e); }\n"     # 9 clean
            "try { a(); } catch (e) { throw e; }\n"              # 10 clean
            "p.catch((e) => log(e));\n"                          # 11 clean
            "p.catch(handleError);\n"                            # 12 clean
            "p.catch((e) => { retry(e); });\n"                   # 13 clean
            "p.catch(({ code }, extra = 1) => {});\n"           # 14 flag
            "p.catch(async (e: Error) => {});\n"                 # 15 flag
            "try { a(); } /* x */ catch /* y */ (e) /* z */ {}\n"  # 16 flag
            "class Q { catch() {} }\n"                           # 17 clean: a method
            "const q = { catch(e) {} };\n"                       # 18 clean: a method
        )
        findings = self._scan_source(code, ".js")
        lines = sorted(f["line"] for f in findings if f["rule_id"] == "EXC001")
        self.assertEqual(lines, [1, 2, 3, 6, 7, 8, 14, 15, 16])

    def test_exc001_php_lines(self):
        """EXC001 for PHP: only an empty (or comment-only) catch body is
        flagged, on the line of the `catch`."""
        code = (
            "<?php\n"
            "try { a(); } catch (Exception $e) {}\n"             # 2 flag
            "try { a(); } catch (Exception $e) {\n"              # 3 flag
            "  # ignored on purpose\n"
            "}\n"
            "try { a(); } catch (Exception $e) {\n"              # 6 clean
            "  error_log($e->getMessage());\n"
            "}\n"
            "try { a(); } catch (Exception $e) { throw $e; }\n"  # 9 clean
            "try { a(); } catch (Exception) {}\n"                # 10 flag
            "try { a(); } catch (A | B $e) {}\n"                 # 11 flag
            "try { a(); } catch (A $e) {}\n"                    # 12 flag
            "catch (B $e) {}\n"                                 # 13 flag too
            "try { a(); } CATCH (Exception $e) {}\n"            # 14 flag
            "try { a(); } Catch (Exception $e) {}\n"            # 15 flag
            "// } catch (Exception $e) {}\n"                    # comment stays clean
            "# } catch (Exception $e) {}\n"                     # hash comment stays clean
            "/* } catch (Exception $e) {} */\n"                 # block comment stays clean
            "$s = '} catch (Exception $e) {}';\n"               # single-quoted text
            '$s = "} catch (Exception $e) {}";\n'               # double-quoted text
            "$s = <<<'EXAMPLE'\n} catch (Exception $e) {}\nEXAMPLE;\n"
            "$s = <<<EXAMPLE\n} catch (Exception $e) {}\nEXAMPLE;\n"
            "try { a(); } catch (Exception $e) { // }\n"
            "  error_log($e->getMessage());\n"
            "}\n"                                               # comment brace is not code
            "try { a(); } catch (Exception $e) { /* before */ log(); /* after */ }\n"
        )
        findings = self._scan_source(code, ".php")
        lines = sorted(f["line"] for f in findings if f["rule_id"] == "EXC001")
        self.assertEqual(lines, [2, 3, 10, 11, 12, 13, 14, 15])

    def test_exc001_go_lines(self):
        """EXC001 for Go: only an empty (or comment-only)
        `if err != nil {}` body is flagged, on the line of the `if`."""
        code = (
            "package main\n"
            "import \"os\"\n"
            "func f() {\n"
            "\tdata, err := os.ReadFile(\"a.txt\")\n"
            "\tif err != nil {\n"                                   # 5 flag
            "\t}\n"
            "\t_ = data\n"
            "\tif err != nil {}\n"                                   # 8 flag
            "\tif err != nil { // ignored\n"                         # 9 flag
            "\t\t// on purpose\n"
            "\t}\n"
            "\tif err2 != nil {}\n"                                  # 12 flag
            "\tif readErr != nil { /* nothing */ }\n"                # 13 flag
            "\tif err := os.Chdir(\"/tmp\"); err != nil {}\n"        # 14 flag
            "\tif err != nil {\n"                                    # 15 clean
            "\t\tlog.Printf(\"read failed: %v\", err)\n"
            "\t\treturn\n"
            "\t}\n"
            "\tif err != nil { return }\n"                           # 19 clean
            "\tif err != nil { _ = err }\n"                          # 20 clean
            "\tif user != nil {}\n"                                  # 21 clean: not an error var
            "\tif err == nil {}\n"                                   # 22 clean: success branch
            "\ts := \"if err != nil {}\"\n"                          # 23 clean: string literal
            "\t// if err != nil {}\n"                                # 24 clean: comment
            "}\n"
        )
        findings = self._scan_source(code, ".go")
        lines = sorted(f["line"] for f in findings if f["rule_id"] == "EXC001")
        self.assertEqual(lines, [5, 8, 9, 12, 13, 14])

    def test_php_exc001_cache_version_rescans_unchanged_files(self):
        with tempfile.TemporaryDirectory() as d:
            source = os.path.join(d, "empty.php")
            cache = os.path.join(d, "cache.json")
            with open(source, "w", encoding="utf-8") as fh:
                fh.write("<?php\ntry { a(); } catch (Exception $e) {}\n")
            scan_json(d, "--cache", cache)
            with open(cache, encoding="utf-8") as fh:
                stored = json.load(fh)
            self.assertEqual(len(stored["entries"]), 1)
            # Model a cache written before EXC001 started scanning PHP: the
            # file key is still valid, but its cached findings omit EXC001.
            stored["cache_version"] = 6
            for entry in stored["entries"].values():
                entry["findings"] = [
                    finding for finding in entry["findings"]
                    if finding["rule_id"] != "EXC001"]
            with open(cache, "w", encoding="utf-8") as fh:
                json.dump(stored, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(data["summary"]["cached"], 0)
            self.assertIn("EXC001", rule_ids(data["findings"]))

    def test_cookie001_per_finding_cwe(self):
        """Bot review on PR #112: COOKIE001 must report CWE-614 for
        a disabled Secure flag and CWE-1004 for HttpOnly findings;
        a missing SameSite flag is CWE-352 (issue #477)."""
        code = (
            "SESSION_COOKIE_SECURE = False\n"
            "SESSION_COOKIE_HTTPONLY = False\n"
            "response.set_cookie('session', token)\n"
        )
        findings = self._scan_source(code, ".py")
        cookies = [f for f in findings if f["rule_id"] == "COOKIE001"]
        self.assertEqual(len(cookies), 4,
                         f"expected 4 COOKIE001 findings, got {cookies}")
        by_line = {}
        for f in cookies:
            by_line.setdefault(f["line"], []).append(f["cwe"])
        self.assertEqual(by_line[1], ["CWE-614"],
                         "Secure=False must stay CWE-614")
        self.assertEqual(by_line[2], ["CWE-1004"],
                         "HttpOnly=False must be CWE-1004")
        self.assertEqual(by_line[3], ["CWE-1004", "CWE-352"],
                         "set_cookie without HttpOnly/SameSite must be "
                         "CWE-1004 + CWE-352")

    def test_cry004_gcm_nonce_cwe(self):
        """Bot review on PR #112: a hardcoded GCM nonce is CWE-323,
        a hardcoded CBC IV (or an IV with no visible mode) stays
        CWE-329."""
        gcm = ("const algorithm = 'aes-256-gcm';\n"
               "const iv = '00112233445566778899aabbccddeeff';\n")
        plain = "const iv = '00112233445566778899aabbccddeeff';\n"
        for code, expected in ((gcm, "CWE-323"), (plain, "CWE-329")):
            with self.subTest(code=code.splitlines()[0]):
                findings = self._scan_source(code, ".js")
                ivs = [f for f in findings if f["rule_id"] == "CRY004"]
                self.assertEqual(len(ivs), 1,
                                 f"expected 1 CRY004 finding for {code!r}")
                self.assertEqual(ivs[0]["cwe"], expected)

    def test_cry004_cipher_mode_from_own_call(self):
        """Follow-up bot review on PR #112: a CBC createCipheriv
        call directly above a GCM one must not inherit CWE-323 —
        each call's mode comes from its own algorithm argument."""
        code = (
            "const c1 = crypto.createCipheriv('aes-256-cbc', key, "
            "'0011223344556677');\n"
            "const c2 = crypto.createCipheriv('aes-256-gcm', key, "
            "'0011223344556677');\n"
        )
        findings = self._scan_source(code, ".js")
        ivs = [f for f in findings if f["rule_id"] == "CRY004"]
        self.assertEqual(len(ivs), 2,
                         f"expected 2 CRY004 findings, got {ivs}")
        by_line = {f["line"]: f["cwe"] for f in ivs}
        self.assertEqual(by_line[1], "CWE-329",
                         "CBC call above a GCM call must stay CWE-329")
        self.assertEqual(by_line[2], "CWE-323",
                         "GCM call must be CWE-323")

    def test_sarif_includes_per_finding_override_cwes(self):
        """Follow-up bot review on PR #112: SARIF must not crash
        (KeyError) on COOKIE001 CWE-1004 or CRY004 CWE-323 findings
        — both overrides need a taxonomy entry and a correct index."""
        cases = (
            ("SESSION_COOKIE_HTTPONLY = False\n", ".py",
             "COOKIE001", "CWE-1004"),
            ("const c = crypto.createCipheriv('aes-256-gcm', key, "
             "'0011223344556677');\n", ".js",
             "CRY004", "CWE-323"),
        )
        for code, suffix, rule_id, cwe in cases:
            with self.subTest(rule=rule_id):
                with tempfile.NamedTemporaryFile(
                        suffix=suffix, mode="w", delete=False) as tmp:
                    tmp.write(code)
                    path = tmp.name
                try:
                    code_out, sarif = scan_sarif(path)
                finally:
                    os.unlink(path)
                # Both findings are medium severity, so the scan
                # exits 0 — the point is that SARIF is written at all
                # instead of crashing with KeyError.
                self.assertEqual(code_out, 0,
                                 f"{rule_id}: SARIF scan should exit 0")
                run = sarif["runs"][0]
                taxa = [t for t in run.get("taxonomies", [])
                        if t.get("name") == "CWE"][0]["taxa"]
                taxa_index = {t["id"]: i for i, t in enumerate(taxa)}
                self.assertIn(cwe, taxa_index,
                              f"{cwe} override missing from SARIF taxa")
                results = [r for r in run["results"]
                           if r["ruleId"] == rule_id]
                self.assertTrue(results, f"no {rule_id} SARIF result")
                for result in results:
                    refs = result.get("taxa", [])
                    self.assertEqual(len(refs), 1)
                    self.assertEqual(refs[0]["id"], cwe)
                    self.assertEqual(refs[0]["index"], taxa_index[cwe])


class TestMcpServer(unittest.TestCase):
    """The MCP server speaks JSON-RPC and relays real scan results."""

    SERVER = os.path.join(ROOT, "loophalt_mcp.py")

    def _session(self, messages):
        proc = subprocess.Popen([sys.executable, self.SERVER],
                                stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        out = []
        try:
            for msg in messages:
                proc.stdin.write(json.dumps(msg) + "\n")
                proc.stdin.flush()
                if "id" in msg:
                    out.append(json.loads(proc.stdout.readline()))
        finally:
            proc.stdin.close()
            proc.wait(timeout=30)
        return out

    def test_initialize_and_tools_list(self):
        init, tools = self._session([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        self.assertEqual(init["result"]["serverInfo"]["name"],
                         "loophalt")
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(names, ["scan", "explain_rule", "list_rules"])

    def test_initialize_reports_scanner_version_and_rule_count(self):
        """Issue #377: initialize must report the scanner's VERSION
        and the scan tool must advertise the scanner's rule count."""
        sys.path.insert(0, ROOT)
        import loophalt
        init, tools = self._session([
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        self.assertEqual(init["result"]["serverInfo"]["version"],
                         loophalt.VERSION)
        scan = next(t for t in tools["result"]["tools"]
                    if t["name"] == "scan")
        self.assertIn(f"{len(loophalt.RULES)} rules",
                      scan["description"])

    def test_scan_tool_reports_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "app.py")
            with open(target, "w") as fh:
                fh.write('import os\nos.system("ping " + host)\n')
            (resp,) = self._session([
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "scan",
                            "arguments": {"path": tmp}}},
            ])
        text = resp["result"]["content"][0]["text"]
        self.assertFalse(resp["result"]["isError"])
        self.assertIn("CMD002", text)

    def test_scan_tool_supports_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "app.py")
            with open(target, "w") as fh:
                fh.write('import os\nos.system("ping " + host)\n')
            baseline = os.path.join(tmp, "baseline.json")
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "loophalt.py"),
                 "scan", tmp, "--write-baseline", baseline, "--no-color"],
                capture_output=True, text=True,
            )
            self.assertIn(proc.returncode, (0, 1))
            (resp,) = self._session([
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "scan",
                            "arguments": {"path": tmp,
                                          "baseline": "baseline.json"}}},
            ])
        self.assertFalse(resp["result"]["isError"])
        self.assertIn("No loophalts found",
                      resp["result"]["content"][0]["text"])

    def test_scan_tool_supports_exclude(self):
        with tempfile.TemporaryDirectory() as tmp:
            skip_dir = os.path.join(tmp, "generated")
            os.makedirs(skip_dir)
            with open(os.path.join(skip_dir, "bad.py"), "w") as fh:
                fh.write('import os\nos.system("ping " + host)\n')
            with open(os.path.join(tmp, "clean.py"), "w") as fh:
                fh.write("def ok():\n    return 1\n")
            (resp,) = self._session([
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "scan",
                            "arguments": {"path": tmp,
                                          "exclude": "generated"}}},
            ])
        self.assertFalse(resp["result"]["isError"])
        self.assertIn("No loophalts found",
                      resp["result"]["content"][0]["text"])

    def test_scan_tool_rejects_escaping_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "clean.py"), "w") as fh:
                fh.write("x = 1\n")
            for key in ("baseline", "config", "cache"):
                (resp,) = self._session([
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "scan",
                                "arguments": {"path": tmp,
                                              key: "../outside.json"}}},
                ])
                self.assertTrue(resp["result"]["isError"])
                self.assertIn("escapes",
                              resp["result"]["content"][0]["text"])

    def test_scan_tool_supports_config_cache_max_size_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            skip_dir = os.path.join(tmp, "custom_skip")
            os.makedirs(skip_dir)
            with open(os.path.join(skip_dir, "bad.py"), "w") as fh:
                fh.write('import os\nos.system("ping " + host)\n')
            with open(os.path.join(tmp, "big_vuln.py"), "w") as fh:
                fh.write("# " + ("x" * 1500) + "\n")
                fh.write('import os\nos.system("ping " + host)\n')
            with open(os.path.join(tmp, "clean.py"), "w") as fh:
                fh.write("def ok():\n    return 1\n")
            with open(os.path.join(tmp, "custom.json"), "w") as fh:
                json.dump({"exclude": ["custom_skip"]}, fh)
            (resp,) = self._session([
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "scan",
                            "arguments": {"path": tmp,
                                          "config": "custom.json",
                                          "cache": ".loophalt-cache.json",
                                          "max_size": 1,
                                          "jobs": 2}}},
            ])
            self.assertFalse(resp["result"]["isError"])
            self.assertIn("No loophalts found",
                          resp["result"]["content"][0]["text"])
            self.assertTrue(
                os.path.isfile(os.path.join(tmp, ".loophalt-cache.json"))
            )

    def test_scan_tool_security_caps_and_cache_guard(self):
        import loophalt_mcp
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, ".bashrc")
            with open(target, "w") as fh:
                fh.write("export PATH=/usr/bin\n")
            with open(os.path.join(tmp, "clean.py"), "w") as fh:
                fh.write("x = 1\n")

            # Reject cache when path is a file (prevents overwriting target)
            r_file = loophalt_mcp.tool_scan(
                {"path": target, "cache": ".bashrc"}
            )
            self.assertTrue(r_file["isError"])

            # Reject arbitrary cache filename inside a directory
            r_name = loophalt_mcp.tool_scan(
                {"path": tmp, "cache": ".bashrc"}
            )
            self.assertTrue(r_name["isError"])
            self.assertIn(".loophalt-cache.json",
                          r_name["content"][0]["text"])

            # Reject max_size < 1 (cannot disable hostile-file cap)
            r_size = loophalt_mcp.tool_scan({"path": tmp, "max_size": 0})
            self.assertTrue(r_size["isError"])
            self.assertIn("max_size", r_size["content"][0]["text"])

            # Enforce LOOPHALT_MCP_ROOT when configured
            sub = os.path.join(tmp, "sub")
            os.makedirs(sub)
            with mock.patch.dict(os.environ, {"LOOPHALT_MCP_ROOT": sub}):
                r_ws = loophalt_mcp.tool_scan({"path": tmp})
                self.assertTrue(r_ws["isError"])
                self.assertIn("workspace root", r_ws["content"][0]["text"])

            # Clamp jobs to os.cpu_count() and forward --jobs
            seen_cmds = []

            def fake_run(cmd):
                seen_cmds.append(cmd)
                out_idx = cmd.index("--json") + 1
                with open(cmd[out_idx], "w") as out_fh:
                    json.dump({"findings": []}, out_fh)
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.object(loophalt_mcp, "_run_scanner", fake_run):
                r_jobs = loophalt_mcp.tool_scan({"path": tmp, "jobs": 999999})
                self.assertFalse(r_jobs["isError"])
                self.assertEqual(len(seen_cmds), 1)
                j_idx = seen_cmds[0].index("--jobs") + 1
                self.assertEqual(
                    int(seen_cmds[0][j_idx]), os.cpu_count() or 1
                )


class TestPriority(unittest.TestCase):
    """Fix-first priority ranking (Qualys/Wiz lesson, 2026-12-01)."""

    def _finding(self, rule_id, severity, taint=None):
        import loophalt
        return loophalt.Finding(rule_id, severity, "t", "a.py", 1, "x",
                                "why", "fix", taint=taint)

    def test_score_math(self):
        self.assertEqual(
            self._finding("SQLI001", "high").priority_score(), 50)
        self.assertEqual(
            self._finding("SQLI001", "high",
                          taint="req.q -> query").priority_score(), 70)
        self.assertEqual(
            self._finding("SEC002", "high").priority_score(), 60)
        self.assertEqual(
            self._finding("SEC006", "critical").priority_score(), 80)
        self.assertEqual(
            self._finding("XSS001", "medium").priority_score(), 30)

    def test_bands(self):
        self.assertEqual(
            self._finding("SEC006", "critical").priority_band(), "P1")
        self.assertEqual(
            self._finding("SQLI001", "high",
                          taint="a -> b").priority_band(), "P2")
        self.assertEqual(
            self._finding("SQLI001", "high").priority_band(), "P3")
        self.assertEqual(
            self._finding("XSS001", "medium").priority_band(), "P4")

    def test_to_dict_carries_priority(self):
        d = self._finding("SEC002", "high").to_dict()
        self.assertEqual(d["priority"], 60)
        self.assertEqual(d["priority_band"], "P2")


class TestIssue392Cmd002DirectSource(unittest.TestCase):
    """Issue #392: a direct source to a CMD002 sink must get a taint
    note and rank P1, like the indirect form; a literal stays silent."""

    def test_direct_indirect_and_literal(self):
        cases = [
            ("direct.py",
             "import os, sys\nos.system(sys.argv[1])\n",
             "sys.argv -> system"),
            ("indirect.py",
             "import os, sys\nuser = sys.argv[1]\nos.system(user)\n",
             "sys.argv[1] -> system"),
        ]
        for name, body, expected_taint in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == "CMD002"]
                    self.assertEqual(len(hits), 1, name)
                    self.assertEqual(hits[0]["severity"], "critical")
                    self.assertEqual(hits[0].get("taint_flow"),
                                     expected_taint)
                    self.assertEqual(hits[0].get("priority_band"), "P1")
        # Literal command stays silent.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "clean.py"), "w") as fh:
                fh.write('import os\nos.system("ls")\n')
            _code, data = scan_json(tmp)
            self.assertEqual(
                [f for f in data["findings"] if f["rule_id"] == "CMD002"],
                [])


class TestIssue572Log002(unittest.TestCase):
    """Issue #572: LOG002 flags user input concatenated or interpolated
    into a log message (CWE-117), with a taint note; the %-args form,
    structured fields and sanitised / allowlist-validated values stay
    silent."""

    def _scan(self, tmp, name, body):
        with open(os.path.join(tmp, name), "w") as fh:
            fh.write(body)
        _code, data = scan_json(tmp)
        return [f for f in data["findings"]
                if f["rule_id"] == "LOG002"]

    def test_python_concat_and_fstring_flag(self):
        cases = [
            ("concat.py",
             "import logging\nfrom flask import request\n"
             "username = request.form[\"username\"]\n"
             "logging.info(\"Login attempt for user: \" + username)\n",
             "request.form[\"username\"] -> username -> log message"),
            ("fstring.py",
             "import logging\nfrom flask import request\n"
             "username = request.form[\"username\"]\n"
             "logging.info(f\"Login attempt for user: {username}\")\n",
             "request.form[\"username\"] -> username -> log message"),
            ("direct.py",
             "import logging\nfrom flask import request\n"
             "logging.info(\"Login attempt for user: \" "
             "+ request.form[\"username\"])\n",
             "request.form -> log message"),
        ]
        for name, body, expected_taint in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    hits = self._scan(tmp, name, body)
                    self.assertEqual(len(hits), 1, name)
                    self.assertEqual(hits[0]["severity"], "medium")
                    self.assertEqual(hits[0].get("taint_flow"),
                                     expected_taint)

    def test_python_silent_shapes(self):
        cases = {
            # %-args: the value is a separate argument, not the message.
            "pct_args.py":
                "import logging\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "logging.info(\"Login attempt for user: %s\", username)\n",
            # Structured field: extra={...} is not a forged line.
            "extra.py":
                "import logging\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "logging.info(\"login\", extra={\"user\": username})\n",
            # Sanitised inline: the newline is stripped in the call.
            "inline_sanitised.py":
                "import logging\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "logging.info(\"Login attempt for user: \" "
                "+ username.replace(\"\\n\", \"\"))\n",
            # Sanitised on a nearby line: the logged variable is clean.
            "assigned_sanitised.py":
                "import logging\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "safe = username.replace(\"\\n\", \"\")\n"
                "logging.info(\"Login attempt for user: \" + safe)\n",
            # re.sub sanitisation on a nearby line.
            "resub.py":
                "import logging, re\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "safe = re.sub(r\"[\\r\\n]\", \"\", username)\n"
                "logging.info(\"Login attempt for user: \" + safe)\n",
            # Allowlist validation before the log call.
            "validated.py":
                "import logging, re\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "if not re.match(r\"^[a-z0-9_]+$\", username):\n"
                "    raise ValueError(\"bad username\")\n"
                "logging.info(\"Login attempt for user: \" + username)\n",
            # A literal that merely mentions the tainted name is inert.
            "literal_name.py":
                "import logging\nfrom flask import request\n"
                "username = request.form[\"username\"]\n"
                "logging.info(\"username\" + \" logged in\")\n",
            # A literal message with no input at all.
            "literal.py":
                "import logging\n"
                "logging.info(\"server started\")\n",
        }
        for name, body in cases.items():
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    self.assertEqual(self._scan(tmp, name, body), [], name)

    def test_other_languages_flag(self):
        cases = [
            ("v.js",
             "const username = req.query.username;\n"
             "console.log('Login attempt for user: ' + username);\n"),
            ("v.js",
             "const username = req.query.username;\n"
             "console.log(`Login attempt for user: ${username}`);\n"),
            ("v.go",
             "package main\nimport (\"log\"; \"net/http\")\n"
             "func f(w http.ResponseWriter, r *http.Request) {\n"
             "username := r.FormValue(\"username\")\n"
             "log.Println(\"Login attempt for user: \" + username)\n}\n"),
            ("v.php",
             "<?php\n$username = $_POST['username'];\n"
             "error_log(\"Login attempt for user: \" . $username);\n"),
            ("v.php",
             "<?php\n$username = $_POST['username'];\n"
             "error_log(\"Login attempt for user: $username\");\n"),
            ("v.rb",
             "username = params[:username]\n"
             "Rails.logger.info(\"Login attempt for user: #{username}\")\n"),
            ("v.rb",
             "username = params[:username]\n"
             "puts \"Login attempt for user: #{username}\"\n"),
        ]
        for name, body in cases:
            with self.subTest(name=name, body=body.splitlines()[-1]):
                with tempfile.TemporaryDirectory() as tmp:
                    hits = self._scan(tmp, name, body)
                    self.assertEqual(len(hits), 1, body)


class TestIssue385Cmd002ShlexQuote(unittest.TestCase):
    """Issue #385: shlex.quote() sanitises a shell argument, so CMD002
    must stay silent when the sink argument is (or is built solely
    from) shlex.quote()-wrapped values — mirroring the
    escapeshellarg() handling for PHP (issue #263). Partial
    sanitisation must still fire, naming the unsanitised part."""

    def test_quoted_is_silent(self):
        cases = [
            ("quoted.py",
             "import os, sys, shlex\nuser = sys.argv[1]\n"
             "os.system(shlex.quote(user))\n"),
            ("quoted_run.py",
             "import subprocess, sys, shlex\nuser = sys.argv[1]\n"
             'subprocess.run("ls " + shlex.quote(user), shell=True)\n'),
            ("quoted_var.py",
             "import os, sys, shlex\nuser = sys.argv[1]\n"
             'cmd = "ls " + shlex.quote(user)\nos.system(cmd)\n'),
        ]
        for name, body in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    self.assertEqual(
                        [f for f in data["findings"]
                         if f["rule_id"] == "CMD002"],
                        [], name)

    def test_partial_and_unsanitised_still_fire(self):
        cases = [
            ("partial.py",
             "import os, sys, shlex\nuser = sys.argv[1]\n"
             "other = sys.argv[2]\n"
             'os.system(shlex.quote(user) + " " + other)\n',
             "sys.argv[2] -> system"),
            ("plain.py",
             "import os, sys\nuser = sys.argv[1]\nos.system(user)\n",
             "sys.argv[1] -> system"),
        ]
        for name, body, expected_taint in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == "CMD002"]
                    self.assertEqual(len(hits), 1, name)
                    self.assertEqual(hits[0]["severity"], "critical")
                    self.assertEqual(hits[0].get("taint_flow"),
                                     expected_taint)
                    self.assertEqual(hits[0].get("priority_band"), "P1")


class TestIssue386Cmd002SecondSinkSameLine(unittest.TestCase):
    """Issue #386: only the first sink call on a line was reported,
    so ``os.system(a); os.system(b)`` produced one CMD002 finding
    instead of two. Every sink on the line must fire with its own
    taint note; an identical sink repeated on the line still
    collapses to one finding, and a literal or fully quoted second
    sink stays silent."""

    def _scan(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "t.py"), "w") as fh:
                fh.write(body)
            _code, data = scan_json(tmp)
            return [f for f in data["findings"]
                    if f["rule_id"] == "CMD002"]

    def test_two_sinks_same_line_both_fire(self):
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\nb = sys.argv[2]\n"
            "os.system(a); os.system(b)\n")
        self.assertEqual(len(hits), 2)
        self.assertEqual(
            sorted(h.get("taint_flow") for h in hits),
            ["sys.argv[1] -> system", "sys.argv[2] -> system"])
        self.assertTrue(all(h["severity"] == "critical" for h in hits))
        self.assertTrue(all(h.get("priority_band") == "P1" for h in hits))

    def test_mixed_sinks_same_line_both_fire(self):
        # os.system + os.popen: a subprocess.run second sink would
        # also fire, but its taint note carries the pre-existing
        # "(call|run|Popen|check_output)" wart from the func pattern
        # (see the note in the prepared work) — out of scope here.
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            "b = sys.argv[2]\n"
            "os.system(a); os.popen(b)\n")
        self.assertEqual(len(hits), 2)
        self.assertEqual(
            sorted(h.get("taint_flow") for h in hits),
            ["sys.argv[1] -> system", "sys.argv[2] -> popen"])

    def test_identical_sink_twice_collapses_to_one(self):
        # The collapse must come from dedupe, not from a first-call-only
        # extractor: both calls have to be extracted first (Sourcery).
        sys.path.insert(0, ROOT)
        import loophalt
        self.assertEqual(
            loophalt.call_args_all("os.system(a); os.system(a)",
                                   r"os\.system", lang="py"),
            ["a", "a"])
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            "os.system(a); os.system(a)\n")
        self.assertEqual(len(hits), 1)

    def test_literal_and_quoted_second_sink_stay_silent(self):
        # Both calls are extracted (see above); the second one is
        # judged on its own and stays silent, so the count of one
        # proves suppression, not a missed extraction (Sourcery).
        sys.path.insert(0, ROOT)
        import loophalt
        self.assertEqual(
            loophalt.call_args_all('os.system(a); os.system("ls")',
                                   r"os\.system", lang="py"),
            ["a", '"ls"'])
        self.assertEqual(
            loophalt.call_args_all(
                "os.system(a); os.system(shlex.quote(b))",
                r"os\.system", lang="py"),
            ["a", "shlex.quote(b)"])
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            'os.system(a); os.system("ls")\n')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")
        hits = self._scan(
            "import os, sys, shlex\na = sys.argv[1]\n"
            "b = sys.argv[2]\n"
            "os.system(a); os.system(shlex.quote(b))\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")

    def test_distinct_sinks_same_taint_note_stay_separate(self):
        # CodeRabbit: os.system(a) and os.system("echo " + a) share
        # the taint note "sys.argv[1] -> system", so _dedupe_findings
        # collapsed them to one finding. The per-call identity keeps
        # distinct sinks separate.
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            "os.system(a); os.system(\"echo \" + a)\n")
        self.assertEqual(len(hits), 2)
        self.assertEqual(sorted(h.get("call") for h in hits),
                         ['"echo " + a', "a"])
        self.assertTrue(all(h.get("taint_flow") == "sys.argv[1] -> system"
                            for h in hits))

    def test_nested_sink_inside_shlex_quote_still_fires(self):
        # CodeRabbit Major: the outer call is sanitised away, so
        # without a nested scan the inner sink is missed entirely.
        hits = self._scan(
            "import os, sys, shlex\ncmd = sys.argv[1]\n"
            "x = os.popen(shlex.quote(os.popen(cmd).read()))\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> popen")
        self.assertEqual(hits[0].get("call"), "cmd")

    def test_nested_sink_plain_nesting_both_fire(self):
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            "os.system(os.system(a))\n")
        self.assertEqual(len(hits), 2)
        self.assertEqual(sorted(h.get("call") for h in hits),
                         ["a", "os.system(a)"])

    def test_sink_shaped_text_in_comment_and_string_stays_silent(self):
        # Sourcery: a second sink named only in a comment or a string
        # is text that does not run.
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            "b = sys.argv[2]\n"
            "os.system(a)  # os.system(b)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")
        hits = self._scan(
            "import os, sys\na = sys.argv[1]\n"
            "b = sys.argv[2]\n"
            'os.system(a); x = "os.system(b)"\n')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")
        # A sink named only in a comment line never fires.
        hits = self._scan(
            "import os, sys\nb = sys.argv[2]\n"
            "# os.system(b)\n")
        self.assertEqual(hits, [])


class TestIssue386Cmd001SecondSinkSameLine(unittest.TestCase):
    """Issue #386: the JavaScript half — only the first exec/spawn
    call on a line was reported, so ``exec(a); exec(b)`` produced one
    CMD001 finding instead of two. CMD001 now uses the same all-calls
    loop as CMD002, with its own taint note per call.
    """

    def _scan(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "t.js"), "w") as fh:
                fh.write(body)
            _code, data = scan_json(tmp)
            return [f for f in data["findings"]
                    if f["rule_id"] == "CMD001"]

    def test_two_exec_sinks_same_line_both_fire(self):
        hits = self._scan(
            "const { exec } = require('child_process');\n"
            "const a = process.argv[2];\n"
            "const b = process.argv[3];\n"
            "exec(a); exec(b);\n")
        self.assertEqual(len(hits), 2)
        self.assertEqual(sorted(h.get("call") for h in hits), ["a", "b"])
        self.assertTrue(all(h["severity"] == "critical" for h in hits))
        self.assertTrue(all(h.get("priority_band") == "P1" for h in hits))

    def test_distinct_exec_sinks_same_taint_stay_separate(self):
        hits = self._scan(
            "const { exec } = require('child_process');\n"
            "const a = process.argv[2];\n"
            'exec(a); exec("ls " + a);\n')
        self.assertEqual(len(hits), 2)
        self.assertEqual(sorted(h.get("call") for h in hits),
                         ['"ls " + a', "a"])

    def test_literal_second_exec_stays_silent(self):
        hits = self._scan(
            "const { exec } = require('child_process');\n"
            "const a = process.argv[2];\n"
            'exec(a); exec("ls");\n')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("call"), "a")

    def test_two_spawn_sinks_same_line_both_fire(self):
        hits = self._scan(
            "const { spawn } = require('child_process');\n"
            "const a = process.argv[2];\n"
            "const b = process.argv[3];\n"
            "spawn(a); spawn(b);\n")
        self.assertEqual(len(hits), 2)
        self.assertEqual(sorted(h.get("call") for h in hits), ["a", "b"])


class TestIssue389PyFunctionScopeTaint(unittest.TestCase):
    """Issue #389: a function-local assignment must not taint the
    same-named module-level variable — Python function locals never
    escape. A `global` / `nonlocal` assignment still writes the
    enclosing scope and stays P1, and a sink inside the function
    still sees the local taint."""

    def _scan(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "t.py"), "w") as fh:
                fh.write(body)
            _code, data = scan_json(tmp)
            return [f for f in data["findings"]
                    if f["rule_id"] == "CMD002"]

    def test_local_assignment_does_not_taint_module_var(self):
        # The issue repro: at runtime os.system receives "safe".
        hits = self._scan(
            "import os, sys\nx = \"safe\"\ndef f():\n"
            "    x = sys.argv[1]\n    return x\nos.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "critical")
        # At most P2 via the dynamic-argument fallback, with no taint
        # trace: the finding must not claim a taint flow.
        self.assertEqual(hits[0].get("priority_band"), "P2")
        self.assertIsNone(hits[0].get("taint_flow"))

    def test_global_assignment_still_taints_module_var(self):
        hits = self._scan(
            "import os, sys\nx = \"safe\"\ndef f():\n"
            "    global x\n    x = sys.argv[1]\nos.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "critical")
        self.assertEqual(hits[0].get("priority_band"), "P1")
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")

    def test_module_level_flow_unaffected(self):
        hits = self._scan(
            "import os, sys\nx = sys.argv[1]\nos.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P1")
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")

    def test_sink_inside_function_sees_local_taint(self):
        hits = self._scan(
            "import os, sys\nx = \"safe\"\ndef f():\n"
            "    x = sys.argv[1]\n    os.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P1")
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")

    def test_parameter_shadows_module_taint(self):
        hits = self._scan(
            "import os, sys\nx = sys.argv[1]\ndef f(x):\n"
            "    os.system(x)\nf(\"clean\")\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P2")
        self.assertIsNone(hits[0].get("taint_flow"))

    def test_nonlocal_assignment_taints_enclosing_var(self):
        hits = self._scan(
            "import os, sys\ndef outer():\n    x = \"safe\"\n"
            "    def inner():\n        nonlocal x\n"
            "        x = sys.argv[1]\n    inner()\n    os.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P1")
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")

    def test_nested_function_local_does_not_leak(self):
        hits = self._scan(
            "import os, sys\nx = \"safe\"\ndef f():\n"
            "    def g():\n        x = sys.argv[1]\n    g()\n"
            "    os.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P2")
        self.assertIsNone(hits[0].get("taint_flow"))

    def test_loop_wrapped_local_does_not_leak(self):
        hits = self._scan(
            "import os, sys\nx = \"safe\"\nfor i in range(2):\n"
            "    def f():\n        x = sys.argv[1]\n    os.system(x)\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P2")
        self.assertIsNone(hits[0].get("taint_flow"))

    def test_module_taint_read_inside_function_fires(self):
        hits = self._scan(
            "import os, sys\nx = sys.argv[1]\ndef f():\n"
            "    os.system(x)\nf()\n")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P1")
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")

    def test_fixtures_pin_scope_behaviour(self):
        # py_clean.py: the module-level execute of the safe literal
        # stays silent even though a same-named local is tainted.
        with open(os.path.join(FIX, "py_clean.py"),
                  encoding="utf-8") as fh:
            clean_lines = fh.read().splitlines()
        clean_ln = next(i for i, line in enumerate(clean_lines, 1)
                        if "cursor.execute(q389)" in line)
        _code, findings = scan(os.path.join(FIX, "py_clean.py"))
        self.assertFalse(
            [f for f in findings if f["line"] == clean_ln],
            "py_clean.py: scoped local must not taint the module query")
        # py_vuln.py: the `global` control still fires CMD002 P1.
        with open(os.path.join(FIX, "py_vuln.py"),
                  encoding="utf-8") as fh:
            vuln_lines = fh.read().splitlines()
        vuln_ln = next(i for i, line in enumerate(vuln_lines, 1)
                       if "os.system(cmd389)" in line)
        _code, findings = scan(os.path.join(FIX, "py_vuln.py"))
        hits = [f for f in findings
                if f["rule_id"] == "CMD002" and f["line"] == vuln_ln]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("priority_band"), "P1")
        self.assertEqual(hits[0].get("taint_flow"),
                         "sys.argv[1] -> system")


class TestIssue384Cmd003DirectSource(unittest.TestCase):
    """Issue #384: a direct source to a CMD003 sink must fire with a
    taint note, like the indirect form; literals stay silent."""

    def test_direct_indirect_and_literal(self):
        header = ('package main\nimport "os/exec"\nimport "os"\n'
                  "func main() { ")
        cases = [
            ("direct_sh.go",
             header + 'exec.Command("sh", "-c", os.Args[1]) }\n',
             "critical", "P1"),
            ("direct_arg.go",
             header + 'exec.Command("ls", os.Args[1]) }\n',
             "high", "P2"),
            ("direct_concat.go",
             header + 'exec.Command("sh", "-c", "ls "+os.Args[1]) }\n',
             "critical", "P1"),
        ]
        for name, body, severity, band in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == "CMD003"]
                    self.assertEqual(len(hits), 1, name)
                    self.assertEqual(hits[0]["severity"], severity)
                    self.assertEqual(hits[0].get("taint_flow"),
                                     "os.Args -> exec.Command")
                    self.assertEqual(hits[0].get("priority_band"), band)
        # Literal commands stay silent.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "clean.go"), "w") as fh:
                fh.write(header + 'exec.Command("sh", "-c", "ls") }\n'
                         'func other() { exec.Command("ls", "-l") }\n')
            _code, data = scan_json(tmp)
            self.assertEqual(
                [f for f in data["findings"] if f["rule_id"] == "CMD003"],
                [])


class TestIssue391CmdLiteralAssignedVar(unittest.TestCase):
    """Issue #391: a command variable whose last assignment is a
    string literal is a fixed command, not user input — CMD002 and
    CMD003 must stay silent. A later reassignment to a source, or an
    augmented assignment, keeps the sink firing. The Python half
    already behaved this way via _py_var_shell_safe() (issue #385);
    the Go half is the fix, and both are pinned here."""

    def test_py_literal_assigned_var_is_silent(self):
        cases = [
            ("literal.py",
             "import os\nx = \"safe\"\nos.system(x)\n"),
            ("reassigned_literal.py",
             "import os, sys\nx = sys.argv[1]\nx = \"safe\"\n"
             "os.system(x)\n"),
            ("literal_popen.py",
             "import os\ncmd = \"ls -la\"\nos.popen(cmd)\n"),
            ("literal_run.py",
             "import subprocess\ncmd = \"ls\"\n"
             "subprocess.run(cmd, shell=True)\n"),
        ]
        for name, body in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    self.assertEqual(
                        [f for f in data["findings"]
                         if f["rule_id"] == "CMD002"],
                        [], name)

    def test_py_reassigned_var_still_fires(self):
        cases = [
            ("source.py",
             "import os, sys\nx = sys.argv[1]\nos.system(x)\n",
             "sys.argv[1] -> system"),
            ("literal_then_source.py",
             "import os, sys\nx = \"ls\"\nx = sys.argv[1]\n"
             "os.system(x)\n",
             "sys.argv[1] -> system"),
            ("literal_source_literal_source.py",
             "import os, sys\nx = sys.argv[1]\nx = \"safe\"\n"
             "x = sys.argv[2]\nos.system(x)\n",
             "sys.argv[2] -> system"),
        ]
        for name, body, expected_taint in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == "CMD002"]
                    self.assertEqual(len(hits), 1, name)
                    self.assertEqual(hits[0]["severity"], "critical")
                    self.assertEqual(hits[0].get("taint_flow"),
                                     expected_taint)
                    self.assertEqual(hits[0].get("priority_band"), "P1")

    def test_py_augmented_assignment_still_fires(self):
        # `x += user` after a literal assignment is a later
        # reassignment: the literal no longer describes the value.
        # The finding carries no taint note — the taint engine does
        # not track `+=` — but it must still fire as a dynamic sink.
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "augmented.py"), "w") as fh:
                fh.write("import os, sys\nx = \"safe\"\n"
                         "x += sys.argv[1]\nos.system(x)\n")
            _code, data = scan_json(tmp)
            hits = [f for f in data["findings"]
                    if f["rule_id"] == "CMD002"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["severity"], "critical")
            self.assertEqual(hits[0].get("priority_band"), "P2")

    def test_go_literal_assigned_var_is_silent(self):
        header = ('package main\nimport "os/exec"\nfunc main() { ')
        cases = [
            ("literal_sh.go",
             header + 'cmd := "ls"\n'
             'exec.Command("sh", "-c", cmd) }\n'),
            ("literal_assign.go",
             header + 'var cmd string\ncmd = "ls"\n'
             'exec.Command("sh", "-c", cmd) }\n'),
            ("literal_arg.go",
             header + 'cmd := "ls"\n'
             'exec.Command("ls", cmd) }\n'),
        ]
        for name, body in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    self.assertEqual(
                        [f for f in data["findings"]
                         if f["rule_id"] == "CMD003"],
                        [], name)

    def test_go_reassigned_or_augmented_var_still_fires(self):
        header = ('package main\nimport "os/exec"\nimport "os"\n'
                  "func main() { ")
        cases = [
            ("source.go",
             header + 'cmd := os.Args[1]\n'
             'exec.Command("sh", "-c", cmd) }\n',
             "critical", "P1", "os.Args[1] -> cmd -> exec.Command"),
            ("literal_then_source.go",
             header + 'cmd := "ls"\ncmd = os.Args[1]\n'
             'exec.Command("sh", "-c", cmd) }\n',
             "critical", "P1", "os.Args[1] -> cmd -> exec.Command"),
            ("augmented.go",
             header + 'cmd := "ls"\ncmd += os.Args[1]\n'
             'exec.Command("sh", "-c", cmd) }\n',
             "critical", "P2", None),
        ]
        for name, body, severity, band, expected_taint in cases:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                    hits = [f for f in data["findings"]
                            if f["rule_id"] == "CMD003"]
                    self.assertEqual(len(hits), 1, name)
                    self.assertEqual(hits[0]["severity"], severity)
                    self.assertEqual(hits[0].get("priority_band"), band)
                    self.assertEqual(hits[0].get("taint_flow"),
                                     expected_taint)


class TestVariableMediatedSqliXss(unittest.TestCase):
    """Issue #261: variable-mediated SQLI001-004 and XSS004 payloads."""

    def test_variable_mediated_sqli_and_xss(self):
        sys.path.insert(0, ROOT)
        import loophalt
        cases = [
            ("js", 'const sql = "SELECT * FROM users WHERE id = " + id;\ndb.query(sql);\n', "SQLI001"),
            ("py", 'query = "SELECT * FROM users WHERE name = \'%s\'" % username\ncursor.execute(query)\n', "SQLI002"),
            ("py", 'query = "SELECT * FROM users WHERE name = \'{}\'".format(username)\ncursor.execute(query)\n', "SQLI002"),
            ("py", 'query = "SELECT * FROM users WHERE id = " + uid\ncursor.execute(query)\n', "SQLI002"),
            ("go", 'package main\nfunc f(id string) {\n\tquery := "SELECT * FROM t WHERE id = " + id\n\tdb.Query(query)\n}\n', "SQLI003"),
            ("php", '<?php\n$sql = "SELECT * FROM users WHERE id = " . $id;\n$conn->query($sql);\n', "SQLI004"),
            ("php", '<?php\n$q = $_GET["q"];\necho $q;\n', "XSS004"),
            ("php", '<?php\n$q = $_POST["q"];\nprint($q);\n', "XSS004"),
            ("php", '<?php $q = $_GET["q"]; ?>\n<div><?= $q ?></div>\n', "XSS004"),
            ("php", '<?php\n$q = $_GET["q"]; // not htmlspecialchars\necho $q;\n', "XSS004"),
            ("php", '<?php\n$q = $_GET["htmlspecialchars"];\necho $q;\n', "XSS004"),
        ]
        for lang, src, expected_rule in cases:
            ctx = loophalt.Ctx(f"test.{lang}", lang, src.splitlines())
            findings = []
            if expected_rule == "SQLI001":
                findings = loophalt._sqli_js(ctx)
            elif expected_rule == "SQLI002":
                findings = loophalt._sqli_py(ctx)
            elif expected_rule == "SQLI003":
                findings = loophalt._sqli_go(ctx)
            elif expected_rule == "SQLI004":
                findings = loophalt._sqli_php(ctx)
            elif expected_rule == "XSS004":
                findings = loophalt.rule_XSS004(ctx)
            ids = {f.rule_id for f in findings}
            self.assertIn(expected_rule, ids, f"{lang}: expected {expected_rule} for {src!r}")

        # Safe cases must not flag
        safe_js = 'const sql = "SELECT * FROM " + "users";\ndb.query(sql);\n'
        self.assertEqual(loophalt._sqli_js(loophalt.Ctx("safe.js", "js", safe_js.splitlines())), [])

        safe_php = '<?php\n$q = $_GET["q"];\necho htmlspecialchars($q, ENT_QUOTES, "UTF-8");\n'
        self.assertEqual(loophalt.rule_XSS004(loophalt.Ctx("safe.php", "php", safe_php.splitlines())), [])

        safe_php_var = '<?php\n$name = htmlspecialchars($_GET["name"] ?? "", ENT_QUOTES, "UTF-8");\necho "Hello, " . $name;\n'
        self.assertEqual(loophalt.rule_XSS004(loophalt.Ctx("safe_var.php", "php", safe_php_var.splitlines())), [])

        safe_php_method = '<?php\n$tpl = $twig->createTemplate($_GET[\'tpl\']);\necho $tpl->render([]);\n'
        self.assertEqual(loophalt.rule_XSS004(loophalt.Ctx("safe_method.php", "php", safe_php_method.splitlines())), [])

        safe_php_prop = '<?php\n$user = User::find($_GET["id"]);\necho $user->name;\n'
        self.assertEqual(loophalt.rule_XSS004(loophalt.Ctx("safe_prop.php", "php", safe_php_prop.splitlines())), [])

    def test_formatted_var_is_scoped_to_its_function(self):
        """PR #315 review: a string built in one function must not flag a
        same-named constant query in another; same-function use fires."""
        sys.path.insert(0, ROOT)
        import loophalt

        def ids(lang, src, fn):
            ctx = loophalt.Ctx(f"t.{lang}", lang, src.splitlines())
            return [(f.rule_id, f.line) for f in fn(ctx)]

        two_funcs = ('function a() { const sql = "SELECT 1"; db.query(sql); }\n'
                     'function b(id) { const sql = "label: " + id; console.log(sql); }\n')
        self.assertEqual(ids("js", two_funcs, loophalt._sqli_js), [])
        same_func = ('function a() { const sql = "SELECT 1"; db.query(sql); }\n'
                     'function b(id) {\n'
                     '  const sql = "SELECT * FROM t WHERE id = " + id;\n'
                     '  db.query(sql);\n}\n')
        self.assertEqual(ids("js", same_func, loophalt._sqli_js), [("SQLI001", 4)])
        nested = ('function outer(id) {\n  const sql = `SELECT ${id}`;\n'
                  '  return function () {\n    db.query(sql);\n  };\n}\n')
        self.assertEqual(ids("js", nested, loophalt._sqli_js), [("SQLI001", 4)])
        py = ('def a():\n    q = "SELECT 1"\n    cur.execute(q)\n\n'
              'def b(i):\n    q = "x " + i\n    print(q)\n')
        self.assertEqual(ids("py", py, loophalt._sqli_py), [])
        go = ('package main\nfunc a() {\n\tq := "SELECT 1"\n\tdb.Query(q)\n}\n'
              'func b(id string) {\n\tq := "x " + id\n\tfmt.Println(q)\n}\n')
        self.assertEqual(ids("go", go, loophalt._sqli_go), [])
        php = ('<?php\nfunction a() {\n  $sql = "SELECT 1";\n  $conn->query($sql);\n}\n'
               'function b($id) {\n  $sql = "x " . $id;\n  echo $sql;\n}\n')
        self.assertEqual(ids("php", php, loophalt._sqli_php), [])



class TestSqliWrappedCall(unittest.TestCase):
    """Issue #262: SQLI001 must fire when a sink call wraps across lines."""

    def test_wrapped_call_sqli001(self):
        sys.path.insert(0, ROOT)
        import loophalt

        def ids(lang, src):
            ctx = loophalt.Ctx(f"t.{lang}", lang, src.splitlines())
            return [(f.rule_id, f.line) for f in loophalt._sqli_js(ctx)]

        # The issue repro: inline concatenation split across lines.
        wrapped = ('const rows = await db.query(\n'
                   '  "SELECT * FROM users WHERE id = " + req.params.id\n'
                   ');\n')
        self.assertEqual(ids("js", wrapped), [("SQLI001", 1)])
        # Template literal split across lines.
        wrapped_tpl = ('db.query(\n'
                       '  `SELECT * FROM users WHERE id = ${req.params.id}`\n'
                       ');\n')
        self.assertEqual(ids("js", wrapped_tpl), [("SQLI001", 1)])
        # Tainted variable passed on the continuation line.
        wrapped_var = ('const id = req.params.id;\n'
                       'db.query(\n'
                       '  "SELECT * FROM users WHERE id = " + id\n'
                       ');\n')
        self.assertEqual(ids("js", wrapped_var), [("SQLI001", 2)])
        # .execute wraps the same way.
        wrapped_exec = ('db.execute(\n'
                        '  "SELECT * FROM t WHERE id = " + req.params.id\n'
                        ');\n')
        self.assertEqual(ids("js", wrapped_exec), [("SQLI001", 1)])
        # Safe: constant query wrapped across lines must not flag.
        safe = ('db.query(\n'
                '  "SELECT * FROM users"\n'
                ');\n')
        self.assertEqual(ids("js", safe), [])
        # Safe: placeholder query with a tainted variable, wrapped.
        safe_ph = ('const id = req.params.id;\n'
                   'db.query(\n'
                   '  "SELECT * FROM users WHERE id = ?", [id]\n'
                   ');\n')
        self.assertEqual(ids("js", safe_ph), [])



class TestIssue141LongLines(unittest.TestCase):
    """Issue #141: minified files (very long lines) must scan fast
    without changing findings."""

    def test_minified_bundle_findings(self):
        sys.path.insert(0, ROOT)
        import loophalt
        path = os.path.join(FIX, "js_minified_bundle.js")
        self.assertLess(os.path.getsize(path), 1024 * 1024,
                        "fixture must stay under the 1 MB default cap")
        findings = loophalt.scan_file(path)
        self.assertEqual(
            sorted((f.rule_id, f.line) for f in findings),
            [("EVAL001", 3), ("SQLI001", 3), ("XSS001", 3)],
            "the planted sinks on the minified line must still fire, "
            "and the perf work must not add or drop findings")

    def test_sqli_raw_extra_gate_fast_on_long_lines(self):
        """Issue #522: _sqli_py's .raw/.extra receiver regex was
        quadratic on long lines (a 50 KB line took ~8 s). The gate
        must keep the scan fast and keep both sinks firing."""
        sys.path.insert(0, ROOT)
        import loophalt
        long_line = 'x = "' + "a" * 50000 + '"\n'
        ctx = loophalt.Ctx("t.py", "py", long_line.splitlines())
        start = time.monotonic()
        findings = loophalt._sqli_py(ctx)
        self.assertLess(time.monotonic() - start, 5.0,
                        "a 50 KB line with no .raw/.extra must scan fast")
        self.assertEqual(findings, [])
        # Same long line, with a real .raw sink at the end: still fires.
        sink_line = ('x = "' + "a" * 50000 + '"; '
                     'qs = User.objects.raw("SELECT * FROM u WHERE id = %s" % uid)\n')
        ctx = loophalt.Ctx("t.py", "py", sink_line.splitlines())
        start = time.monotonic()
        findings = loophalt._sqli_py(ctx)
        self.assertLess(time.monotonic() - start, 5.0,
                        "a 50 KB line carrying a .raw sink must scan fast")
        self.assertEqual([(f.rule_id, f.line) for f in findings],
                         [("SQLI002", 1)])

    def test_required_literals_sound(self):
        """The DNF pre-filter must pass whenever the regex matches."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = [
            (r"\beval\s*\(", "eval(x)", True),
            (r"\beval\s*\(", "evaluate(y)", False),
            (r"(?i)(md5|createHash\s*\(\s*['\"]md5['\"]).{0,60}password|"
             r"password.{0,60}(md5|createHash\s*\(\s*['\"]md5['\"])",
             "x = md5(password)", True),
            (r"(?i)(md5|createHash\s*\(\s*['\"]md5['\"]).{0,60}password|"
             r"password.{0,60}(md5|createHash\s*\(\s*['\"]md5['\"])",
             "x = sha256(password)", False),
            (r"-----BEGIN (?:RSA )?PRIVATE KEY-----",
             "-----BEGIN RSA PRIVATE KEY-----", True),
            (r"-----BEGIN (?:RSA )?PRIVATE KEY-----",
             "-----BEGIN PRIVATE KEY-----", True),
            (r"(?<![\w.])https?\.(get|request)\s*\(",
             "https.get('https://internal/api')", True),
            (r"(?<![\w.])https?\.(get|request)\s*\(",
             "http.request('https://internal/api')", True),
            (r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|secret[_-]?key)"
             r"\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]",
             "api_key = 'abcdefghijklmnop'", True),
            (r"(?i)(?<![A-Za-z0-9])(api[_-]?key|apikey|secret[_-]?key)"
             r"\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]",
             "api_key = os.environ['K']", False),
            (r"(?<![=!<>])={2,3}(?![=])", "if (a == b) {", True),
            (r"(?<![=!<>])={2,3}(?![=])", "a = b", False),
            (r"ab+c", "abbbc", True),
            (r"ab?c", "ac", True),
            (r"foo{2,3}", "fooo", True),
        ]
        for pat, line, should_match in cases:
            with self.subTest(pattern=pat, line=line):
                self.assertEqual(re.search(pat, line) is not None,
                                 should_match)
                dnf, ci = loophalt._required_literals(pat)
                if dnf is not None and should_match:
                    self.assertTrue(
                        loophalt._dnf_matches(
                            line, dnf, ci, line.lower() if ci else None),
                        f"DNF must pass when the regex matches: {pat!r}")

    def test_strip_strings_tricky(self):
        """_strip_strings keeps its exact output after the regex
        rewrite (issue #141): quotes kept, contents dropped,
        unterminated strings drop the rest of the text."""
        sys.path.insert(0, ROOT)
        import loophalt
        cases = {
            "x = 'it\\'s' + \"a\\\"b\" + `c\\`d`": "x = '' + \"\" + ``",
            "a 'unterminated": "a '",
            'a "unterminated \\" still': 'a "',
            "'a' + 'b' trailing \\": "'' + '' trailing \\",
            "ends with backslash \\": "ends with backslash \\",
            '"abc\\': '"',
            '"multi\nline\nstring" + x': '"" + x',
            "'unterminated\nspanning\nlines": "'",
            '"a\\\n b" + 1': '"" + 1',
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(loophalt._strip_strings(text), expected)




class TestPrecompiledPatterns(unittest.TestCase):
    """Issue #142: rule pattern tables are compiled once at import."""

    def _module(self):
        sys.path.insert(0, ROOT)
        import loophalt
        return loophalt

    def _all_patterns(self, table):
        groups = table.values() if isinstance(table, dict) else [table]
        for group in groups:
            yield from group

    def test_rule_pattern_tables_are_compiled(self):
        mod = self._module()
        tables = [(k, v) for k, v in vars(mod).items()
                  if k.endswith("_PATS")]
        self.assertTrue(tables, "no _*_PATS tables found")
        for name, table in tables:
            for pat in self._all_patterns(table):
                self.assertIsInstance(pat, re.Pattern, name)

    def test_shared_pattern_tables_are_compiled(self):
        mod = self._module()
        for table in (mod.ASSIGN_PATTERNS, mod._REDIR_SINKS):
            for pat in self._all_patterns(table):
                self.assertIsInstance(pat, re.Pattern)
        for table in (mod._NOSQL_SINKS, mod._CORS_REFLECT,
                      mod._CORS_CRED, mod._CORS_WILD, mod._LDAP_SINKS):
            for pat in table.values():
                self.assertIsInstance(pat, re.Pattern)

    def test_regex_rule_compiled_and_string_patterns_agree(self):
        mod = self._module()
        src = ('api_key = "abcdefghijklmnop"\n'
               'password = "hunter2"\n')
        for lang in ("py", "js"):
            ctx = mod.Ctx(f"t.{lang}", lang, src.splitlines())
            for table in (mod._SEC001_PATS, mod._SEC002_PATS):
                got_compiled = [(f.rule_id, f.line) for f in
                                mod.regex_rule(ctx, "X", "high", "t",
                                             table, "w", "f")]
                string_table = {k: [p.pattern for p in v]
                                for k, v in table.items()}
                got_string = [(f.rule_id, f.line) for f in
                              mod.regex_rule(ctx, "X", "high", "t",
                                           string_table, "w", "f")]
                self.assertEqual(got_compiled, got_string)
                self.assertTrue(got_compiled, "expected findings")

    def test_scan_is_deterministic(self):
        mod = self._module()
        path = os.path.join(FIX, "py_vuln.py")
        first = [(f.rule_id, f.line) for f in mod.scan_file(path)]
        second = [(f.rule_id, f.line) for f in mod.scan_file(path)]
        self.assertEqual(first, second)
        self.assertTrue(first, "expected findings on py_vuln.py")



class TestIssue489AssignPatternLongLine(unittest.TestCase):
    """Issue #489: the assignment patterns must not go quadratic on a long
    line. `([A-Za-z_]\w*)\s*=\s*(.+)` was retried from every start position
    of a long run of word characters, so one 10 KB line cost seconds."""

    def test_single_long_line_scans_quickly(self):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write("# " + "a" * 10240 + "\n")
            path = fh.name
        text = "# " + "a" * 10240
        # Calibrate on this machine: the unguarded pattern from the issue,
        # run once over the same text, is the cost the guard must beat. A
        # relative bound keeps the test stable on slow or loaded runners.
        unguarded = re.compile(r"([A-Za-z_]\w*)\s*=\s*(.+)")
        started = time.perf_counter()
        unguarded.search(text)
        baseline = time.perf_counter() - started
        try:
            started = time.perf_counter()
            findings = loophalt.scan_file(path)
            elapsed = time.perf_counter() - started
        finally:
            os.unlink(path)
        self.assertEqual([f.rule_id for f in findings], [],
                         "a plain comment line must not produce findings")
        self.assertLess(
            elapsed, 0.9 * baseline,
            "scanning a 10 KB single-line file took %.2fs, more than the "
            "%.2fs the unguarded assignment pattern needs on the same text: "
            "the assignment patterns backtrack quadratically again"
            % (elapsed, baseline))

    def test_word_boundary_guard_keeps_ordinary_assignments(self):
        sys.path.insert(0, ROOT)
        import loophalt
        cases = [
            ("py", 0, "user_id = req.args['id']", "user_id"),
            ("py", 0, "self.cache = {}", "cache"),
            ("py", 0, "    total = total + 1", "total"),
            ("go", 0, "q := fmt.Sprintf(x)", "q"),
            ("php", 0, "$sql = 'x' . $id;", "$sql"),
            ("rb", 1, 'q = "x" + id', "q"),
            ("cs", 0, "string id = Request.Query['id'];", "id"),
            ("rs", 1, "q = format!(x)", "q"),
        ]
        for lang, idx, line, expected in cases:
            with self.subTest(lang=lang, line=line):
                found = [m.group(1) for m in
                         re.finditer(loophalt.ASSIGN_PATTERNS[lang][idx], line)]
                self.assertIn(expected, found)


class TestIssue489FormattedSitesLongLine(unittest.TestCase):
    """Issue #489: _formatted_sites must not go quadratic on a long line
    that passes the DNF pre-filter. The patterns shared an unanchored
    `NAME\\s*=` prefix, so a 10 KB line containing the gate literals
    (e.g. `=` and `f` in a comment) cost ~2 s of \\w* backtracking and
    a 50 KB line ~50 s. The (?<!\\w) identifier-start guard (same as
    ASSIGN_PATTERNS) leaves one attempt per identifier run."""

    def test_gate_passing_long_lines_are_fast(self):
        sys.path.insert(0, ROOT)
        import loophalt
        # Each line contains its pattern's gate literals but no real
        # formatted-string assignment, so the regex itself runs.
        cases = [
            ("py", "#" + "a" * 50000 + " = f"),
            ("py", "a" * 50000 + ' = "x" %'),
            ("js", "a" * 50000 + " = `x` ${"),
            ("go", "a" * 50000 + " := fmt.Sprintf x ("),
            ("php", "$" + "a" * 50000 + ' = "x'),
            ("cs", "a" * 50000 + ' = $"x" {'),
            ("rs", "a" * 50000 + " = format! x ("),
        ]
        for lang, line in cases:
            with self.subTest(lang=lang):
                start = time.monotonic()
                sites = loophalt._formatted_sites([line], lang)
                self.assertLess(
                    time.monotonic() - start, 5.0,
                    "a 50 KB %s line must not backtrack quadratically"
                    % lang)
                self.assertEqual(sites, [])

    def test_formatted_detection_unchanged(self):
        sys.path.insert(0, ROOT)
        import loophalt
        cases = [
            ("py", 'q = f"SELECT * FROM t WHERE id = {uid}"', "q"),
            ("py", 'self.q = f"SELECT {uid}"', "q"),
            ("py", 'q = "SELECT %s" % uid', "q"),
            ("js", "const q = `SELECT ${uid}`;", "q"),
            ("js", "obj.q = `SELECT ${uid}`;", "q"),
            ("go", 'q := fmt.Sprintf("SELECT %d", uid)', "q"),
            ("php", '$q = "SELECT $uid";', "$q"),
            ("cs", 'var q = $"SELECT {uid}";', "q"),
            ("rs", 'let q = format!("SELECT {}", uid);', "q"),
        ]
        for lang, line, expected in cases:
            with self.subTest(lang=lang, line=line):
                self.assertEqual(
                    loophalt._formatted_sites([line], lang),
                    [(expected, 0)])


class TestIssue691LongLines(unittest.TestCase):
    """Issue #691: a minified line packed with sink call sites must
    scan fast. _in_string rescanned the line from position 0 for
    every match and _suppressed re-ran the skip regex over the whole
    line for every finding, so an 860 KB one-line file of sink calls
    took ~40 s; with the string spans and the skip marker computed
    once per line it scans in ~2 s, with identical findings."""

    # Findings on the issue #691 fixture, pinned per rule (all on the
    # single long line, line 7). This is the raw scan_file count: the
    # CLI later dedupes same-line findings that share snippet/taint
    # (SQLI001's 906 call sites collapse to 1 there), but the raw scan
    # pins one finding per sink call. TIMEOUT001 counts 2 — one bare
    # fetch() and one bare axios.get() on the line; the JS branch
    # reports one finding per call kind per line (issue #302).
    EXPECTED_SINKS_COUNTS = {
        "CMD001": 1811, "CRY007": 1, "EVAL001": 1, "EVAL002": 1,
        "JWT002": 1, "REDIR001": 1, "REDIR002": 1, "SQLI001": 906,
        "SSRF001": 1, "TIMEOUT001": 2, "XSS001": 1, "XSS002": 1,
    }

    def test_minified_sinks_fixture_fast(self):
        sys.path.insert(0, ROOT)
        import loophalt
        path = os.path.join(FIX, "js_minified_sinks.js")
        self.assertLess(os.path.getsize(path), 1024 * 1024,
                        "fixture must stay under the 1 MB default cap")
        start = time.monotonic()
        findings = loophalt.scan_file(path)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 10.0,
                        "an 860 KB one-line file of sink calls must "
                        "scan in under 10 s (was ~40 s before the fix)")
        counts = {}
        for f in findings:
            counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
        self.assertEqual(counts, self.EXPECTED_SINKS_COUNTS,
                         "the perf work must not add or drop findings")
        self.assertTrue(all(f.line == 7 for f in findings),
                        "every fixture finding is on the long line")

    def test_in_string_positions(self):
        """_in_string must match the old from-position-0 scan exactly:
        the opening quote is code, the closing quote is still string,
        escapes skip the next character, // and /* */ comments count
        for C-like languages, and unterminated strings run to EOL."""
        sys.path.insert(0, ROOT)
        import loophalt
        # (line, lang, pos, expected)
        cases = [
            ('x = "abc"; y = 1', "js", 5, True),   # inside string
            ('x = "abc"; y = 1', "js", 3, False),  # opening quote
            ('x = "abc"; y = 1', "js", 8, True),   # closing quote
            ('x = "abc"; y = 1', "js", 9, False),  # past the string
            ("x = 'it\\'s'; y", "js", 7, True),   # escaped quote
            ("x = 'it\\'s'; y", "js", 11, False),  # after the string
            ('x = 1; // "quoted"', "js", 12, True),  # in // comment
            ('x = 1; // "quoted"', "js", 7, False),  # the // itself
            ('x = /* "q" */ 1;', "js", 9, True),   # in /* */ comment
            ('x = /* "q" */ 1;', "js", 15, False),  # past the comment
            ('x = "unterminated', "js", 10, True),  # runs to EOL
            ('x = "unterminated', "js", 4, False),  # opening quote
            ('x = "a"; # "q"', "py", 11, False),  # # is not a comment
            ("x = 'a'; y = \"b\"", "py", 5, True),   # single quotes
            ("x = 'a'; y = \"b\"", "py", 14, True),  # double quotes
            ("let s = &'static x;", "rs", 10, False),  # lifetime
            ("let c = 'x';", "rs", 10, True),  # char literal
        ]
        for line, lang, pos, expected in cases:
            with self.subTest(line=line, lang=lang, pos=pos):
                self.assertEqual(loophalt._in_string(line, pos, lang),
                                 expected)

    def test_suppressed_fast_on_long_line(self):
        """_suppressed must stay fast on a long line with no marker,
        and must still honour a marker at the end of a long line."""
        sys.path.insert(0, ROOT)
        import loophalt
        plain = 'x = "' + "a" * 500000 + '"; eval(y)\n'
        start = time.monotonic()
        for _ in range(200):
            self.assertFalse(loophalt._suppressed(plain, "EVAL001"))
        self.assertLess(time.monotonic() - start, 2.0,
                        "200 skip checks on a 500 KB line with no "
                        "marker must be fast")
        marked = ('x = "' + "a" * 500000 + '"; eval(y)  '
                  '# loophalt: skip EVAL001\n')
        self.assertTrue(loophalt._suppressed(marked, "EVAL001"))
        self.assertFalse(loophalt._suppressed(marked, "CMD001"))
        bare = ('x = "' + "a" * 500000 + '"; eval(y)  '
                '# loophalt: ignore\n')
        self.assertTrue(loophalt._suppressed(bare, "EVAL001"))
        self.assertTrue(loophalt._suppressed(bare, "CMD001"))
        self.assertTrue(
            loophalt._above_line_suppressed(
                "# loophalt: skip EVAL001\n", "EVAL001"))
        self.assertFalse(
            loophalt._above_line_suppressed(marked, "EVAL001"))


class TestIssue580Bind001RubyHost(unittest.TestCase):
    """BIND001 must catch Ruby :Host => '0.0.0.0' symbol bindings without
    false-positiving on embedded identifiers or safe bind addresses."""

    def _bind_lines(self, code):
        with tempfile.NamedTemporaryFile(suffix=".rb", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f["line"] for f in findings if f["rule_id"] == "BIND001"]

    def test_ruby_webrick_host_symbol_positive_cases(self):
        cases = [
            "WEBrick.new(:Port => 8080, :Host => '0.0.0.0')\n",
            "WEBrick::HTTPServer.new(:Host => '0.0.0.0')\n",
            "WEBrick::HTTPServer.new(:Port=>8080,:Host=>'0.0.0.0')\n",
            ":Host => '0.0.0.0'\n",
            'opts = {:host => "0.0.0.0"}\n',
            "opts = [:Host => '0.0.0.0']\n",
            "opts = { host: '0.0.0.0' }\n",
        ]
        for src in cases:
            with self.subTest(src=src.strip()):
                self.assertEqual(self._bind_lines(src), [1])

    def test_ruby_webrick_host_symbol_negative_cases(self):
        cases = [
            "WEBrick.new(:Port => 8080, :Host => '127.0.0.1')\n",
            "WEBrick::HTTPServer.new(:Host => '127.0.0.1')\n",
            "opts = { host: '127.0.0.1' }\n",
            "Foo::Host => '0.0.0.0'\n",
            "x:Host => '0.0.0.0'\n",
            "foo_bar:Host => '0.0.0.0'\n",
            "my_host: '0.0.0.0'\n",
            ":HostName => '0.0.0.0'\n",
            ":MyHost => '0.0.0.0'\n",
        ]
        for src in cases:
            with self.subTest(src=src.strip()):
                self.assertEqual(self._bind_lines(src), [])


class TestIssue700Eval001CSharp(unittest.TestCase):
    """EVAL001 ported to C# (issue #700): Roslyn CSharpScript evaluation
    of a dynamic string must fire critical, while a constant script,
    a verbatim literal, a RunAsync() on a literal-built script, and a
    RunAsync() on an unrelated object stay silent."""

    _IMPORTS = ("using Microsoft.CodeAnalysis.CSharp.Scripting;\n"
                "using System.Threading.Tasks;\n")

    def _eval_lines(self, src):
        with tempfile.NamedTemporaryFile(suffix=".cs", mode="w",
                                         delete=False) as tmp:
            tmp.write(self._IMPORTS + src)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f["line"] for f in findings if f["rule_id"] == "EVAL001"]

    def test_csharp_dynamic_code_positive_cases(self):
        # (source, expected EVAL001 lines; the two _IMPORTS lines shift
        # everything by 2, so a one-line case fires on line 3)
        cases = [
            # tainted variable / bare variable (eval(x) semantics)
            ('var r = await CSharpScript.EvaluateAsync<object>(userFormula);\n', [3]),
            ('var r = await CSharpScript.EvaluateAsync<int>(code);\n', [3]),
            # tainted assignment and direct source
            ('var code = Request.Query["code"];\n'
             'var r = await CSharpScript.EvaluateAsync<int>(code);\n', [4]),
            ('var r = await CSharpScript.EvaluateAsync<object>(Request.Query["code"]);\n', [3]),
            # interpolation, concatenation, string.Format
            ('var r = await CSharpScript.EvaluateAsync<object>($"return {name};");\n', [3]),
            ('var r = await CSharpScript.EvaluateAsync<object>("return " + suffix);\n', [3]),
            ('var r = await CSharpScript.EvaluateAsync<object>(string.Format("return {0};", op));\n', [3]),
            # non-generic form and bare EvaluateAsync via using static
            ('var r = await CSharpScript.EvaluateAsync(code);\n', [3]),
            ('var r = await EvaluateAsync<object>(code);\n', [3]),
            # Create with dynamic code, and RunAsync on that script
            ('var script = CSharpScript.Create(userCode);\n'
             'var r = await script.RunAsync();\n', [3, 4]),
            ('var script = CSharpScript.Create(Request.Query["code"]);\n'
             'var r = await script.RunAsync();\n', [3, 4]),
        ]
        for src, expected in cases:
            with self.subTest(src=src.strip().splitlines()[-1]):
                self.assertEqual(self._eval_lines(src), expected,
                                 f"EVAL001 lines mismatch for: {src.strip()}")

    def test_csharp_constant_code_negative_cases(self):
        cases = [
            'var r = await CSharpScript.EvaluateAsync<object>("1+1");\n',
            'var r = await CSharpScript.EvaluateAsync<int>(@"1+1");\n',
            'var r = await CSharpScript.Create("1+1");\n',
            # RunAsync on a script built from a literal, and on an
            # unrelated object, are not script evaluation of input.
            'var script = CSharpScript.Create("1+1");\n'
            'var r = await script.RunAsync();\n',
            'var job = new Job();\n'
            'var r = await job.RunAsync();\n',
            # a sink named only in a comment or a string is not code
            '// var r = await CSharpScript.EvaluateAsync<object>(userCode);\n',
            'var note = "CSharpScript.EvaluateAsync(userCode)";\n',
        ]
        for src in cases:
            with self.subTest(src=src.strip().splitlines()[-1]):
                self.assertEqual(self._eval_lines(src), [],
                                 f"EVAL001 must stay silent for: {src.strip()}")

    def test_cs_eval001_fixture_lines(self):
        """Issue #700: every EVAL001-marked line in cs_vuln.cs fires
        EVAL001, and no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "cs_vuln.cs"))
        eval_lines = {f["line"] for f in findings
                      if f["rule_id"] == "EVAL001"}
        with open(os.path.join(FIX, "cs_vuln.cs"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "// EVAL001" in line
        }
        self.assertEqual(
            eval_lines, expected_lines,
            "EVAL001 fixture lines mismatch: "
            f"missing {sorted(expected_lines - eval_lines)}, "
            f"extra {sorted(eval_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "EVAL001"}, {"critical"})


class TestIssue695Bind001CSharp(unittest.TestCase):
    """BIND001 must catch C# Kestrel / TcpListener binds to 0.0.0.0
    (or any interface) without false-positiving on loopback binds."""

    def _bind_lines(self, code):
        with tempfile.NamedTemporaryFile(suffix=".cs", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f["line"] for f in findings if f["rule_id"] == "BIND001"]

    def test_csharp_all_interfaces_positive_cases(self):
        cases = [
            'builder.WebHost.UseUrls("http://0.0.0.0:5000");\n',
            'builder.WebHost.UseUrls("http://*:5000");\n',
            'app.Urls.Add("http://0.0.0.0:5000");\n',
            'builder.WebHost.ConfigureKestrel(o => o.ListenAnyIP(5000));\n',
            'builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Any, 5000));\n',
            'var listener = new TcpListener(IPAddress.Any, 8080);\n',
            'var endpoint = new IPEndPoint(IPAddress.Any, 8080);\n',
        ]
        for src in cases:
            with self.subTest(src=src.strip()):
                self.assertEqual(self._bind_lines(src), [1])

    def test_csharp_loopback_negative_cases(self):
        cases = [
            'builder.WebHost.UseUrls("http://127.0.0.1:5000");\n',
            'app.Urls.Add("http://127.0.0.1:5000");\n',
            'builder.WebHost.ConfigureKestrel(o => o.ListenLocalhost(5000));\n',
            'builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 5000));\n',
            'var listener = new TcpListener(IPAddress.Loopback, 8080);\n',
            'var endpoint = new IPEndPoint(IPAddress.Loopback, 8080);\n',
        ]
        for src in cases:
            with self.subTest(src=src.strip()):
                self.assertEqual(self._bind_lines(src), [])


class TestUpl001Cs(unittest.TestCase):
    """Issue #594: UPL001 C# IFormFile / Request.Form.Files upload without validation."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "UPL001"]
        finally:
            os.unlink(path)

    def test_unvalidated_upload_flags_high(self):
        cases = [
            (
                "[HttpPost]\n"
                "public async Task<IActionResult> Upload(IFormFile file) {\n"
                '    using var stream = System.IO.File.Create(Path.Combine("uploads", file.FileName));\n'
                "    await file.CopyToAsync(stream);\n"
                "    return Ok();\n"
                "}\n"
            ),
            (
                "public void Save() {\n"
                "    var f = HttpContext.Request.Form.Files[0];\n"
                '    using var s = new FileStream("uploads/out.bin", FileMode.Create);\n'
                "    f.CopyTo(s);\n"
                "}\n"
            ),
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 UPL001 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_extension_or_content_type_check_stays_silent(self):
        with_ext = (
            "public async Task Upload(IFormFile file) {\n"
            "    var ext = Path.GetExtension(file.FileName);\n"
            '    using var s = System.IO.File.Create("uploads/a");\n'
            "    await file.CopyToAsync(s);\n"
            "}\n"
        )
        with_ct = (
            "public async Task Upload(IFormFile file) {\n"
            '    if (file.ContentType != "image/png") return;\n'
            '    using var s = System.IO.File.Create("uploads/a");\n'
            "    await file.CopyToAsync(s);\n"
            "}\n"
        )
        self.assertEqual(self._scan_cs(with_ext), [])
        self.assertEqual(self._scan_cs(with_ct), [])


class TestJwt002Rust(unittest.TestCase):
    """Issue #597: JWT002 Rust jsonwebtoken validation-disabled shapes."""

    def _scan_rs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".rs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "JWT002"]
        finally:
            os.unlink(path)

    def test_validation_disabled_shapes_flag_high(self):
        cases = [
            "let mut v = Validation::new(Algorithm::HS256);\nv.validate_exp = false;\n",
            "let mut v = Validation::new(Algorithm::HS256);\nv.validate_nbf = false;\n",
            "let mut v = Validation::new(Algorithm::HS256);\nv.validate_aud = false;\n",
            "let mut v = Validation::new(Algorithm::HS256);\nv.required_spec_claims.clear();\n",
            "let mut v = Validation::new(Algorithm::HS256);\nv.insecure_disable_signature_validation();\n",
            "let _d = dangerous_insecure_decode::<Claims>(&tok);\n",
        ]
        for src in cases:
            hits = self._scan_rs(src)
            self.assertEqual(len(hits), 1, f"expected 1 JWT002 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_default_validation_and_comments_stay_silent(self):
        clean = (
            "// validation.validate_exp = false;\n"
            "let _d = decode::<Claims>(&tok, &key, &Validation::default());\n"
        )
        self.assertEqual(self._scan_rs(clean), [])


class TestJwt001Rust(unittest.TestCase):
    """Issue #471: JWT001 ported to Rust — jsonwebtoken decode with
    Algorithm::None / dangerous_insecure_decode."""

    def _scan_rs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".rs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "JWT001"]
        finally:
            os.unlink(path)

    def test_unverified_shapes_flag_high(self):
        cases = [
            "let _d = dangerous_insecure_decode::<Claims>(&token);\n",
            "let _d = jsonwebtoken::dangerous_insecure_decode::<Claims>(&token);\n",
            "let _d = decode::<Claims>(&token, &key, &Validation::new(Algorithm::None));\n",
        ]
        for src in cases:
            hits = self._scan_rs(src)
            self.assertEqual(len(hits), 1, f"expected 1 JWT001 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_verified_decode_and_header_peek_stay_silent(self):
        clean = (
            "let _d = decode::<Claims>(&token, &key, &Validation::new(Algorithm::HS256));\n"
            "let _d2 = decode::<Claims>(&token, &key, &Validation::default());\n"
            "let _h = decode_header(&token);\n"
        )
        self.assertEqual(self._scan_rs(clean), [])


class TestIssue222TaintDerived(unittest.TestCase):
    """Issue #222: taint flows through derived expressions — concat,
    method calls on the tainted value, interpolation, ternary,
    augmented assignment and containers — and stays silent through a
    bare sanitising call such as sanitize(u) / escape(u)."""

    POSITIVE = [
        ("py_concat.py",
         "u = input()\np = \"/data/\" + u\nopen(p)\n",
         "PATH001", "input() -> p -> open()"),
        ("py_method.py",
         "u = input()\np = u.strip()\nopen(p)\n",
         "PATH001", "input() -> p -> open()"),
        ("py_ssrf.py",
         "import requests\nu = input()\n"
         "url = \"https://api.example.com/\" + u\n"
         "requests.get(url, timeout=10)\n",
         "SSRF001", "input() -> url -> requests.get()"),
        ("py_augassign.py",
         "u = input()\np = \"/data/\"\np += u\nopen(p)\n",
         "PATH001", "input() -> p -> open()"),
        ("py_ternary.py",
         "u = input()\np = u if True else \"safe\"\nopen(p)\n",
         "PATH001", "input() -> p -> open()"),
        ("py_container_dict.py",
         "u = input()\nd = {\"k\": u}\nopen(d[\"k\"])\n",
         "PATH001", "input() -> d -> open()"),
        ("py_container_list.py",
         "u = input()\nlst = [u]\nopen(lst[0])\n",
         "PATH001", "input() -> lst -> open()"),
        ("py_req_alias.py",
         "from flask import request\nargs = request.args\n"
         "q = args.get(\"x\")\nopen(q)\n",
         "PATH001", "request.args -> q -> open()"),
        ("py_fstring.py",
         "u = input()\np = f\"/data/{u}\"\nopen(p)\n",
         "PATH001", "input() -> p -> open()"),
        ("js_concat.js",
         "const u = req.query.f;\nconst p = \"/data/\" + u;\n"
         "const fs = require(\"fs\");\nfs.readFile(p);\n",
         "PATH001", "req.query.f; -> p -> fs.readFile()"),
        ("js_ssrf.js",
         "const u = req.query.f;\n"
         "const url = \"https://api.example.com/\" + u;\nfetch(url);\n",
         "SSRF001", "req.query.f; -> url -> fetch()"),
        ("js_template.js",
         "const u = req.query.f;\nconst p = `/data/${u}`;\n"
         "const fs = require(\"fs\");\nfs.readFile(p);\n",
         "PATH001", "req.query.f; -> p -> fs.readFile()"),
        ("js_destructure.js",
         "const {query} = req;\nconst q = query.q;\n"
         "const fs = require(\"fs\");\nfs.readFile(q);\n",
         "PATH001", "req -> q -> fs.readFile()"),
        ("go_concat.go",
         "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\n"
         "func h(w http.ResponseWriter, r *http.Request) {\n"
         "\tq := r.URL.Query().Get(\"f\")\n"
         "\tp := \"/data/\" + q\n\tos.ReadFile(p)\n}\n",
         "PATH001", "r.URL.Query().Get(\"f\") -> p -> os.ReadFile()"),
        ("go_ssrf.go",
         "package main\n\nimport \"net/http\"\n\n"
         "func h(w http.ResponseWriter, r *http.Request) {\n"
         "\tq := r.URL.Query().Get(\"f\")\n"
         "\turl := \"https://api.example.com/\" + q\n"
         "\thttp.Get(url)\n}\n",
         "SSRF001", "r.URL.Query().Get(\"f\") -> url -> http.Get()"),
        ("php_concat.php",
         "<?php\n$u = $_GET['f'];\n$p = \"/data/\" . $u;\n"
         "file_get_contents($p);\n",
         "PATH001", "$_GET['f']; -> $p -> file_get_contents()"),
    ]

    NEGATIVE = [
        ("py_sanitize.py",
         "u = input()\np = sanitize(u)\nopen(p)\n"),
        ("py_escape.py",
         "u = input()\np = escape(u)\nopen(p)\n"),
        ("js_sanitize.js",
         "const u = req.query.f;\nconst p = sanitize(u);\n"
         "const fs = require(\"fs\");\nfs.readFile(p);\n"),
        ("go_sanitize.go",
         "package main\n\nimport (\n\t\"net/http\"\n\t\"os\"\n)\n\n"
         "func h(w http.ResponseWriter, r *http.Request) {\n"
         "\tq := r.URL.Query().Get(\"f\")\n"
         "\tp := sanitize(q)\n\tos.ReadFile(p)\n}\n"),
        ("php_sanitize.php",
         "<?php\n$u = $_GET['f'];\n$p = sanitize($u);\n"
         "file_get_contents($p);\n"),
    ]

    def _hits(self, name, body, rule):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, name), "w") as fh:
                fh.write(body)
            _code, data = scan_json(tmp)
        return [f for f in data["findings"] if f["rule_id"] == rule]

    def test_derived_expressions_fire_with_flow(self):
        for name, body, rule, flow in self.POSITIVE:
            with self.subTest(name=name):
                hits = self._hits(name, body, rule)
                self.assertEqual(len(hits), 1, name)
                self.assertEqual(hits[0].get("taint_flow"), flow, name)

    def test_sanitising_call_stays_clean(self):
        for name, body in self.NEGATIVE:
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as tmp:
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(body)
                    _code, data = scan_json(tmp)
                self.assertEqual(
                    [f for f in data["findings"]
                     if f["rule_id"] in ("PATH001", "SSRF001")],
                    [], name)

    def test_comparison_does_not_taint(self):
        # `a == u` is a comparison, not an assignment: it must not
        # taint `a`, even though the text contains an `=` and a
        # tainted name.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "app.py")
            with open(path, "w") as fh:
                fh.write("import os\n"
                         "u = input()\n"
                         "a = 1\n"
                         "if a == u:\n"
                         "    pass\n"
                         "open(a)\n")
            _code, data = scan_json(tmp)
        self.assertEqual(
            [f for f in data["findings"]
             if f["rule_id"] in ("PATH001", "SSRF001")], [])

    def test_multi_statement_line_no_false_taint(self):
        # `a = 1; b = u` matches the first assignment and swallows the
        # rest into its RHS — the tainted name belongs to the later
        # statement, so `a` must stay clean (the scanner replays
        # multi-statement lines per statement only for Ruby).
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "app.py")
            with open(path, "w") as fh:
                fh.write("import os\n"
                         "u = input()\n"
                         "a = 1; b = u\n"
                         "open(a)\n")
            _code, data = scan_json(tmp)
        self.assertEqual(
            [f for f in data["findings"]
             if f["rule_id"] in ("PATH001", "SSRF001")], [])


class TestPath002Cs(unittest.TestCase):
    """Issue #591: PATH002 C# directory traversal ('..') with user input."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "PATH002"]
        finally:
            os.unlink(path)

    def test_tainted_traversal_flags_medium_with_taint(self):
        cases = [
            'File.ReadAllText("data/../" + Request.Query["f"]);\n',
            'new FileStream($"../uploads/{Request.Form["name"]}", FileMode.Open);\n',
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 PATH002 for:\n{src}")
            self.assertEqual(hits[0].severity, "medium")
            self.assertTrue(hits[0].taint)

    def test_static_and_non_traversal_stay_silent(self):
        clean = (
            'File.ReadAllText("../data/x.txt");\n'
            'File.ReadAllText("data/" + Request.Query["f"]);\n'
        )
        self.assertEqual(self._scan_cs(clean), [])


class TestCookie001Rust(unittest.TestCase):
    """Issue #466: COOKIE001 Rust Cookie::build / Set-Cookie without HttpOnly / Secure."""

    def _scan_rs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".rs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "COOKIE001"]
        finally:
            os.unlink(path)

    def test_cookie_build_and_explicit_off_flag_medium(self):
        cases = [
            'let _c = Cookie::build("session", &token).path("/").finish();\n',
            'let _c = Cookie::build("session", &token).http_only(false).secure(true).finish();\n',
            'let _c = Cookie::build("session", &token).http_only(true).secure(false).finish();\n',
            'let _r = Response::builder().header("Set-Cookie", format!("session={}", tok));\n',
        ]
        for src in cases:
            hits = self._scan_rs(src)
            self.assertEqual(len(hits), 1, f"expected 1 COOKIE001 for:\n{src}")
            self.assertEqual(hits[0].severity, "medium")

    def test_hardened_rust_cookies_and_comments_stay_silent(self):
        clean = (
            '// Cookie::build("session", &token).path("/").finish();\n'
            'let _c = Cookie::build("session", &token).http_only(true).secure(true).finish();\n'
            'let _m = Cookie::build("session", &token)\n'
            '    .path("/")\n'
            '    .http_only(true)\n'
            '    .secure(true)\n'
            '    .finish();\n'
            'let _r = Response::builder().header("Set-Cookie", "session=abc; HttpOnly; Secure; SameSite=Lax");\n'
        )
        self.assertEqual(self._scan_rs(clean), [])


class TestRedir001Cs(unittest.TestCase):
    """Issue #595: REDIR001 C# Response.Redirect / Redirect / RedirectPermanent."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "REDIR001"]
        finally:
            os.unlink(path)

    def test_tainted_redirects_flag_medium_with_taint(self):
        cases = [
            'public IActionResult Go(HttpRequest Request) { return Redirect(Request.Query["next"]); }\n',
            'public void Go(HttpRequest Request, HttpResponse Response) { Response.Redirect(Request.Query["next"]); }\n',
            'public IActionResult Go(HttpRequest Request) { return RedirectPermanent(Request.Form["url"]); }\n',
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 REDIR001 for:\n{src}")
            self.assertEqual(hits[0].severity, "medium")
            self.assertTrue(hits[0].taint)

    def test_static_and_local_redirect_stay_silent(self):
        clean = (
            'public IActionResult Safe(HttpRequest Request) {\n'
            '    var next = Request.Query["next"];\n'
            '    LocalRedirect(next);\n'
            '    LocalRedirectPermanent(next);\n'
            '    return Redirect("/home");\n'
            '}\n'
        )
        self.assertEqual(self._scan_cs(clean), [])


class TestCrlf001Cs(unittest.TestCase):
    """Issue #777: CRLF001 C# Response.Headers.Add/Append and indexer writes."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "CRLF001"]
        finally:
            os.unlink(path)

    def test_tainted_header_writes_flag_medium_with_taint(self):
        cases = [
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    var u = Request.Query["name"];\n'
             '    Response.Headers.Add("X-User", u);\n'
             '}\n'),
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    Response.Headers.Add("X-User", Request.Query["name"]);\n'
             '}\n'),
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    var u = Request.Query["name"];\n'
             '    Response.Headers.Append("X-User", u);\n'
             '}\n'),
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    var u = Request.Query["name"];\n'
             '    Response.Headers["X-User"] = u;\n'
             '}\n'),
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    var u = Request.Query["name"];\n'
             '    Response.Headers.Add("X-User", $"Hello {u}");\n'
             '}\n'),
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    var u = Request.Query["name"];\n'
             '    Response.Headers.Add("X-User", "Hello " + u);\n'
             '}\n'),
            ('public void Go(HttpRequest Request, HttpResponse Response) {\n'
             '    var u = Request.Query["name"];\n'
             '    HttpContext.Response.Headers.Add("X-User", u);\n'
             '}\n'),
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 CRLF001 for:\n{src}")
            self.assertEqual(hits[0].severity, "medium")
            self.assertTrue(hits[0].taint)

    def test_literal_and_commented_header_writes_stay_silent(self):
        clean = (
            'public void Safe(HttpResponse Response) {\n'
            '    Response.Headers.Add("X-Static", "fixed-value");\n'
            '    Response.Headers["X-Static"] = "fixed-value";\n'
            '    Response.Headers.Append("X-Static", "fixed-value");\n'
            '    // Response.Headers.Add("X-User", userInput);\n'
            '}\n'
        )
        self.assertEqual(self._scan_cs(clean), [])


class TestNosqlRust(unittest.TestCase):
    """Issue #596: NOSQL001 Rust mongodb driver queries."""

    def _scan_rs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".rs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "NOSQL001"]
        finally:
            os.unlink(path)

    def test_tainted_doc_filter_flags_high_with_taint(self):
        src = (
            "use mongodb::{bson::doc, Collection};\n"
            "async fn q(col: &Collection<Document>) {\n"
            "    let username = std::env::args().nth(1).unwrap();\n"
            '    let filter = doc! { "user": username };\n'
            "    let _cur = col.find(filter).await.unwrap();\n"
            "}\n"
        )
        hits = self._scan_rs(src)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "high")
        self.assertTrue(hits[0].taint)

    def test_static_filter_and_non_mongo_stay_silent(self):
        clean = (
            "use mongodb::{bson::doc, Collection};\n"
            "async fn q(col: &Collection<Document>) {\n"
            '    let filter = doc! { "role": "admin" };\n'
            "    let _cur = col.find_one(filter).await.unwrap();\n"
            "}\n"
        )
        self.assertEqual(self._scan_rs(clean), [])
        non_mongo = (
            "fn q(items: &MyMap) {\n"
            "    let k = std::env::args().nth(1).unwrap();\n"
            "    let _v = items.find(k);\n"
            "}\n"
        )
        self.assertEqual(self._scan_rs(non_mongo), [])


class TestIssue726Cmd002NumericCast(unittest.TestCase):
    """int()/float() can only produce a number, so a command assembled
    from them — and from variables holding them — cannot carry a shell
    metacharacter. CMD002 used to flag those because the sink-side taint
    check still saw the source mention (issue #726)."""

    @staticmethod
    def _scan_py(code):
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return findings

    def _cmd002(self, code):
        return [f for f in self._scan_py(code) if f["rule_id"] == "CMD002"]

    def test_issue_repros_stay_silent(self):
        """The three repros from the issue: the inline cast, and the
        assigned int/float reached through a variable."""
        for body in (
            'os.system("ls " + str(int(user)))',
            "n = int(user)\nos.system(n)",
            'n = float(user)\nos.system("sleep " + str(n))',
        ):
            code = "import os, sys\nuser = sys.argv[1]\n" + body + "\n"
            self.assertEqual(self._cmd002(code), [],
                             "numeric cast must stay silent:\n" + code)

    def test_assigned_int_concatenated_stays_silent(self):
        code = ("import os, sys\nuser = sys.argv[1]\n"
                'n = int(user)\nos.system("ls " + n)\n')
        self.assertEqual(self._cmd002(code), [])

    def test_augmented_assignment_after_numeric_cast_still_fires(self):
        """A later augmented assignment leaves the value unknown
        (issue #391): `n = int(user); n += user` is no longer
        numeric-only, so the sink must fire."""
        code = ("import os, sys\nuser = sys.argv[1]\n"
                "n = int(user)\nn += user\nos.system(n)\n")
        hits = self._cmd002(code)
        self.assertEqual(len(hits), 1,
                         "expected one CMD002 for:\n" + code)

    def test_tainted_commands_still_fire(self):
        """The controls from the issue: a raw source, a bare str()
        wrapper, a variable that is not numeric-only, and a numeric
        fragment concatenated to a tainted one."""
        for body in (
            'os.system("ls " + user)',
            'os.system("ls " + str(user))',
            "n = user\nos.system(n)",
            'os.system("ls " + str(user) + str(int(pid)))',
        ):
            code = "import os, sys\nuser = sys.argv[1]\n" + body + "\n"
            hits = self._cmd002(code)
            self.assertEqual(len(hits), 1,
                             "expected one CMD002 for:\n" + code)
            self.assertEqual(hits[0]["severity"], "critical")


class TestJwt002Cs(unittest.TestCase):
    """Issue #472: JWT002 C# TokenValidationParameters with alg none / validation disabled."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "JWT002"]
        finally:
            os.unlink(path)

    def test_weak_validation_parameters_flag_high(self):
        cases = [
            "var tvp = new TokenValidationParameters { ValidateIssuerSigningKey = false };\n",
            "var tvp = new TokenValidationParameters { ValidAlgorithms = new[] { SecurityAlgorithms.None } };\n",
            "var tvp = new TokenValidationParameters { ValidAlgorithms = new[] { \"none\" } };\n",
            "var tvp = new TokenValidationParameters { SignatureValidator = (tok, p) => new JwtSecurityToken(tok) };\n",
            "var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(\"secret\"));\n",
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 JWT002 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_strict_validation_and_comments_stay_silent(self):
        clean = (
            "// ValidateIssuerSigningKey = false;\n"
            "var tvp = new TokenValidationParameters {\n"
            "    ValidateIssuerSigningKey = true,\n"
            "    IssuerSigningKey = strongKey,\n"
            "    ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 }\n"
            "};\n"
        )
        self.assertEqual(self._scan_cs(clean), [])


class TestTimeout001Cs(unittest.TestCase):
    """Issue #593: TIMEOUT001 C# HttpClient created without Timeout."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "TIMEOUT001"]
        finally:
            os.unlink(path)

    def test_httpclient_without_timeout_flags_medium_once(self):
        src = (
            "var client = new HttpClient();\n"
            "var body = await client.GetStringAsync(url);\n"
            "var other = new HttpClient();\n"
        )
        hits = self._scan_cs(src)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")

    def test_httpclient_with_timeout_stays_silent(self):
        clean = (
            "var client = new HttpClient();\n"
            "client.Timeout = TimeSpan.FromSeconds(30);\n"
            "var body = await client.GetStringAsync(url);\n"
        )
        self.assertEqual(self._scan_cs(clean), [])
        init = (
            "var client = new HttpClient() { Timeout = TimeSpan.FromSeconds(30) };\n"
            "var body = await client.GetStringAsync(url);\n"
        )
        self.assertEqual(self._scan_cs(init), [])


class TestXpath001Cs(unittest.TestCase):
    """Issue #568: XPATH001 C# SelectSingleNode / XPathNavigator with user input."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XPATH001"]
        finally:
            os.unlink(path)

    def test_dynamic_xpath_sinks_flag_high_with_taint(self):
        cases = [
            (
                "var name = Request.Query[\"name\"];\n"
                "var doc = new XmlDocument();\n"
                "doc.Load(\"users.xml\");\n"
                "var node = doc.SelectSingleNode(\"//user[name='\" + name + \"']\");\n"
            ),
            (
                "var role = Request.Query[\"role\"];\n"
                "var doc = new XmlDocument();\n"
                "var nodes = doc.SelectNodes($\"//user[role='{role}']\");\n"
            ),
            (
                "var q = Request.Query[\"q\"];\n"
                "var doc = new XmlDocument();\n"
                "XPathNavigator nav = doc.CreateNavigator();\n"
                "var it = nav.Select($@\"//item[@k='{q}']\");\n"
            ),
            (
                "var q = Request.Query[\"q\"];\n"
                "var doc = new XmlDocument();\n"
                "var nav = doc.CreateNavigator();\n"
                "var res = nav.Evaluate(\"count(//item[@k='\" + q + \"'])\");\n"
            ),
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 XPATH001 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")
            self.assertTrue(hits[0].taint)

    def test_static_compiled_and_linq_stay_silent(self):
        static = (
            "var doc = new XmlDocument();\n"
            "var node = doc.SelectSingleNode(\"//user[name='alice']\");\n"
            "var verbatim = doc.SelectNodes(@\"//user[active='true']\");\n"
        )
        linq_and_compiled = (
            "using System.Xml.XPath;\n"
            "var doc = new XmlDocument();\n"
            "var nav = doc.CreateNavigator();\n"
            "var expr = nav.Compile(\"//user[name=$u]\");\n"
            "var selected = users.Select(u => u.Name);\n"
            "// doc.SelectSingleNode(\"//user[name='\" + name + \"']\");\n"
        )
        self.assertEqual(self._scan_cs(static), [])
        self.assertEqual(self._scan_cs(linq_and_compiled), [])


class TestXpath001Rs(unittest.TestCase):
    """Issue #837: XPATH001 Rust sxd-xpath evaluate_xpath / Factory."""

    def _scan_rs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".rs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XPATH001"]
        finally:
            os.unlink(path)

    def test_dynamic_xpath_sinks_flag_high(self):
        cases = [
            # The issue's snippet: a format!-built variable.
            (
                "use sxd_xpath::{evaluate_xpath, Factory};\n"
                "fn q(doc: &sxd_document::dom::Document, user: &str) {\n"
                "    let expr = format!(\"//user[name='{}']\", user);\n"
                "    let v = evaluate_xpath(doc, &expr).unwrap();\n"
                "}\n"
            ),
            # Direct format! in the sink, multi-line call.
            (
                "use sxd_xpath::evaluate_xpath;\n"
                "fn q(doc: &sxd_document::dom::Document, user: &str) {\n"
                "    let v = evaluate_xpath(\n"
                "        doc,\n"
                "        &format!(\"//user[name='{}']\", user)).unwrap();\n"
                "}\n"
            ),
            # Tainted variable straight into the sink.
            (
                "use sxd_xpath::evaluate_xpath;\n"
                "fn q(doc: &sxd_document::dom::Document) {\n"
                "    let user = std::env::args().nth(1).unwrap();\n"
                "    let v = evaluate_xpath(doc, &user).unwrap();\n"
                "}\n"
            ),
            # Factory build over a concatenated expression.
            (
                "use sxd_xpath::Factory;\n"
                "fn q(user: &str) {\n"
                "    let factory = Factory::new();\n"
                "    let e = factory.build(\n"
                "        &(\"//user[name='\".to_string() + user + \"']\"));\n"
                "}\n"
            ),
            # push_str-built expression.
            (
                "use sxd_xpath::evaluate_xpath;\n"
                "fn q(doc: &sxd_document::dom::Document, user: &str) {\n"
                "    let mut e = String::from(\"//user[name='\");\n"
                "    e.push_str(user);\n"
                "    let v = evaluate_xpath(doc, &e).unwrap();\n"
                "}\n"
            ),
        ]
        for src in cases:
            hits = self._scan_rs(src)
            self.assertEqual(len(hits), 1, f"expected 1 XPATH001 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")
        tainted = self._scan_rs(cases[2])
        self.assertTrue(tainted[0].taint)

    def test_fixed_and_guarded_expressions_stay_silent(self):
        cases = [
            # Literal, literal variable, placeholder-free format!.
            (
                "use sxd_xpath::evaluate_xpath;\n"
                "fn q(doc: &sxd_document::dom::Document) {\n"
                "    let v = evaluate_xpath(doc, \"//user\").unwrap();\n"
                "    let e = \"//user[name='alice']\";\n"
                "    let v2 = evaluate_xpath(doc, e).unwrap();\n"
                "    let v3 = evaluate_xpath(\n"
                "        doc, &format!(\"//user[active='true']\")).unwrap();\n"
                "}\n"
            ),
            # Match-allowlisted expression and one reassigned to a
            # constant before the sink.
            (
                "use sxd_xpath::evaluate_xpath;\n"
                "fn q(doc: &sxd_document::dom::Document, user: &str) {\n"
                "    let kind = std::env::args().nth(1).unwrap();\n"
                "    let e = match kind.as_str() {\n"
                "        \"admin\" => \"//admin\", _ => \"//user\" };\n"
                "    let v = evaluate_xpath(doc, e).unwrap();\n"
                "    let mut r = format!(\"//user[name='{}']\", user);\n"
                "    r = \"//user\".to_string();\n"
                "    let v2 = evaluate_xpath(doc, &r).unwrap();\n"
                "}\n"
            ),
            # A sink named only in a comment or a string, and a
            # .build( on an unrelated receiver.
            (
                "use sxd_xpath::evaluate_xpath;\n"
                "fn q(doc: &sxd_document::dom::Document, user: &str) {\n"
                "    // evaluate_xpath(doc, &format!(\"//u[{}]\", user))\n"
                "    let s = \"evaluate_xpath(doc, &expr)\";\n"
                "    let e = builder.build(&format!(\"//u[{}]\", user));\n"
                "    let v = evaluate_xpath(doc, \"//user\").unwrap();\n"
                "}\n"
            ),
            # No sxd-xpath use in the file: the gate keeps it silent.
            (
                "fn q(doc: &Doc, user: &str) {\n"
                "    let v = evaluate_xpath(\n"
                "        doc, &format!(\"//user[name='{}']\", user));\n"
                "}\n"
            ),
        ]
        for src in cases:
            self.assertEqual(self._scan_rs(src), [],
                             f"expected no XPATH001 for:\n{src}")

    def test_rs_fixture_marked_lines_fire_exactly(self):
        """Every XPATH001-marked line in rs_vuln.rs fires XPATH001,
        and no other line in the fixture does."""
        sys.path.insert(0, ROOT)
        import loophalt
        path = os.path.join(ROOT, "tests", "fixtures", "rs_vuln.rs")
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        marked = {n for n, line in enumerate(lines, 1)
                  if "// XPATH001" in line}
        fired = {f.line for f in loophalt.scan_file(path)
                 if f.rule_id == "XPATH001"}
        self.assertEqual(fired, marked,
                         f"XPATH001 fixture lines mismatch: "
                         f"fired {sorted(fired)} vs marked {sorted(marked)}")


class TestLib002Rs(unittest.TestCase):
    """Issue #859: LIB002 Rust libloading::Library::new."""

    def _scan_rs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".rs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "LIB002"]
        finally:
            os.unlink(path)

    def test_user_controlled_library_paths_flag_high(self):
        cases = [
            # The issue's snippet: a caller-supplied path parameter.
            (
                "use libloading::Library;\n"
                "fn load(path: &str) {\n"
                "    let lib = unsafe { Library::new(path).unwrap() };\n"
                "}\n"
            ),
            # Tainted variable straight into the sink.
            (
                "use libloading::Library;\n"
                "fn f() {\n"
                "    let p = std::env::args().nth(1).unwrap();\n"
                "    let l = unsafe { Library::new(&p).unwrap() };\n"
                "}\n"
            ),
            # format!-built and concatenated paths.
            (
                "use libloading::Library;\n"
                "fn f(user: &str) {\n"
                "    let l = unsafe { Library::new(\n"
                "        format!(\"/opt/{}.so\", user)).unwrap() };\n"
                "}\n"
            ),
            (
                "use libloading::Library;\n"
                "fn f(user: &str) {\n"
                "    let mut p = String::from(\"/opt/\");\n"
                "    p.push_str(user);\n"
                "    let l = unsafe { Library::new(&p).unwrap() };\n"
                "}\n"
            ),
            # A user name joined onto a fixed directory can still
            # traverse out of it.
            (
                "use libloading::Library;\n"
                "fn f(name: &str) {\n"
                "    let p = std::path::Path::new(\"/opt/plugins\")"
                ".join(name);\n"
                "    let l = unsafe { Library::new(p).unwrap() };\n"
                "}\n"
            ),
            # Aliased import.
            (
                "use libloading::Library as Lib;\n"
                "fn f(p: &str) {\n"
                "    let l = unsafe { Lib::new(p).unwrap() };\n"
                "}\n"
            ),
        ]
        for src in cases:
            hits = self._scan_rs(src)
            self.assertEqual(len(hits), 1, f"expected 1 LIB002 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")
            self.assertEqual(hits[0].cwe, "CWE-829")
        tainted = self._scan_rs(cases[1])
        self.assertTrue(tainted[0].taint)

    def test_fixed_library_paths_stay_silent(self):
        cases = [
            # Literal, literal variable, fixed-directory join.
            (
                "use libloading::Library;\n"
                "fn f() {\n"
                "    let l = unsafe { Library::new(\"/opt/a.so\")"
                ".unwrap() };\n"
                "    let p = \"/opt/a.so\";\n"
                "    let l2 = unsafe { Library::new(p).unwrap() };\n"
                "    let j = std::path::Path::new(\"/opt/plugins\")"
                ".join(\"a.so\");\n"
                "    let l3 = unsafe { Library::new(j).unwrap() };\n"
                "}\n"
            ),
            # Match-allowlisted name and one reassigned to a
            # constant before the sink.
            (
                "use libloading::Library;\n"
                "fn f(name: &str, user: &str) {\n"
                "    let p = match name {\n"
                "        \"a\" => \"/opt/a.so\", _ => \"/opt/b.so\" };\n"
                "    let l = unsafe { Library::new(p).unwrap() };\n"
                "    let mut r = format!(\"/opt/{}.so\", user);\n"
                "    r = \"/opt/a.so\".to_string();\n"
                "    let l2 = unsafe { Library::new(&r).unwrap() };\n"
                "}\n"
            ),
            # A sink named only in a comment or a string.
            (
                "use libloading::Library;\n"
                "fn f(p: &str) {\n"
                "    // Library::new(p)\n"
                "    let s = \"Library::new(p)\";\n"
                "    let l = unsafe { Library::new(\"/opt/a.so\")"
                ".unwrap() };\n"
                "}\n"
            ),
            # No libloading use in the file: the gate keeps it silent.
            (
                "fn f(p: &str) { let l = Library::new(p); }\n"
            ),
        ]
        for src in cases:
            self.assertEqual(self._scan_rs(src), [],
                             f"expected no LIB002 for:\n{src}")

    def test_rs_fixture_marked_lines_fire_exactly(self):
        """Every LIB002-marked line in rs_vuln.rs fires LIB002,
        and no other line in the fixture does."""
        sys.path.insert(0, ROOT)
        import loophalt
        path = os.path.join(ROOT, "tests", "fixtures", "rs_vuln.rs")
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        marked = {n for n, line in enumerate(lines, 1)
                  if "// LIB002" in line}
        fired = {f.line for f in loophalt.scan_file(path)
                 if f.rule_id == "LIB002"}
        self.assertEqual(fired, marked,
                         f"LIB002 fixture lines mismatch: "
                         f"fired {sorted(fired)} vs marked {sorted(marked)}")


class TestXxe001Cs(unittest.TestCase):
    """Issue #565: XXE001 C# XmlDocument / XmlReader without DTD hardening."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XXE001"]
        finally:
            os.unlink(path)

    def test_unhardened_xml_document_and_dtd_parse_flag_high(self):
        cases = [
            (
                "var doc = new XmlDocument();\n"
                "doc.LoadXml(userXml);\n"
            ),
            (
                "var doc = new XmlDocument();\n"
                "doc.Load(xmlPath);\n"
            ),
            (
                "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };\n"
                "using var reader = XmlReader.Create(path, settings);\n"
            ),
            (
                "var settings = new XmlReaderSettings();\n"
                "settings.DtdProcessing = DtdProcessing.Parse;\n"
                "using var reader = XmlReader.Create(path, settings);\n"
            ),
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 XXE001 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_hardened_and_static_xml_stay_silent(self):
        clean = (
            "var doc = new XmlDocument();\n"
            "doc.XmlResolver = null;\n"
            "doc.LoadXml(userXml);\n"
            "var safe = new XmlDocument();\n"
            "safe.LoadXml(\"<root/>\");\n"
            "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };\n"
            "using var reader = XmlReader.Create(path, settings);\n"
            "using var defReader = XmlReader.Create(path);\n"
            "// doc.LoadXml(userXml);\n"
        )
        self.assertEqual(self._scan_cs(clean), [])
class TestIssue727CacheIntegrity(unittest.TestCase):
    """The --cache file is untrusted input: a cache restored from shared
    storage or committed to a repository can be edited between two runs,
    and replaying the edits verbatim let a cache hide a real finding or
    invent a rule that does not exist (issue #727)."""

    SOURCE = ("import os, sys\n"
              "user = sys.argv[1]\n"
              "os.system(user)\n")

    def _write_source(self, root):
        path = os.path.join(root, "a.py")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(self.SOURCE)

    def _warm(self, root):
        """Cold scan that writes the cache, plus the path to it."""
        cache = os.path.join(root, "cache.json")
        _code, cold = scan_json(root, "--cache", cache)
        self.assertEqual(cold["summary"]["cached"], 0)
        self.assertIn("CMD002", rule_ids(cold["findings"]))
        return cache, cold

    @staticmethod
    def _mutate(cache, mutate):
        with open(cache, encoding="utf-8") as fh:
            stored = json.load(fh)
        for entry in stored["entries"].values():
            mutate(entry)
        with open(cache, "w", encoding="utf-8") as fh:
            json.dump(stored, fh)

    def test_untouched_cache_still_replays(self):
        """The integrity check must not cost a legitimate cache its hit."""
        with tempfile.TemporaryDirectory() as d:
            self._write_source(d)
            cache, cold = self._warm(d)
            _code, warm = scan_json(d, "--cache", cache)
            self.assertEqual(warm["summary"]["cached"], 1,
                             "a cache this scanner wrote must still replay")
            self.assertEqual(warm["findings"], cold["findings"])

    def test_suppressed_finding_is_rescanned(self):
        """Emptying an entry's findings must not hide the finding."""
        with tempfile.TemporaryDirectory() as d:
            self._write_source(d)
            cache, _cold = self._warm(d)
            self._mutate(cache, lambda entry: entry.__setitem__(
                "findings", []))
            _code, data = scan_json(d, "--cache", cache)
            self.assertEqual(data["summary"]["cached"], 0,
                             "an edited entry must be a cache miss")
            self.assertIn("CMD002", rule_ids(data["findings"]),
                          "a tampered cache must not hide the finding")

    def test_injected_rule_is_never_reported(self):
        """Rewriting a cached rule id must not reach the report."""
        with tempfile.TemporaryDirectory() as d:
            self._write_source(d)
            cache, _cold = self._warm(d)

            def inject(entry):
                entry["findings"][0]["rule_id"] = "FAKE001"

            self._mutate(cache, inject)
            _code, data = scan_json(d, "--cache", cache)
            self.assertEqual(data["summary"]["cached"], 0)
            self.assertNotIn("FAKE001", rule_ids(data["findings"]),
                             "a non-existent rule must never be reported")
            self.assertIn("CMD002", rule_ids(data["findings"]))

    def test_injected_rule_with_recomputed_digest_is_rejected(self):
        """Even a cache that signs its forged payload is rejected: an
        unknown rule id is not replayable whatever its digest says."""
        sys.path.insert(0, ROOT)
        import loophalt

        with tempfile.TemporaryDirectory() as d:
            self._write_source(d)
            cache, _cold = self._warm(d)

            def inject(entry):
                entry["findings"][0]["rule_id"] = "FAKE001"
                entry["digest"] = loophalt._cache_entry_digest(
                    entry["findings"])

            self._mutate(cache, inject)
            _code, data = scan_json(d, "--cache", cache)
            self.assertNotIn("FAKE001", rule_ids(data["findings"]))
            self.assertIn("CMD002", rule_ids(data["findings"]))

    def test_unknown_severity_is_rejected(self):
        """A severity outside the catalogue would break report sorting;
        it is validated instead of trusted."""
        sys.path.insert(0, ROOT)
        import loophalt

        with tempfile.TemporaryDirectory() as d:
            self._write_source(d)
            cache, _cold = self._warm(d)

            def downgrade(entry):
                entry["findings"][0]["severity"] = "bogus"
                entry["digest"] = loophalt._cache_entry_digest(
                    entry["findings"])

            self._mutate(cache, downgrade)
            _code, data = scan_json(d, "--cache", cache)
            self.assertEqual([f["severity"] for f in data["findings"]],
                             ["critical"])


class TestIssue723Lib001(unittest.TestCase):
    """ctypes loads a native library and runs its initialisers, so a
    user-controlled path is arbitrary native code execution; a fixed,
    literal path is a normal dependency (issue #723)."""

    @staticmethod
    def _scan_py(code):
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f for f in findings if f["rule_id"] == "LIB001"]

    def test_user_controlled_library_paths_flag_high(self):
        for code in (
            "import ctypes\nfrom flask import request\n"
            "ctypes.CDLL(request.args.get('lib'))\n",
            "import ctypes\npath = input()\n"
            "ctypes.cdll.LoadLibrary(path)\n",
            "import ctypes\nuser = input()\n"
            "ctypes.CDLL(f'/opt/{user}.so')\n",
            "import ctypes\nname = input()\n"
            "ctypes.CDLL('/opt/' + name)\n",
            "from ctypes import CDLL\nCDLL(input())\n",
        ):
            hits = self._scan_py(code)
            self.assertEqual(len(hits), 1,
                             "expected one LIB001 for:\n" + code)
            self.assertEqual(hits[0]["severity"], "high")
            self.assertEqual(hits[0]["cwe"], "CWE-829")

    def test_literal_library_paths_stay_silent(self):
        for code in (
            'import ctypes\nctypes.CDLL("libm.so.6")\n',
            'import ctypes\nctypes.cdll.LoadLibrary("libc.so.6")\n',
            'from ctypes import CDLL\nCDLL("/usr/lib/libssl.so")\n',
            'import ctypes\nctypes.CDLL(ctypes.util.find_library("m"))\n',
        ):
            self.assertEqual(self._scan_py(code), [],
                             "expected no LIB001 for:\n" + code)


class TestIssue722Plg001(unittest.TestCase):
    """plugin.Open() runs a shared object's init() functions immediately,
    so a plugin path that comes from the request is native code
    execution; a fixed, literal path is a normal deployment detail
    (issue #722)."""

    @staticmethod
    def _scan_go(code):
        with tempfile.NamedTemporaryFile(suffix=".go", mode="w",
                                         delete=False) as tmp:
            tmp.write("package main\n\n" + code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f for f in findings if f["rule_id"] == "PLG001"]

    def test_user_controlled_plugin_paths_flag_high(self):
        for code in (
            'func f(r *http.Request) {\n'
            '\tp, _ := plugin.Open(r.URL.Query().Get("mod"))\n'
            '\t_ = p\n}\n',
            'func f() {\n\tname := os.Args[1]\n'
            '\tp, _ := plugin.Open(name)\n\t_ = p\n}\n',
            'func f(r *http.Request) {\n'
            '\tp, _ := plugin.Open("/opt/plugins/" + r.FormValue("mod"))\n'
            '\t_ = p\n}\n',
            'func f(r *http.Request) {\n'
            '\tp, _ := plugin.Open(fmt.Sprintf("/opt/%s.so", '
            'r.FormValue("mod")))\n\t_ = p\n}\n',
        ):
            hits = self._scan_go(code)
            self.assertEqual(len(hits), 1,
                             "expected one PLG001 for:\n" + code)
            self.assertEqual(hits[0]["severity"], "high")
            self.assertEqual(hits[0]["cwe"], "CWE-829")

    def test_literal_plugin_paths_stay_silent(self):
        for code in (
            'func f() {\n'
            '\tp, _ := plugin.Open("/usr/lib/app/plugins/auth.so")\n'
            '\t_ = p\n}\n',
            'func f(path string) {\n'
            '\tp, _ := plugin.Open(path)\n\t_ = p\n}\n',
        ):
            self.assertEqual(self._scan_go(code), [],
                             "expected no PLG001 for:\n" + code)


class TestIssue769Sec001Sec002SuffixedNames(unittest.TestCase):
    """Issue #769: SEC001/SEC002 miss hardcoded secrets whose variable
    name carries a numeric or `_N` suffix (`password2`, `password_2`,
    `api_key2`, `api_key_2`, `access_token1`, `passwd1`, `pwd2`, ...).
    The name patterns now allow only a digit / `_digits` suffix before
    the operator, so a plural list name (`api_keys`) and a different
    identifier (`password_hash`, `passwordHash`) stay silent, and
    placeholder values stay excluded."""

    @staticmethod
    def _scan_source(code, suffix):
        with tempfile.NamedTemporaryFile(suffix=suffix, mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return findings

    @staticmethod
    def _scan_named(name, code):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, name)
            with open(target, "w") as fh:
                fh.write(code)
            _code, findings = scan(target)
        return findings

    @staticmethod
    def _by_rule(findings):
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f["rule_id"], []).append(f["line"])
        return by_rule

    def test_suffixed_names_fire_python(self):
        code = (
            'password = "hunter2secret"\n'           # 1 SEC002
            'password2 = "hunter2secret"\n'          # 2 SEC002
            'password_2 = "hunter2secret"\n'         # 3 SEC002
            'my_password2 = "hunter2secret"\n'       # 4 SEC002
            'db_password = "hunter2secret"\n'        # 5 SEC002
            'passwd1 = "hunter2secret"\n'            # 6 SEC002
            'pwd2 = "hunter2secret"\n'               # 7 SEC002
            'api_key = "AK-live-7h6g5f4d3s2a1q0w9e"\n'   # 8 SEC001
            'api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 9 SEC001
            'api_key_2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n' # 10 SEC001
            'access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 11 SEC001
            'secret_token2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 12 SEC001
        )
        by_rule = self._by_rule(self._scan_source(code, ".py"))
        self.assertEqual(sorted(by_rule.get("SEC002", [])), [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(sorted(by_rule.get("SEC001", [])), [8, 9, 10, 11, 12])

    def test_suffixed_names_fire_javascript(self):
        code = (
            'const password = "hunter2secret";\n'     # 1 SEC002
            'const password2 = "hunter2secret";\n'    # 2 SEC002
            'const password_2 = "hunter2secret";\n'   # 3 SEC002
            'const passwd1 = "hunter2secret";\n'      # 4 SEC002
            'const pwd2 = "hunter2secret";\n'         # 5 SEC002
            'const api_key = "AK-live-7h6g5f4d3s2a1q0w9e";\n'   # 6 SEC001
            'const api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 7 SEC001
            'const api_key_2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n' # 8 SEC001
            'const access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 9 SEC001
            'const secret_token2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 10 SEC001
        )
        by_rule = self._by_rule(self._scan_source(code, ".js"))
        self.assertEqual(sorted(by_rule.get("SEC002", [])), [1, 2, 3, 4, 5])
        self.assertEqual(sorted(by_rule.get("SEC001", [])), [6, 7, 8, 9, 10])

    def test_suffixed_names_fire_go_php_cs_rust(self):
        cases = (
            (".go",
             'package main\n'
             '\n'
             'var password2 = "hunter2secret"\n'        # 3 SEC002
             'var password_2 = "hunter2secret"\n'       # 4 SEC002
             'var passwd1 = "hunter2secret"\n'          # 5 SEC002
             'var api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 6 SEC001
             'var access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 7 SEC001
             'var secret_token2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n',  # 8 SEC001
             [3, 4, 5], [6, 7, 8]),
            (".php",
             '<?php\n'
             '$password2 = "hunter2secret";\n'          # 2 SEC002
             '$password_2 = "hunter2secret";\n'         # 3 SEC002
             '$passwd1 = "hunter2secret";\n'            # 4 SEC002
             '$api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 5 SEC001
             '$api_key_2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n' # 6 SEC001
             '$access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 7 SEC001
             '$secret_token2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n',  # 8 SEC001
             [2, 3, 4], [5, 6, 7, 8]),
            (".cs",
             'var password2 = "hunter2secret";\n'       # 1 SEC002
             'var password_2 = "hunter2secret";\n'      # 2 SEC002
             'string api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 3 SEC001
             'string access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 4 SEC001
             'string secret_token2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n',  # 5 SEC001
             [1, 2], [3, 4, 5]),
            (".rs",
             'fn main() {\n'
             '    let password2 = "hunter2secret";\n'   # 2 SEC002
             '    let password_2: &str = "hunter2secret";\n'  # 3 SEC002
             '    let pwd2 = "hunter2secret";\n'        # 4 SEC002
             '    let api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 5 SEC001
             '    let api_key_2: &str = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 6 SEC001
             '    let access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e";\n'  # 7 SEC001
             '}\n',
             [2, 3, 4], [5, 6, 7]),
        )
        for suffix, code, sec002_lines, sec001_lines in cases:
            with self.subTest(suffix=suffix):
                by_rule = self._by_rule(self._scan_source(code, suffix))
                self.assertEqual(sorted(by_rule.get("SEC002", [])),
                                 sec002_lines, suffix)
                self.assertEqual(sorted(by_rule.get("SEC001", [])),
                                 sec001_lines, suffix)

    def test_suffixed_names_fire_ruby(self):
        code = (
            'password2 = "hunter2secret"\n'                    # 1 SEC002
            'password_2 = "hunter2secret"\n'                   # 2 SEC002
            'config[:password2] = "hunter2-hunter2"\n'         # 3 SEC002
            'smtp = { password_2: "hunter2secret" }\n'         # 4 SEC002
            'api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'        # 5 SEC001
            'api_key_2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'       # 6 SEC001
            'config[:access_token1] = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 7 SEC001
            'opts = { :secret_token2 => "AK-live-7h6g5f4d3s2a1q0w9e" }\n'  # 8 SEC001
        )
        by_rule = self._by_rule(self._scan_source(code, ".rb"))
        self.assertEqual(sorted(by_rule.get("SEC002", [])), [1, 2, 3, 4])
        self.assertEqual(sorted(by_rule.get("SEC001", [])), [5, 6, 7, 8])

    def test_suffixed_names_fire_iac(self):
        cases = (
            ("x.tf",
             'password2 = "hunter2secret"\n'          # 1 SEC002
             'password_2 = "hunter2secret"\n'         # 2 SEC002
             'api_key2 = "AK-live-7h6g5f4d3s2a1q0w9e"\n'  # 3 SEC001
             'access_token1 = "AK-live-7h6g5f4d3s2a1q0w9e"\n',  # 4 SEC001
             [1, 2], [3, 4]),
            ("x.yaml",
             'password2: hunter2secret\n'             # 1 SEC002
             'password_2: hunter2secret\n'            # 2 SEC002
             'api_key_2: AK-live-7h6g5f4d3s2a1q0w9e\n'  # 3 SEC001
             'access_token1: AK-live-7h6g5f4d3s2a1q0w9e\n',  # 4 SEC001
             [1, 2], [3, 4]),
            ("Dockerfile",
             'FROM alpine\n'
             'ENV PASSWORD2=hunter2secret\n'          # 2 SEC002
             'ENV PASSWORD_2=hunter2secret\n'         # 3 SEC002
             'ENV API_KEY_2=AK-live-7h6g5f4d3s2a1q0w9e\n'  # 4 SEC001
             'ENV ACCESS_TOKEN1=AK-live-7h6g5f4d3s2a1q0w9e\n',  # 5 SEC001
             [2, 3], [4, 5]),
        )
        for name, code, sec002_lines, sec001_lines in cases:
            with self.subTest(case=name):
                by_rule = self._by_rule(self._scan_named(name, code))
                self.assertEqual(sorted(by_rule.get("SEC002", [])),
                                 sec002_lines, name)
                self.assertEqual(sorted(by_rule.get("SEC001", [])),
                                 sec001_lines, name)

    def test_plural_and_hash_names_stay_silent(self):
        cases = (
            (".py",
             'api_keys = ["AK-live-7h6g5f4d3s2a1q0w9e"]\n'
             'password_hash = "hunter2secret"\n'
             'passwordHash = "hunter2secret"\n'
             'passwords = "hunter2secret"\n'),
            (".js",
             'const api_keys = ["AK-live-7h6g5f4d3s2a1q0w9e"];\n'
             'const password_hash = "hunter2secret";\n'
             'const passwordHash = "hunter2secret";\n'),
            (".php",
             '<?php\n'
             '$api_keys = ["AK-live-7h6g5f4d3s2a1q0w9e"];\n'
             '$password_hash = "hunter2secret";\n'),
            (".rb",
             'password_hash = "hunter2secret"\n'
             'api_keys = ["AK-live-7h6g5f4d3s2a1q0w9e"]\n'
             'passwordHash = "hunter2secret"\n'),
        )
        for suffix, code in cases:
            with self.subTest(suffix=suffix):
                by_rule = self._by_rule(self._scan_source(code, suffix))
                self.assertEqual(by_rule.get("SEC001", []), [], suffix)
                self.assertEqual(by_rule.get("SEC002", []), [], suffix)

    def test_placeholder_values_stay_excluded(self):
        code = (
            'password2 = "example"\n'
            'api_key2 = "test-key-123456"\n'
        )
        by_rule = self._by_rule(self._scan_source(code, ".py"))
        self.assertEqual(by_rule.get("SEC001", []), [])
        self.assertEqual(by_rule.get("SEC002", []), [])

class TestCmp001Cs(unittest.TestCase):
    """Issue #693: CMP001 C# — == / .Equals() on secrets, constant-time
    compare (CryptographicOperations.FixedTimeEquals) stays silent."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "CMP001"]
        finally:
            os.unlink(path)

    def test_secret_equality_forms_fire_medium(self):
        src = (
            "if (providedToken == storedToken) { return true; }\n"  # 1
            "if (apiKey.Equals(storedKey)) { return true; }\n"  # 2
            "if (string.Equals(providedToken, storedToken)) { return true; }\n"  # 3
            "if (String.Equals(apiKey, storedKey, StringComparison.Ordinal)) { return true; }\n"  # 4
            "if (name == storedToken) { return true; }\n"  # 5 secret on right
            "if (storedSecret == userInput) { return true; }\n"  # 6 secret on left
        )
        hits = self._scan_cs(src)
        self.assertEqual([f.line for f in hits], [1, 2, 3, 4, 5, 6])
        for f in hits:
            self.assertEqual(f.severity, "medium")
            self.assertIn("FixedTimeEquals", f.fix)

    def test_literal_and_constant_time_comparisons_stay_silent(self):
        clean = (
            "if (providedToken == null) { return false; }\n"
            "if (providedToken == \"\") { return false; }\n"
            "if (name == \"admin\") { return false; }\n"
            "if (apiKey.Equals(\"\")) { return false; }\n"
            "if (string.Equals(providedToken, \"\")) { return false; }\n"
            "if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(providedToken), Encoding.UTF8.GetBytes(storedToken))) { return true; }\n"
            "if (name.Equals(otherName)) { return true; }\n"
        )
        self.assertEqual(self._scan_cs(clean), [])


class TestIssues724725ConcatSinks(unittest.TestCase):
    """Trailing literals must not hide taint or break shell-quote proofs."""

    def test_vulnerable_python_concatenations(self):
        _code, findings = scan(os.path.join(FIX, "py_concat_vuln.py"))
        expected = {"CMD002": {4, 5, 6, 7},
                    "PATH001": {8, 9, 10, 14},
                    "SSRF001": {11, 12, 13, 15}}
        for rule, lines in expected.items():
            with self.subTest(rule=rule):
                hits = [f for f in findings if f["rule_id"] == rule]
                self.assertEqual({f["line"] for f in hits}, lines)
                self.assertTrue(all(f.get("taint_flow") for f in hits
                                    if f["line"] not in {14, 15}))
        partial = next(f for f in findings
                       if f["rule_id"] == "CMD002" and f["line"] == 7)
        self.assertEqual(partial["taint_flow"], "sys.argv[1] -> system")

    def test_vulnerable_php_concatenations(self):
        _code, findings = scan(os.path.join(FIX, "php_concat_vuln.php"))
        hits = [f for f in findings if f["rule_id"] == "CMD004"]
        self.assertEqual({f["line"] for f in hits}, {4, 5, 6, 7})
        partial = next(f for f in hits if f["line"] == 7)
        self.assertIn("$user -> system()", partial["taint_flow"])

    def test_literal_and_fully_quoted_commands_stay_silent(self):
        for name in ("py_concat_clean.py", "php_concat_clean.php"):
            with self.subTest(name=name):
                _code, findings = scan(os.path.join(FIX, name))
                self.assertFalse([f for f in findings if f["rule_id"] in
                                  {"CMD002", "CMD004", "PATH001", "SSRF001"}])

    def test_overwrite_and_other_scope_do_not_sanitize(self):
        cases = [
            ("overwrite.py", "import os, sys, shlex\n"
             "user = sys.argv[1]\nsafe = shlex.quote(user)\n"
             "safe = user\nos.system('ls ' + safe)\n", "CMD002"),
            ("scope.py", "import os, sys, shlex\n"
             "def first():\n    safe = shlex.quote(sys.argv[1])\n"
             "def second(safe):\n    os.system('ls ' + safe)\n", "CMD002"),
            ("scope.php", "<?php\nfunction first() {\n"
             "    $safe = escapeshellarg($_GET['q']);\n}\n"
             "function second($safe) {\n    system('ls ' . $safe);\n}\n",
             "CMD004"),
            ("walrus.py", "import os, sys, shlex\n"
             "safe = shlex.quote(sys.argv[1])\n"
             'f"{(safe := sys.argv[2])}"\n'
             "os.system('ls ' + safe)\n", "CMD002"),
            ("overwrite.php", "<?php\n$user = $_GET['q'];\n"
             "$safe = escapeshellarg($user);\n$safe = $user;\n"
             "system('ls ' . $safe);\n", "CMD004"),
            ("interpolated.php", '<?php\n$user = $_GET["q"];\n'
             '$safe = "$user";\nsystem("ls " . $safe);\n', "CMD004"),
            ("conditional.php", "<?php\n$safe = $_GET['raw'];\n"
             "if ($ready)\n// still conditional\n"
             "    $safe = escapeshellarg($_GET['q']);\n"
             "system('ls ' . $safe);\n", "CMD004"),
            ("inline_comment.php", "<?php\n$safe = $_GET['raw'];\n"
             "if ($ready) // not a statement;\n"
             "    $safe = escapeshellarg($_GET['q']);\n"
             "system('ls ' . $safe);\n", "CMD004"),
            ("same_line.py", "import os, sys, shlex\n"
             "user = sys.argv[1]\nsafe = shlex.quote(user)\n"
             "safe = user; os.system('ls ' + safe)\n", "CMD002"),
            ("lambda.py", "import os, sys, shlex\n"
             "safe = shlex.quote(sys.argv[1])\n"
             "fn = lambda safe: os.system('ls ' + safe)\n", "CMD002"),
            ("same_line.php", "<?php\n$user = $_GET['q'];\n"
             "$safe = escapeshellarg($user);\n"
             "$safe = $user; system('ls ' . $safe);\n", "CMD004"),
            ("multiline.php", "<?php\n$user = $_GET['q'];\n"
             "$raw = $_GET['raw'];\n$safe = escapeshellarg(\n"
             "    $user\n) . $raw;\nsystem('ls ' . $safe);\n", "CMD004"),
            ("rhs_quote.py", "import os, sys, shlex\n"
             "user = sys.argv[1]\n"
             'safe = "\'" + shlex.quote(user) + "\'"\n'
             "os.system('ls ' + safe)\n", "CMD002"),
            ("rhs_quote.php", '<?php\n$user = $_GET["q"];\n'
             '$safe = "\'" . escapeshellarg($user) . "\'";\n'
             "system('ls ' . $safe);\n", "CMD004"),
            ("nested_quote.py", "import os, sys, shlex\n"
             "safe = shlex.quote(sys.argv[1])\n"
             'os.system("ls \'" + safe + "\'")\n', "CMD002"),
        ]
        for name, body, rule in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, name)
                with open(path, "w") as fh:
                    fh.write(body)
                _code, findings = scan(path)
                self.assertIn(rule, rule_ids(findings))


class TestXss005Python(unittest.TestCase):
    """Issue #849: XSS005 Python Markup() marking user input as safe HTML."""

    def _scan_py(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XSS005"]
        finally:
            os.unlink(path)

    def test_dynamic_markup_fires_high(self):
        cases = [
            "from markupsafe import Markup\n"
            "def r(u):\n    return Markup('<b>{}</b>').format(u)\n",
            "from markupsafe import Markup\n"
            "def r(request):\n"
            "    return Markup('<h1>' + request.args.get('n') + '</h1>')\n",
            "import markupsafe\n"
            "def r(u):\n    return markupsafe.Markup(u)\n",
            "from markupsafe import Markup\n"
            "def r(u):\n    return Markup(f'<p>{u}</p>')\n",
        ]
        for src in cases:
            hits = self._scan_py(src)
            self.assertEqual(len(hits), 1,
                             f"expected 1 XSS005 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_literal_and_escaped_stay_silent(self):
        clean = (
            "from markupsafe import Markup, escape\n"
            "def a():\n    return Markup('<b>static</b>')\n"
            "def b(u):\n    return Markup(escape(u))\n"
            "def c(u):\n"
            "    return Markup('<b>{}</b>').format(escape(u))\n"
            "def d():\n    return Markup('<b>{}</b>').format('static')\n"
        )
        self.assertEqual(self._scan_py(clean), [])

    def test_commented_sink_stays_silent(self):
        src = ("from markupsafe import Markup\n"
               "def r(u):\n    # Markup(u)\n    return 'ok'\n")
        self.assertEqual(self._scan_py(src), [])



class TestPerm001Cs(unittest.TestCase):
    """Issue #839: PERM001 C# FileSystemAccessRule Everyone ACL grants."""

    def _scan_cs(self, src):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=".cs", mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "PERM001"]
        finally:
            os.unlink(path)

    def test_everyone_broad_allow_flagged(self):
        cases = [
            'var r = new FileSystemAccessRule("Everyone", '
            'FileSystemRights.FullControl, AccessControlType.Allow);\n',
            'var r = new FileSystemAccessRule("BUILTIN\\\\Users", '
            'FileSystemRights.Modify, AccessControlType.Allow);\n',
            'var r = new FileSystemAccessRule('
            'new SecurityIdentifier(WellKnownSidType.WorldSid, null), '
            'FileSystemRights.Write, AccessControlType.Allow);\n',
            'var r = new FileSystemAccessRule(\n'
            '    "Everyone", FileSystemRights.FullControl,\n'
            '    InheritanceFlags.None, PropagationFlags.None,\n'
            '    AccessControlType.Allow);\n',
        ]
        for src in cases:
            hits = self._scan_cs(src)
            self.assertEqual(len(hits), 1, f"expected 1 PERM001 for:\n{src}")
            self.assertEqual(hits[0].severity, "medium")

    def test_named_readonly_deny_comment_string_silent(self):
        clean = (
            'var a = new FileSystemAccessRule("CONTOSO\\\\svc-app", '
            'FileSystemRights.FullControl, AccessControlType.Allow);\n'
            'var b = new FileSystemAccessRule("Everyone", '
            'FileSystemRights.Read, AccessControlType.Allow);\n'
            'var c = new FileSystemAccessRule("Everyone", '
            'FileSystemRights.FullControl, AccessControlType.Deny);\n'
            '// var d = new FileSystemAccessRule("Everyone", '
            'FileSystemRights.FullControl, AccessControlType.Allow);\n'
            'var e = "new FileSystemAccessRule(\\"Everyone\\", '
            'FileSystemRights.FullControl, AccessControlType.Allow)";\n'
        )
        self.assertEqual(self._scan_cs(clean), [])


class TestIssue720Ses001(unittest.TestCase):
    """SES001: PHP session fixation via session_id() with user input."""

    @staticmethod
    def _scan_php(code):
        with tempfile.NamedTemporaryFile(suffix=".php", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return findings

    def _ses001(self, code):
        return [f for f in self._scan_php(code) if f["rule_id"] == "SES001"]

    def test_tainted_session_id_calls_fire(self):
        # Issue #720: a direct superglobal, a tainted variable, a
        # concatenated superglobal, and a multi-line call must fire.
        code = (
            '<?php\n'
            "session_id($_GET['PHPSESSID']);\n"
            "session_start();\n"
            "$sid = $_REQUEST['sid'];\n"
            "session_id($sid);\n"
            "session_id('sess-' . $_COOKIE['id']);\n"
            "session_id(\n"
            "    $_POST['sid']\n"
            ");\n"
        )
        hits = self._ses001(code)
        self.assertEqual({f["line"] for f in hits}, {2, 5, 6, 7},
                         "tainted session_id() calls should fire")
        self.assertEqual({f["severity"] for f in hits}, {"medium"})

    def test_safe_forms_stay_silent(self):
        # Issue #720: a literal argument, the bare getter call,
        # session_regenerate_id (the fix, not the hole), a reassignment
        # to trusted data, a source assigned after the call, method /
        # static / variable-function calls, and sinks named only in a
        # comment or a string must stay silent.
        code = (
            '<?php\n'
            "session_id('fixed-server-side-id');\n"
            "$current = session_id();\n"
            "session_regenerate_id(true);\n"
            "$sid = $_GET['x'];\n"
            "$sid = 'fixed';\n"
            "session_id($sid);\n"
            "session_id($later);\n"
            "$later = $_GET['x'];\n"
            "$obj->session_id($_GET['x']);\n"
            "Foo::session_id($_GET['x']);\n"
            "$session_id($_GET['x']);\n"
            "// session_id($_GET['x']);\n"
            '$note = "session_id($_GET[\'x\'])";\n'
        )
        self.assertEqual(self._ses001(code), [],
                         "safe session_id() forms should stay silent")


class TestIssue927Ses001Python(unittest.TestCase):
    """SES001: a Django login that never rotates the session key."""

    @staticmethod
    def _scan_py(code):
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f for f in findings if f["rule_id"] == "SES001"]

    def test_manual_login_without_rotation_fires(self):
        # Issue #927: authenticate() then a manual identity write, with
        # no cycle_key()/flush()/auth.login() in the same function.
        code = (
            "def login_view(request):\n"
            "    user = authenticate(request, username=request.POST['u'],\n"
            "                        password=request.POST['p'])\n"
            "    request.session['user_id'] = user.id\n"
            "    return user\n"
        )
        hits = self._scan_py(code)
        self.assertEqual({f["line"] for f in hits}, {4},
                         "a manual session identity write should fire")
        self.assertEqual({f["severity"] for f in hits}, {"medium"})

    def test_safe_login_forms_stay_silent(self):
        # Issue #927: auth.login() rotates the key, a cycle_key() before
        # or after the write does too, a commented-out write is inert,
        # an ordinary session write outside any authenticate() function
        # is not a login, and authenticate() at module level is not a
        # login view.
        code = (
            "def via_auth_login(request):\n"
            "    user = authenticate(request, username=request.POST['u'],\n"
            "                        password=request.POST['p'])\n"
            "    auth.login(request, user)\n"
            "    return user\n"
            "\n"
            "\n"
            "def rotated_first(request):\n"
            "    user = authenticate(request, username=request.POST['u'],\n"
            "                        password=request.POST['p'])\n"
            "    request.session.cycle_key()\n"
            "    request.session['user_id'] = user.id\n"
            "    return user\n"
            "\n"
            "\n"
            "def commented_write(request):\n"
            "    user = authenticate(request, username=request.POST['u'],\n"
            "                        password=request.POST['p'])\n"
            "    # request.session['user_id'] = user.id\n"
            "    return user\n"
            "\n"
            "\n"
            "def ordinary_session_write(request):\n"
            "    request.session['theme'] = 'dark'\n"
            "    return request\n"
            "\n"
            "\n"
            "authenticate(request, username='u', password='p')\n"
        )
        self.assertEqual(self._scan_py(code), [],
                         "safe Django login forms should stay silent")

class TestXss005Ruby(unittest.TestCase):
    """Issue #847: XSS005 Ruby raw() / html_safe marking user input
    as safe HTML."""

    def _scan_rb(self, src, suffix=".rb"):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=suffix, mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XSS005"]
        finally:
            os.unlink(path)

    def test_dynamic_raw_and_html_safe_fire_high(self):
        cases = [
            "x = params[:bio]\nraw(x)\n",
            "raw(params[:name])\n",
            "x = params[:bio]\nraw x\n",
            "x = params[:q]\ny = x.html_safe\n",
            "params[:comment].html_safe\n",
            'y = "<p>#{params[:q]}</p>".html_safe\n',
            "def show\n"
            "  @name = params[:name]\n"
            '  render inline: "<h1><%= raw(@name) %></h1>"\n'
            "end\n",
        ]
        for src in cases:
            hits = self._scan_rb(src)
            self.assertEqual(len(hits), 1,
                             f"expected 1 XSS005 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_literal_escaped_and_sanitized_stay_silent(self):
        clean = (
            'raw("<b>hi</b>")\n'
            '"<b>hi</b>".html_safe\n'
            'raw("a" + "b")\n'
            "raw(escape(params[:name]))\n"
            "escape(params[:name]).html_safe\n"
            "raw(sanitize(params[:bio]))\n"
            "sanitize(params[:bio]).html_safe\n"
            "# raw(params[:x])\n"
            'example = "raw(params[:x])"\n'
        )
        self.assertEqual(self._scan_rb(clean), [])

    def test_erb_dynamic_fires_and_clean_stays_silent(self):
        vuln = ("<%= raw(params[:name]) %>\n"
                "<%= params[:name].html_safe %>\n")
        self.assertEqual(len(self._scan_rb(vuln, ".erb")), 2)
        clean = ('<%= raw("<b>hi</b>") %>\n'
                 '<%= raw(sanitize(params[:bio])) %>\n'
                 "<%= params[:name] %>\n")
        self.assertEqual(self._scan_rb(clean, ".erb"), [])

    def test_ruby_fixture_lines(self):
        """Every XSS005-marked line in ruby_vuln.rb fires XSS005, and
        no other line in the fixture does."""
        _code, findings = scan(os.path.join(FIX, "ruby_vuln.rb"))
        hit_lines = {f["line"] for f in findings
                     if f["rule_id"] == "XSS005"}
        with open(os.path.join(FIX, "ruby_vuln.rb"),
                  encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "# XSS005" in line
        }
        self.assertEqual(
            hit_lines, expected_lines,
            "ruby_vuln.rb: XSS005 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hit_lines)}, "
            f"extra {sorted(hit_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "XSS005"}, {"high"})

class TestXss005CSharp(unittest.TestCase):
    """Issue #848: XSS005 C# Html.Raw() rendering dynamic values
    without HTML encoding, in .cs and in Razor (.cshtml) views."""

    def _scan(self, src, suffix=".cs"):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=suffix, mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XSS005"]
        finally:
            os.unlink(path)

    def test_dynamic_html_raw_fires_high(self):
        cases = [
            ("public class T {\n"
             "    public void M(string name) {\n"
             "        var h = Html.Raw(name);\n"
             "    }\n}\n", ".cs"),
            ("@model string Name\n"
             "<h1>@Html.Raw(Model.Name)</h1>\n", ".cshtml"),
            ("public class T {\n"
             "    public void M(HttpRequest Request) {\n"
             "        var h = Html.Raw(Request.Query[\"bio\"]);\n"
             "    }\n}\n", ".cs"),
            ("public class T {\n"
             "    public void M(string name) {\n"
             "        var h = Html.Raw($\"Hello {name}\");\n"
             "    }\n}\n", ".cs"),
            ("public class T {\n"
             "    public void M(string name) {\n"
             "        var h = Html.Raw(\"Hello \" + name);\n"
             "    }\n}\n", ".cs"),
        ]
        for src, suffix in cases:
            hits = self._scan(src, suffix)
            self.assertEqual(len(hits), 1,
                             f"expected 1 XSS005 for ({suffix}):\n{src}")
            self.assertEqual(hits[0].severity, "high")

    def test_literal_and_encoded_stay_silent(self):
        clean_cs = (
            "using System.Web;\n"
            "public class T {\n"
            "    public void M(string name) {\n"
            "        var a = Html.Raw(\"<b>static</b>\");\n"
            "        var b = Html.Raw(HttpUtility.HtmlEncode(name));\n"
            "        var c = Html.Raw(HtmlEncoder.Default.Encode(name));\n"
            "    }\n}\n"
        )
        self.assertEqual(self._scan(clean_cs, ".cs"), [])
        clean_cshtml = (
            "@model string Name\n"
            "<h1>@Html.Raw(\"static\")</h1>\n"
            "<h1>@Html.Raw(HtmlEncoder.Default.Encode(Model.Name))</h1>\n"
            "<h1>@Model.Name</h1>\n"
        )
        self.assertEqual(self._scan(clean_cshtml, ".cshtml"), [])

    def test_commented_sink_stays_silent(self):
        src = ("public class T {\n"
               "    public void M(string name) {\n"
               "        // Html.Raw(name);\n"
               "        var ok = 1;\n"
               "    }\n}\n")
        self.assertEqual(self._scan(src, ".cs"), [])



class TestIssue913Xss005PhpBlade(unittest.TestCase):
    """Issue #913: XSS005 PHP / Laravel Blade unescaped output."""

    def _scan_php(self, src, suffix=".blade.php"):
        sys.path.insert(0, ROOT)
        import loophalt
        with tempfile.NamedTemporaryFile(
                suffix=suffix, mode="w", delete=False) as tmp:
            tmp.write(src)
            path = tmp.name
        try:
            return [f for f in loophalt.scan_file(path)
                    if f.rule_id == "XSS005"]
        finally:
            os.unlink(path)

    def test_direct_request_sources_fire_high(self):
        cases = [
            "<div>{!! $request->input('name') !!}</div>\n",
            "<div>{!! $request->name !!}</div>\n",
            "<div>{!! $request->query('page') !!}</div>\n",
            "<div>{!! $request->get('q') !!}</div>\n",
            "<div>{!! $_GET['q'] !!}</div>\n",
            "<div>{!! $_POST['q'] !!}</div>\n",
            "<div>{!! $_SERVER['REQUEST_URI'] !!}</div>\n",
            "<div>{!! request('q') !!}</div>\n",
            "<div>{!! request()->input('q') !!}</div>\n",
            "<div>{!! Request::input('q') !!}</div>\n",
            "<div>{!! Input::get('q') !!}</div>\n",
            "<div>{!! Route::input('user') !!}</div>\n",
            "<div>{!! strip_tags($request->input('bio')) !!}</div>\n",
        ]
        for src in cases:
            hits = self._scan_php(src)
            self.assertEqual(len(hits), 1,
                             f"expected 1 XSS005 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")
            self.assertEqual(hits[0].line, 1)

    def test_tainted_variable_and_interpolation_fire(self):
        cases = [
            "<?php $n = $_GET['n']; ?>\n<div>{!! $n !!}</div>\n",
            "<?php $n = $_POST['n']; ?>\n<div>{!! $n !!}</div>\n",
            '<?php $n = $_GET[\'n\']; ?>\n'
            '<div>{!! "<p>$n</p>" !!}</div>\n',
            '<?php $n = $_GET[\'n\']; ?>\n'
            '<div>{!! "<p>{$n}</p>" !!}</div>\n',
            "<div>{!!\n    $request->input('name')\n!!}</div>\n",
        ]
        for src in cases:
            hits = self._scan_php(src)
            self.assertEqual(len(hits), 1,
                             f"expected 1 XSS005 for:\n{src}")
            self.assertEqual(hits[0].severity, "high")
        self.assertEqual(self._scan_php(cases[-1])[0].line, 1,
                         "a multi-line directive is reported where it opens")

    def test_escaped_literal_and_comment_forms_stay_silent(self):
        clean = (
            "<div>{{ $name }}</div>\n"
            "<div>{{ $request->input('name') }}</div>\n"
            "<div>{!! '<b>static</b>' !!}</div>\n"
            '<div>{!! "<b>x</b>" !!}</div>\n'
            "<div>{!! 'a' . 'b' !!}</div>\n"
            "<div>{!! e($request->input('n')) !!}</div>\n"
            "<div>{!! htmlspecialchars($_GET['n'], ENT_QUOTES) !!}</div>\n"
            "<div>{!! htmlentities($request->input('n')) !!}</div>\n"
            "{{-- {!! $request->input('x') !!} --}}\n"
            "{{--\n{!! $_GET['x'] !!}\n--}}\n"
            "<div>@{!! $request->input('x') !!}</div>\n"
            "<div>{!! $trustedHtml !!}</div>\n"
            "<?php // {!! $request->input('x') !!} ?>\n"
            "<?php /* {!! $_GET['x'] !!} */ ?>\n"
            '<?php $note = "{!! $request->input(\'x\') !!}"; ?>\n'
        )
        self.assertEqual(self._scan_php(clean), [],
                         "escaped/literal/comment Blade forms stay silent")

    def test_php_suffix_also_scans(self):
        hits = self._scan_php(
            "<div>{!! $request->input('name') !!}</div>\n", ".php")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "high")

    def test_php_fixture_lines(self):
        """Every XSS005-marked {!! line in the PHP fixtures fires
        XSS005, and no other line in them does."""
        for name in ("php_vuln.php", "php_vuln.phtml"):
            _code, findings = scan(os.path.join(FIX, name))
            hit_lines = {f["line"] for f in findings
                         if f["rule_id"] == "XSS005"}
            with open(os.path.join(FIX, name), encoding="utf-8") as fh:
                lines = fh.readlines()
            expected_lines = {
                i for i, line in enumerate(lines, 1)
                if "{!!" in line and "XSS005" in line
            }
            self.assertEqual(
                hit_lines, expected_lines,
                f"{name}: XSS005 fixture lines mismatch: "
                f"missing {sorted(expected_lines - hit_lines)}, "
                f"extra {sorted(hit_lines - expected_lines)}")
            self.assertEqual(
                {f["severity"] for f in findings
                 if f["rule_id"] == "XSS005"}, {"high"})

    def test_blade_fixture_lines(self):
        """Every XSS005-marked {!! line in blade_vuln.blade.php fires
        XSS005, and no other line in it does."""
        name = "blade_vuln.blade.php"
        _code, findings = scan(os.path.join(FIX, name))
        hit_lines = {f["line"] for f in findings
                     if f["rule_id"] == "XSS005"}
        with open(os.path.join(FIX, name), encoding="utf-8") as fh:
            lines = fh.readlines()
        expected_lines = {
            i for i, line in enumerate(lines, 1)
            if "{!!" in line and "XSS005" in line
        }
        self.assertEqual(
            hit_lines, expected_lines,
            f"{name}: XSS005 fixture lines mismatch: "
            f"missing {sorted(expected_lines - hit_lines)}, "
            f"extra {sorted(hit_lines - expected_lines)}")
        self.assertEqual(
            {f["severity"] for f in findings
             if f["rule_id"] == "XSS005"}, {"high"})



class TestKubernetesSeccomp(unittest.TestCase):
    def test_block_settings(self):
        cases = [('securityContext:\n  seccompProfile:\n    type: Unconfined\n', 1),
         ("seccompProfile:\n  type: 'Unconfined' # unsafe\n", 1),
         ('seccompProfile:\n  type: RuntimeDefault\n', 0),
         ('seccompProfile:\n  type: Localhost\n', 0),
         ('# seccompProfile:\n#   type: Unconfined\n', 0),
         ('note: "seccompProfile: type: Unconfined"\n', 0),
         ('note: |\n  seccompProfile:\n    type: Unconfined\n', 0),
         ('seccompProfile:\n  type: RuntimeDefault\nother:\n  type: Unconfined\n', 0),
         ('note: "example\n  seccompProfile:\n    type: Unconfined\nend"\n', 0),
         ('notes:\n  - |\n    seccompProfile:\n      type: Unconfined\n', 0),
         ('notes:\n  - "example\n    seccompProfile:\n      type: Unconfined\n    end"\n', 0),
         ('metadata:\n'
          '  annotations:\n'
          '    example: "a # comment"\n'
          'spec:\n'
          '  securityContext:\n'
          '    seccompProfile:\n'
          '      type: Unconfined\n',
          1),
         ("note: user's example\nseccompProfile:\n  type: Unconfined\n", 1)]
        for source, expected in cases:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                path = os.path.join(directory, "pod.yaml")
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write(source)
                _, findings = scan(path)
                hits = [f for f in findings if f["rule_id"] == "KUB007"]
                self.assertEqual(len(hits), expected)




class TestIssue705Ssti001CSharp(unittest.TestCase):
    """SSTI001 must catch C# RazorLight / Scriban / RazorEngine renders
    of a user-controlled template string, and stay silent on fixed
    templates (issue #705)."""

    def _ssti_lines(self, code):
        with tempfile.NamedTemporaryFile(suffix=".cs", mode="w",
                                         delete=False) as tmp:
            tmp.write(code)
            path = tmp.name
        try:
            _code, findings = scan(path)
        finally:
            os.unlink(path)
        return [f["line"] for f in findings if f["rule_id"] == "SSTI001"]

    def test_csharp_dynamic_template_positive_cases(self):
        cases = [
            ('await engine.CompileRenderStringAsync("key", Request.Query["tpl"], null);\n', [1]),
            ('await engine.CompileRenderStringAsync("key", "Hi " + Request.Query["tpl"], null);\n', [1]),
            ('await engine.CompileRenderStringAsync("key", $"Hi {Request.Query["tpl"]}", null);\n', [1]),
            ('await engine.CompileRenderAsync(Request.Query["tpl"], null);\n', [1]),
            ('var html = Template.Parse(Request.Query["tpl"]).Render(model);\n', [1]),
            ('var html = Template.Parse("Hello " + Request.Query["tpl"]).Render(model);\n', [1]),
            ('var html = Engine.Razor.RunCompile(Request.Query["tpl"], "key", null, null);\n', [1]),
            ('var html = Engine.Razor.Parse(Request.Query["tpl"], model);\n', [1]),
            ('var t = Request.Query["tpl"];\n'
             'await engine.CompileRenderStringAsync("key", t, null);\n', [2]),
            ('var t = Request.Query["tpl"];\n'
             'var html = Template.Parse(t).Render(model);\n', [2]),
        ]
        for src, expected in cases:
            with self.subTest(src=src.strip().splitlines()[-1]):
                self.assertEqual(self._ssti_lines(src), expected)

    def test_csharp_fixed_template_negative_cases(self):
        cases = [
            'await engine.CompileRenderStringAsync("key", "<h1>Hello</h1>", null);\n',
            'await engine.CompileRenderAsync("welcome", null);\n',
            'var html = Template.Parse("<h1>Hello</h1>").Render(model);\n',
            'var html = Engine.Razor.RunCompile("<h1>Hello</h1>", "key", null, null);\n',
            'var html = Engine.Razor.Parse("<h1>Hello</h1>", model);\n',
            # Fixed template, user data only as the model.
            'var html = Template.Parse("<h1>{{ name }}</h1>").Render(new { name = Request.Query["name"] });\n',
            # A sink named only in a comment stays silent.
            '// await engine.CompileRenderStringAsync("key", Request.Query["tpl"], null);\n',
        ]
        for src in cases:
            with self.subTest(src=src.strip()):
                self.assertEqual(self._ssti_lines(src), [])

if __name__ == "__main__":
    unittest.main(verbosity=2)
