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
import unittest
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
# SARIF level values (SARIF 2.1.0, section 3.27.9). write_sarif only
# emits "error" and "warning", but any of these is structurally valid.
SARIF_LEVELS = {"error", "warning", "note", "none"}


def validate_sarif(sarif, testcase):
    """Hand-rolled SARIF 2.1.0 structural validation (issue #50).

    No jsonschema package — plain assertions, per the project's
    zero-dependency rule. Raises AssertionError on the first defect.
    Returns the set of rule IDs that produced a result.
    """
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
    testcase.assertTrue(results, "SARIF scan produced no results")
    fired = {r["ruleId"] for r in results}
    testcase.assertTrue(
        fired <= set(rule_ids),
        "a result references a rule missing from driver rules: "
        f"{sorted(fired - set(rule_ids))}")
    # every rule that fired carries full metadata on its driver entry
    for rid in sorted(fired):
        entry = rule_by_id[rid]
        for key in ("shortDescription", "fullDescription",
                    "help", "helpUri", "defaultConfiguration"):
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
            if uri not in file_lines:
                with open(uri, encoding="utf-8", errors="replace") as fh:
                    file_lines[uri] = fh.read().splitlines()
            lines = file_lines[uri]
            region = phys["region"]
            start_line = region.get("startLine")
            testcase.assertIsInstance(start_line, int,
                                      f"{uri}: startLine is not an integer")
            testcase.assertGreaterEqual(start_line, 1,
                                        f"{uri}: startLine {start_line} < 1")
            testcase.assertLessEqual(
                start_line, len(lines),
                f"{uri}: startLine {start_line} is past end of file "
                f"({len(lines)} lines)")
            if "startColumn" in region:
                column = region["startColumn"]
                testcase.assertIsInstance(column, int,
                                          f"{uri}: startColumn is not an integer")
                testcase.assertGreaterEqual(column, 1,
                                            f"{uri}: startColumn {column} < 1")
                testcase.assertLessEqual(
                    column, len(lines[start_line - 1]) + 1,
                    f"{uri}:{start_line}: startColumn {column} is past "
                    f"end of line")
            if "endLine" in region:
                testcase.assertGreaterEqual(region["endLine"], start_line,
                                            f"{uri}: endLine < startLine")
                testcase.assertLessEqual(region["endLine"], len(lines),
                                         f"{uri}: endLine is past end of file")
            snippet = region.get("snippet", {}).get("text")
            if snippet is not None:
                testcase.assertTrue(snippet.strip(),
                                    f"{uri}:{start_line}: empty snippet")
                testcase.assertEqual(
                    snippet.strip(), lines[start_line - 1].strip(),
                    f"{uri}:{start_line}: snippet does not match the "
                    f"source line")
    return fired


# rule -> fixtures that must trigger it (subset assertion: each listed rule
# must appear at least once in the fixture's findings)
EXPECTED = {
    "js_vuln.js": {"EXC001", "SEC001", "SEC002", "SQLI001", "AUTH001", "XSS001", "XSS002", "XSS003", "CRY004",
                   "CMD001", "EVAL001", "EVAL002", "JWT001", "CORS001", "TLS001",
                   "ERR001", "RAND001", "SSRF001",
                   "PROTO001", "NOSQL001", "REDIR001", "JWT002", "UPL001",
                   "REDOS001", "REDOS002", "LOG001", "ZIP001", "TLS002", "CRY001", "CRY005",
                   "LDAP001", "CSRF001", "HDR001", "DESER001", "DBG001",
                   "CRY002", "CRY003", "SEC003", "SEC004"},
    "ts_vuln.ts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "ts_vuln.mts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "ts_vuln.cts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "py_vuln.py": {"SEC001", "SEC002", "SQLI002", "CMD002", "SSRF001", "TLS001",
                   "PATH001", "EVAL001", "RAND002", "CRY001", "CRY002",
                   "AUTH001", "DBG001", "ERR001",
                   "DESER001", "NOSQL001", "XXE001", "REDIR001", "ZIP001",
                   "CSRF001", "UPL001", "REDOS001", "REDOS002", "JWT002", "TLS002",
                   "CRY005", "LOG001", "LDAP001", "HDR001", "XSS006",
                   "CRY003", "CRY004"},
    "py_suppress_next.py": {"EVAL001", "SEC001"},
    "mktemp_vuln.py": {"PATH003"},
    "tf_vuln.tf": {"TF001", "TF002", "TF003", "TF004"},
    "k8s_vuln.yaml": {"KUB001", "KUB002", "KUB003", "KUB004"},
    "go_vuln.go": {"SEC001", "SEC002", "SQLI003", "CMD003", "CRY003", "CRY004", "RAND003",
                   "TLS004", "TLS002", "REDOS001", "LOG001", "XSS005", "AUTH001",
                   "HDR001", "UPL001", "CRY005", "ERR001", "CORS001", "JWT002",
                   "SSRF001", "PATH001", "PATH002",
                   "CRY001", "CRY002", "SEC003", "SEC004", "REDIR001", "EVAL001"},
    "go_bare_listen.go": {"HDR001", "SEC002"},
    "php_vuln.php": {"SEC001", "SEC002", "SQLI004", "XSS004", "CMD004", "EVAL001", "EVAL003",
                     "CRY001", "CRY002", "SSRF001", "TLS001", "PATH001",
                     "DESER001", "XXE001", "REDIR001", "ZIP001", "UPL001",
                     "REDOS001", "TLS002", "CRY005", "LOG001", "LDAP001",
                     "RAND004", "JWT001", "JWT002", "NOSQL001", "ERR001", "CORS001", "DBG001",
                     "CRY003", "CRY004", "SEC003", "SEC004", "PATH002"},
    "mixed_vuln.py": {"SEC003", "SEC004", "SEC005", "PATH002", "CORS001",
                      "DBG001"},
    "v2_vuln.js": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "REDIR002", "XXE002", "XSS005", "DESER002"},
    "v2_vuln.py": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "DESER002"},
    "v2_vuln.php": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                    "CMP001", "RAND004"},
    "v2_vuln.go": {"SSTI001", "CORS002", "CMP001", "XSS005"},
    "ruby_vuln.rb": {"CMD005", "EVAL004", "SQLI005", "DESER003", "RAND005", "CRY001", "CRY002", "MASS001",
                     "DISP001", "REDIR001", "CLEAR001", "TLS001", "JWT002", "PATH001"},
    "ruby_vuln.erb": {"CMD005", "SQLI005", "EVAL004", "DESER003", "RAND005"},
}

# Same rules must fire for the alternate extensions as for their .php counterpart.
EXPECTED["php_vuln.phtml"] = EXPECTED["php_vuln.php"]

CLEAN = ["js_clean.js", "ts_clean.ts", "ts_clean.mts", "php_clean.phtml", "py_clean.py", "go_clean.go",
         "php_clean.php", "all_clean.js", "v2_clean.js", "v2_clean.py",
         "v2_clean.php", "v2_clean.go", "mktemp_clean.py",
         "go_text_template_clean.go", "ruby_clean.rb", "ruby_clean.erb",
         "ruby_redirect_clean.rb", "tf_clean.tf", "k8s_clean.yaml"]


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
        self.assertEqual(len(rules), 99, "SARIF should list all 99 rules")
        self.assertEqual(len({r["id"] for r in rules}), 99,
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
                    "https://github.com/rootsiemen/loophalt#rule-"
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
        self.assertEqual(len(lines), 58)
        errors = [l for l in lines if l.startswith("::error ")]
        warnings = [l for l in lines if l.startswith("::warning ")]
        self.assertEqual(len(errors), 41)
        self.assertEqual(len(warnings), 17)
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
            f"::warning file={fixture},line=85,title=DBG001::"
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
        self.assertEqual(len(lines), 41)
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

        for label, doc in bad_docs:
            with self.subTest(case=label):
                with self.assertRaises(AssertionError):
                    validate_sarif(doc, self)

    def test_sarif_zero_findings_full_rules(self):
        """A clean scan (0 results) still lists all 99 rules with full        descriptions and help links (issue #7)."""
        code, sarif = scan_sarif(os.path.join(FIX, "py_clean.py"))
        self.assertEqual(code, 0)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(len(rules), 99)
        self.assertTrue(all(
            r.get("fullDescription", {}).get("text", "").strip()
            and r.get("help", {}).get("text", "").strip()
            and r.get("helpUri", "").startswith(
                "https://github.com/rootsiemen/loophalt#rule-")
            for r in rules),
            "0-finding SARIF must still carry full rule metadata")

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

    def test_rules_list(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("99 rules total", proc.stdout)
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

    def test_rules_json_schema(self):
        """`scan --rules --json` emits a valid JSON catalogue (issue
        #149): one object per rule with id, languages, severity, title
        and help_uri, in the same order as the plain --rules list."""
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
        self.assertIsInstance(catalogue, list)
        self.assertEqual(len(catalogue), len(ids),
                         "JSON catalogue does not cover every --rules rule")
        self.assertEqual([entry["id"] for entry in catalogue], ids,
                         "JSON catalogue order differs from --rules")
        for entry in catalogue:
            with self.subTest(rule=entry.get("id")):
                self.assertEqual(set(entry),
                                 {"id", "languages", "severity", "title",
                                  "help_uri"})
                self.assertIsInstance(entry["languages"], list)
                self.assertTrue(entry["languages"])
                self.assertIn(entry["severity"],
                              ("critical", "high", "medium"))
                self.assertTrue(entry["title"])
                self.assertEqual(
                    entry["help_uri"],
                    "https://github.com/rootsiemen/loophalt#rule-"
                    + entry["id"].lower())

    def test_action_config_baseline_inputs(self):
        """action.yml exposes config/baseline inputs (issue #148) and
        passes them to the scanner only when set."""
        with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
            action = fh.read()
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--help"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        # CLI help text per flag, with wrapped lines joined.
        help_lines = proc.stdout.splitlines()
        cli_help = {}
        for i, line in enumerate(help_lines):
            m = re.match(r"  (--[a-z-]+) FILE\s+(.*)$", line)
            if not m:
                continue
            parts = [m.group(2)]
            for cont in help_lines[i + 1:]:
                if re.match(r"  --", cont) or not cont.strip():
                    break
                parts.append(cont.strip())
            cli_help[m.group(1)] = " ".join(parts)
        for name, flag in (("config", "--config"),
                           ("baseline", "--baseline")):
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
            env = f"SCAN_{name.upper()}: ${{{{ inputs.{name} }}}}"
            self.assertIn(env, action,
                          f"action.yml does not wire inputs.{name} to an env var")
            self.assertIn(f'if [ -n "$SCAN_{name.upper()}" ]; then',
                          action,
                          f"{name} is not passed only when non-empty")
            self.assertIn(f'args+=({flag} "$SCAN_{name.upper()}")', action,
                          f"{name} is not appended to the scanner args")
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        for name in ("config", "baseline"):
            self.assertIn(f"`{name}`", readme,
                          f"README does not document the {name} input")
        self.assertIn("baseline: loophalt-baseline.json", readme,
                      "README has no baseline-adoption example")

    def test_explain_every_rule(self):
        """--explain works for every ID from --rules: non-empty
        description and fix text for each, exit 0."""
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        ids = sorted(set(re.findall(r"\b[A-Z]+\d{3}\b", proc.stdout)))
        self.assertEqual(len(ids), 99,
                         "--rules should list 99 rule IDs")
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
                kw.get("taint"))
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
            self.assertEqual(data["summary"]["skipped"], 2)
            self.assertEqual(data["summary"]["ignored"], 0)
            self.assertIn("2 file(s) skipped (binary or oversized)",
                          proc.stdout)
            # With the default cap only the binary file is skipped;
            # the oversized-under-default file is scanned and flagged.
            code, data = scan_json(tmp)
            self.assertEqual(code, 1,
                             "SEC001 must be flagged when scanned")
            self.assertTrue(data["findings"])
            self.assertEqual(data["summary"]["skipped"], 1)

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
                self.assertEqual(data["summary"]["ignored"], 3,
                                 "JSON summary should count the 3 "
                                 "ignored files")
            finally:
                os.unlink(out)

            # --exclude combines with the ignore file
            code, findings = scan(d, "--exclude", "app.py")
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
                # id is the stable hash of rule|path|snippet
                key = "|".join((f["rule_id"], f["path"], f["snippet"]))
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
                    "php"):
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
            self.assertTrue(os.path.isfile(cache),
                            "first --cache run should write the cache")
            sys.path.insert(0, ROOT)
            import loophalt
            with open(cache) as fh:
                stored = json.load(fh)
            self.assertEqual(stored["version"], loophalt.VERSION,
                             "cache must record the ruleset version")
            code2, data2 = scan_json(d, "--cache", cache)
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
        when findings gained taint_trace, to 6 for Ruby TLS/JWT002, and
        to 7 for PHP EXC001; the version-3 rejection behaviour is unchanged."""
        sys.path.insert(0, ROOT)
        import loophalt
        self.assertEqual(loophalt.CACHE_VERSION, 7,
                         "CACHE_VERSION must be 7 after PHP EXC001 support")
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
            stored["cache_version"] = 3
            with open(cache, "w") as fh:
                json.dump(stored, fh)
            _, data = scan_json(d, "--cache", cache)
            self.assertEqual(
                data["summary"]["cached"], 0,
                "cache_version 3 entries must be rescanned, not served")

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
            self.assertNotIn("scanned 0", proc.stderr)
        finally:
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
        a disabled Secure flag and CWE-1004 for HttpOnly findings."""
        code = (
            "SESSION_COOKIE_SECURE = False\n"
            "SESSION_COOKIE_HTTPONLY = False\n"
            "response.set_cookie('session', token)\n"
        )
        findings = self._scan_source(code, ".py")
        cookies = [f for f in findings if f["rule_id"] == "COOKIE001"]
        self.assertEqual(len(cookies), 3,
                         f"expected 3 COOKIE001 findings, got {cookies}")
        by_line = {f["line"]: f["cwe"] for f in cookies}
        self.assertEqual(by_line[1], "CWE-614",
                         "Secure=False must stay CWE-614")
        self.assertEqual(by_line[2], "CWE-1004",
                         "HttpOnly=False must be CWE-1004")
        self.assertEqual(by_line[3], "CWE-1004",
                         "set_cookie without HttpOnly must be CWE-1004")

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



if __name__ == "__main__":
    unittest.main(verbosity=2)

