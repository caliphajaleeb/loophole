---
name: loophalt-security-scan
description: Scan code for security vulnerabilities with Loophalt (zero-dependency static scanner, 139 rules, taint tracking) and fix what it finds. Use when the user asks for a security review, a vulnerability scan, "is this code safe", a pre-commit or PR security check, a CI security gate, or an audit for secrets that may have been committed in the past. Covers full scans, diff-only PR scans, and git-history scans, plus the fix-and-rescan loop that proves a finding is gone.
---

# Loophalt Security Scan

Loophalt is a single-file, zero-dependency static security scanner (Python 3.8+, standard library only, no network calls) with 139 rules across JavaScript/TypeScript, Python, Go, PHP, Ruby, C# and Dockerfiles, plus taint tracking that follows user input from its source to a dangerous sink. This skill is the workflow for running it well: pick the right scan mode, read findings from the machine-readable output, fix them with the guidance each finding carries, and prove every fix with a re-scan.

One scan is one pass. A full-repository scan, a diff scan of a pull request, and a history scan of a repository are three separate passes with three separate reports — never merge their findings into one list.

## Preconditions

Do not start without all of these. If one is missing, say which and stop — do not guess it.

- **The scanner.** Check `loophalt` on the PATH first. If it is absent, use the single file from the repository (https://github.com/loophalt/loophalt): `python3 loophalt.py scan ...` behaves identically to the installed `loophalt` command. Never install anything else as a substitute.
- **The scan target** — a file or directory the user named, or the repository root when they asked for "the project". For a diff scan, the git ref to compare against (default `origin/main` for PR work; ask if the base is unclear). For a history scan, a path inside a git working tree.
- **Write access only if fixes are in scope.** A review-only request gets a report, not edits. Fixing is in scope when the user asked for fixes, or when the finding is in code written earlier in the same session.

## Evidence rule (read this first)

Every finding you report must come from the scanner output of this run — rule ID, file, line, severity — quoted from the `--json` report, never from memory, a previous run, or your own reading of the code. If you spot a problem the scanner did not flag, report it separately and label it as your own observation, not a scanner finding. A clean scan is a real result: report the scope scanned and the zero count, do not soften it. When a fix is claimed, the evidence is a re-scan in which that finding no longer appears.

## Step 1 — Choose the scan mode

Pick exactly one mode per pass:

- **Full scan** — a whole project, a release check, a first audit: `loophalt scan <path> --json scan.json`
- **Diff scan** — a pull request or uncommitted work; only findings on changed lines are reported, so pre-existing findings on untouched lines stay out of the review: `loophalt scan <path> --diff <ref> --json scan.json`
- **History scan** — a secrets audit; scans every unique file version across all git refs, so a secret that was committed and later deleted is still found and labelled `path@<blob-sha>`: `loophalt scan <repo> --history --json scan.json`

Add `--severity high` when the user only wants serious findings, and `--fail-on critical` when the scan is a gate (exit code 1 at or above the threshold). Full flag and rule tables live in `REFERENCE.md` in this folder.

Checklist:
- [ ] The mode matches the request (full / diff / history), and the JSON report file exists and parses.

## Step 2 — Triage the findings

Read the JSON report. Group findings by severity (critical, high, medium — there is no "low"), then by rule. For each finding note the `why` (the risk, in the finding's own words) and the `fix` (the remediation the rule prescribes). Findings with a `taint_trace` carry the line-by-line path from input source to sink — read the whole trace before judging; a taint finding is only real if the traced value is genuinely attacker-controlled and reaches the sink unsanitized.

Dismiss nothing silently. A finding you judge a false positive is recorded with the reason (the sanitizer, the non-input source, the test-only fixture) — that record is what a later baseline or `loophalt:ignore` decision stands on.

Checklist:
- [ ] Every finding is classified: fix, false positive (with reason), or accepted risk (with reason).
- [ ] Taint findings were judged from their full trace, not the headline line.

## Step 3 — Fix, one finding at a time

Apply the finding's own `fix` guidance as the smallest change that removes the dangerous pattern: parameterize the query, drop `shell=True`, move the secret to an environment variable, add the timeout, pin the image tag. Do not restructure surrounding code, do not change behaviour the finding is not about, and never edit the scanner, its rules, or its fixtures to make a finding disappear.

Three finding classes have non-negotiable handling:

- **Secrets (SEC001–SEC006 and friends):** removing the line is not the fix. A committed secret is compromised — it must be rotated at the provider. Say so plainly, in the report, even when the code fix is done. A history-scan secret needs rotation plus history rewriting, which is the repository owner's call, never an automatic step.
- **Taint findings:** fix at the sink or sanitize the flow the trace shows — not by renaming variables or splitting strings to break the pattern match.
- **Accepted findings:** only with the user's agreement, record them in a baseline (`--write-baseline`) or a `loophalt:ignore` comment on the exact line. Never baseline a critical silently.

Checklist:
- [ ] Each fix is the minimal change for its finding, and no scanner files were touched.
- [ ] Every secret finding has a rotation note, not just a code change.

## Step 4 — Re-scan and verify

Re-run the identical command from Step 1. The fixed findings must be absent and no new findings may appear (a fix that trades one rule for another is not a fix). Report the before/after counts per severity. If a finding survives its fix, say so and iterate — do not report it as fixed on the strength of the edit alone.

Checklist:
- [ ] Re-scan output captured; fixed findings absent; new findings: zero.

## Output format

Report in this shape, briefly:

```
Loophalt scan — <target> (<mode>, <ref if diff>)
Scope: <files scanned or "N unique file versions" for history>
Findings: <total> — <c> critical, <h> high, <m> medium

<severity> <RULE_ID> <path>:<line> — <one-line risk> → <fix applied / status>
... (one line per finding; group repeats of the same rule on adjacent lines)

Fixed and verified by re-scan: <n> · False positives: <n> (reasons) · Accepted: <n> (baseline/ignore, with agreement)
Secrets requiring rotation: <list, or "none">
```

For a clean scan, the whole report is the first three lines with zero counts and the scope named.
