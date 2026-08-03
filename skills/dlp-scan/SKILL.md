---
name: dlp-scan
description: Scan a file, directory, or pasted text for secrets, PII, and credentials using Spidercob's local dlp-patterns scanner (no network call). Use when the user asks to check for leaked secrets, review a diff before committing, or find PII in a file.
argument-hint: [path]
allowed-tools: Bash(dlp-scan *), Bash(pip install dlp-patterns)
---

## Instructions

1. Check `dlp-scan` is installed and at least 0.2.0 (directory support): `dlp-scan --version`. If missing or older, run `pip install --upgrade dlp-patterns`.
2. If `$ARGUMENTS` is a path (file or directory), run `dlp-scan --json $ARGUMENTS`. If no argument was given, scan the current staged diff instead: `git diff --cached | dlp-scan --json`.
3. Parse the JSON output — the shape depends on whether a file or a directory was scanned:
   - **File / text / stdin**: flat severity buckets — `{"CRITICAL": [...], "HIGH": [...], "MEDIUM": [...], "LOW": [...], "INFO": [...], "elapsed_ms": ...}`.
   - **Directory**: `{"mode": "directory", "files_scanned": N, "highest_severity": ..., "findings_by_file": {"<relative path>": {<same flat shape as above>}, ...}}`. Report which files have findings, not just an aggregate count.
   For each finding report: `type`, `severity`, `position`, and `context_score`.
4. Summarize by severity (CRITICAL / HIGH / MEDIUM / LOW counts) before listing individual findings — for a directory scan, summarize per-file if there are findings in more than one file.
5. Findings with `context_score` below ~0.3 and words like "example", "test", "placeholder" nearby are likely false positives — call these out explicitly rather than treating every match as a real leak.
6. Directory scans already skip lockfiles, binary files, and common vendor/VCS directories (`.git`, `node_modules`, `.venv`, etc.) automatically — don't re-flag findings from those as if they were manually excluded.
7. `--redact` only works on a single file, not a directory — if the user wants values removed from a directory scan, redact the specific flagged files one at a time and show each diff before applying it.
