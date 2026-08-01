---
name: dlp-scan
description: Scan a file, directory, or pasted text for secrets, PII, and credentials using Spidercob's local dlp-patterns scanner (no network call). Use when the user asks to check for leaked secrets, review a diff before committing, or find PII in a file.
argument-hint: [path]
allowed-tools: Bash(dlp-scan *), Bash(pip install dlp-patterns)
---

## Instructions

1. Check `dlp-scan` is installed: `command -v dlp-scan`. If missing, run `pip install dlp-patterns`.
2. If `$ARGUMENTS` is a path, run `dlp-scan --json $ARGUMENTS`. If no argument was given, scan the current staged diff instead: `git diff --cached | dlp-scan --json`.
3. Parse the JSON output. For each finding report: `type`, `severity`, `position`, and `context_score`.
4. Summarize by severity (CRITICAL / HIGH / MEDIUM / LOW counts) before listing individual findings.
5. Findings with `context_score` below ~0.3 and words like "example", "test", "placeholder" nearby are likely false positives — call these out explicitly rather than treating every match as a real leak.
6. If the user wants the sensitive values removed, offer to run `dlp-scan --redact <path>` and show the diff before applying it.
