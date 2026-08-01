---
name: dlp-triage
description: How to interpret dlp-scan / dep-scan findings and separate real leaks from false positives. Load automatically whenever discussing scan results from the dlp-scan, dep-scan, or dlp-deep-scan skills.
---

## Reading dlp-scan / dlp-deep-scan findings

- `severity` alone is not the final word — always check `context_score` (0.0-1.0) and `context_keywords_found`.
- High confidence a finding is real: `severity` CRITICAL/HIGH, `context_score` > 0.6, keywords like `production`, `secret`, `deploy`, `prod-db` nearby.
- Likely false positive: `context_score` < 0.3, keywords like `example`, `placeholder`, `test`, `fixture`, `.env.example` in the file path.
- Credit card and SSN findings from `dlp-patterns` already passed a Luhn/format check before being reported — don't second-guess the format validity, only the context.
- `secrets_only` / `--secrets-only` mode skips PII entirely — if a user asks about PII and the scan was run with that flag, rerun without it.

## Reading dep-scan findings

- Only CRITICAL and HIGH findings should block a merge by default; MEDIUM/LOW are worth noting but not blocking.
- Always check whether a fix version is available before recommending an upgrade — some CVEs have no patched release yet, in which case recommend mitigation (e.g. pin transitive dep, add a WAF rule) instead.

## When a hook blocks a commit

- The pre-commit hook only runs `--secrets-only` (no PII) for speed. If the block reason looks like a false positive (e.g. a test fixture), the user can bypass by fixing the file (redact/replace the value) — do not suggest disabling the hook or force-committing with `--no-verify` as the default fix.
