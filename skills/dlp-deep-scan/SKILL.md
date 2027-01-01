---
name: dlp-deep-scan
description: Run an ML-scored deep scan (Presidio PII detection + intent classifier, fewer false positives than the local regex scanner) via the hosted Spidercob API. Requires a Spidercob API key. Use only when the user explicitly asks for a deep/hosted scan, not for routine local checks.
argument-hint: [path-or-text]
disable-model-invocation: true
allowed-tools: Bash(python3 ${CLAUDE_SKILL_DIR}/scripts/deep_scan.py *), Bash(pip install spidercob)
---

## Instructions

1. This calls Spidercob's hosted API and requires `SPIDERCOB_API_KEY` to be set (get one at https://spidercob.com/settings). If it's not set, tell the user and stop — do not ask them to paste the key into chat.
2. Check the `spidercob` SDK is installed: `python3 -c "import spidercob"`. If missing, run `pip install spidercob`.
3. Run `python3 ${CLAUDE_SKILL_DIR}/scripts/deep_scan.py $ARGUMENTS` for a file path, or add `--text` if the argument is literal text rather than a path.
4. The JSON output includes top-level `highest_severity`, `ai_insight` (CISO-grade analysis), and `compliance_alerts` (e.g. PCI-DSS, SOC2), alongside the existing severity buckets. Report these fields and each finding's `remediation`. If unavailable, severity and insight are `null`, alerts are `[]`, and remediation is an empty string. Report that no value was returned rather than inventing one.
5. This makes a network call and may consume API credits — prefer the local `/dlp-scan` skill for routine checks and reserve this for cases where false-positive rate actually matters (e.g. final review before a compliance audit).

The wrapper prints scan JSON and exits 1 for `CRITICAL` findings or 0 for other completed scans, including clean results. Errors exit nonzero without scan JSON.
