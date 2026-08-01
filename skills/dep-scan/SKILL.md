---
name: dep-scan
description: Scan dependency manifests (requirements.txt, package.json, package-lock.json, go.mod, Cargo.toml, pom.xml) for known CVEs via the OSV.dev database, using Spidercob's dep-scanner (no API key needed). Use when the user asks to check dependencies for vulnerabilities before a release or PR.
argument-hint: [path-to-manifest]
allowed-tools: Bash(dep-scan *), Bash(pip install osv-scan)
---

## Instructions

1. Check `dep-scan` is installed: `command -v dep-scan`. If missing, run `pip install osv-scan`.
2. If `$ARGUMENTS` is given, run `dep-scan --json $ARGUMENTS`. Otherwise auto-detect manifests in the project root: `dep-scan --json`.
3. Group findings by severity (CRITICAL / HIGH / MEDIUM / LOW), and for each show: package name, installed version, CVE ID, and the suggested fix version.
4. Lead with CRITICAL and HIGH findings — those are what should block a merge.
5. If the user wants CI enforcement, point them at the `osv-scan-action` GitHub Action (`SpiderCob/osv-scan-action`) rather than trying to replicate CI config yourself.
