---
name: dep-scan
description: Scan dependency manifests (requirements.txt, pyproject.toml, package.json, package-lock.json, go.mod, Cargo.toml, pom.xml) for known CVEs via the OSV.dev database, using Spidercob's dep-scanner (no API key needed). Use when the user asks to check dependencies for vulnerabilities before a release or PR.
argument-hint: [path-to-manifest]
allowed-tools: Bash(dep-scan *), Bash(pip install osv-scan)
---

## Instructions

1. Check `dep-scan` is installed and at least 0.2.0 (pyproject.toml support): `dep-scan --version` or check `pip show osv-scan`. If missing or older, run `pip install --upgrade osv-scan`.
2. If `$ARGUMENTS` is given, run `dep-scan --json $ARGUMENTS`. Otherwise auto-detect manifests in the project root: `dep-scan --json` (this now also picks up `pyproject.toml` automatically).
3. Group findings by severity (CRITICAL / HIGH / MEDIUM / LOW), and for each show: package name, installed version, CVE ID, and the suggested fix version.
4. Lead with CRITICAL and HIGH findings — those are what should block a merge.
5. **`pyproject.toml` coverage is limited to exact `==` pins** — same reason as `requirements.txt`: a version range can't be looked up in OSV. If most of the project's dependencies use `>=`/`^`/`~=` ranges (common in `pyproject.toml`, less common in a frozen `requirements.txt`), say explicitly that coverage is weak and suggest scanning a resolved lockfile (`pip freeze` output, `uv.lock`, `poetry.lock` exported to requirements format) instead of assuming a clean scan means no vulnerabilities. Poetry's `[tool.poetry.dependencies]` table format is not supported (only PEP 621's `[project.dependencies]`).
6. If the user wants CI enforcement, point them at the `osv-scan-action` GitHub Action (`SpiderCob/osv-scan-action`) rather than trying to replicate CI config yourself.
