# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks
- **Plugin and marketplace:** Keep the plugin name and version in `.claude-plugin/plugin.json` aligned with the entry in `.claude-plugin/marketplace.json`. Confirm the marketplace source points to the plugin root and installation instructions in `README.md` match the manifests.
- **Commit hook:** In `hooks/hooks.json`, verify that the Bash `PreToolUse` hook invokes `hooks/pre_commit_scan.sh` through `${CLAUDE_PLUGIN_ROOT}`. In the script, verify that only added lines from the Git index are scanned, skipped lockfiles stay excluded, and paths with spaces still work. Review both the `--min-confidence` path and the older scanner's JSON fallback against the 0.5 confidence threshold. Clean or empty staged diffs should be allowed, high-confidence findings should produce a JSON deny decision, and failures must block (exit 2 or a JSON deny decision). Do not expose raw secret values in diagnostics or review comments.
- **Skills and data boundaries:** Keep `skills/*/SKILL.md` frontmatter, commands, and prerequisites consistent with the scanner CLIs and `README.md`. Keep `dlp-scan` and the hook local; `dep-scan` queries OSV.dev with package names and versions and must not send source content. Check that dependency scan instructions explain limits on unresolved versions. Keep `dlp-deep-scan` opt-in (`disable-model-invocation: true`); review `skills/dlp-deep-scan/scripts/deep_scan.py` for safe use of `SPIDERCOB_API_KEY` and preserve the distinction between file and `--text` inputs. Keep finding and confidence guidance in `dlp-triage` aligned with scanner behavior.
- **Validation:** This plugin has no build step or checked-in test suite. From the repository root, validate manifest JSON and script syntax:

  ```bash
  for f in .claude-plugin/plugin.json .claude-plugin/marketplace.json hooks/hooks.json; do
    python3 -m json.tool "$f" >/dev/null || exit 1
  done
  bash -n hooks/pre_commit_scan.sh &&
    python3 -m py_compile skills/dlp-deep-scan/scripts/deep_scan.py
  ```

  For hook changes, run `hooks/pre_commit_scan.sh` from a scratch Git repository with `jq` and `dlp-scan` available, passing `{"tool_input":{"command":"git commit -m smoke"}}` on stdin. Exercise clean and empty diffs, a synthetic finding, and a scanner failure; verify the hook blocks when expected.
