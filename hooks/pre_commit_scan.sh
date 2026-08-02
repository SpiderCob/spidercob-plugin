#!/bin/bash
# PreToolUse hook: blocks `git commit` if staged files contain secrets/credentials.
# Runs entirely locally via the dlp-patterns package (dlp-scan CLI) — no network call.
set -euo pipefail

input=$(cat)
command=$(jq -r '.tool_input.command // ""' <<<"$input")

if ! echo "$command" | grep -qE '(^|&&|;|\|)\s*git commit'; then
  exit 0
fi

if ! command -v dlp-scan >/dev/null 2>&1; then
  echo "spidercob: dlp-scan not found — install with 'pip install dlp-patterns' to enable pre-commit secret scanning." >&2
  exit 1
fi

staged=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null || true)
if [ -z "$staged" ]; then
  exit 0
fi

# Lockfiles are auto-generated and full of base64 integrity hashes that
# pattern-match dlp-patterns' secret regexes (e.g. AWS secret keys) —
# they're never a realistic place for a real leaked credential.
is_lockfile() {
  case "$(basename "$1")" in
    package-lock.json|yarn.lock|pnpm-lock.yaml|Cargo.lock|poetry.lock|Pipfile.lock|go.sum|composer.lock) return 0 ;;
    *) return 1 ;;
  esac
}

findings=""
while IFS= read -r f; do
  [ -f "$f" ] || continue
  is_lockfile "$f" && continue
  if ! out=$(dlp-scan --secrets-only "$f" 2>/dev/null); then
    findings="${findings}${out}"$'\n'
  fi
done <<< "$staged"

if [ -n "$findings" ]; then
  reason=$(printf 'spidercob: secrets detected in staged files — commit blocked.\n\n%s\nRemove the secret, or run `dlp-scan --redact <file>` before committing.' "$findings")
  jq -n --arg reason "$reason" '{
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: $reason
    }
  }'
else
  exit 0
fi
