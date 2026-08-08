#!/bin/bash
# PreToolUse hook: blocks `git commit` if the staged *diff* contains secrets/credentials.
# Runs entirely locally via the dlp-patterns package (dlp-scan CLI) — no network call.
#
# Scans only added lines (git diff --cached), not each staged file's full
# content. A full-file scan re-flags every pre-existing fixture/example in
# a file on every future unrelated edit to it — a scanner's own test suite
# (deliberately full of realistic-looking fake secrets, since that's what
# it's testing detection of) would then never be committable to again.
# Diff-scoping means only genuinely *new* secret-looking content in this
# commit trips the block — same fix already applied to security-scan.yml
# for this exact false-positive class.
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

# dlp-patterns >= 0.3.0 gates its own exit code on context_score via
# --min-confidence (the engine already computes this to separate real
# secrets from doc/test fixtures — see the dlp-triage skill). Prefer that
# over hand-rolling the same threshold with jq: it's the single source of
# truth and fixes every other dlp-scan consumer too, not just this hook.
# Feature-detected rather than assumed, so this hook still works correctly
# — falling back to the old jq-based threshold, not silently skipping
# scanning — against any dlp-patterns installed before 0.3.0.
has_min_confidence=0
if dlp-scan --help 2>/dev/null | grep -q -- '--min-confidence'; then
  has_min_confidence=1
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
  added=$(git diff --cached --no-color --unified=0 -- "$f" 2>/dev/null | grep -E '^\+' | grep -vE '^\+\+\+' | cut -c2-)
  [ -z "$added" ] && continue

  if [ "$has_min_confidence" = "1" ]; then
    if ! out=$(printf '%s\n' "$added" | dlp-scan --secrets-only --min-confidence 0.5 2>/dev/null); then
      findings="${findings}=== ${f} ===
${out}
"
    fi
    continue
  fi

  # Fallback for dlp-patterns < 0.3.0 (no --min-confidence yet): replicate
  # the same context_score >= 0.5 threshold by hand via --json + jq. Gate
  # on context_score, not just severity — matching this same plugin's own
  # dlp-triage skill ("context_score < 0.3, keywords like example/
  # placeholder/test/fixture -> likely false positive").
  json=$(printf '%s\n' "$added" | dlp-scan --secrets-only --json 2>/dev/null) || true
  [ -z "$json" ] && continue

  high=$(echo "$json" | jq '[.CRITICAL[]?, .HIGH[]?] | map(select(.context_score >= 0.5)) | length')
  low_count=$(echo "$json" | jq '[.CRITICAL[]?, .HIGH[]?] | map(select(.context_score < 0.5)) | length')

  if [ "$high" -gt 0 ]; then
    summary=$(echo "$json" | jq -r '[.CRITICAL[]?, .HIGH[]?] | map(select(.context_score >= 0.5)) | .[] | "  \(.type)  value=\(.value)  context_score=\(.context_score)"')
    findings="${findings}=== ${f} ===
${summary}
"
  elif [ "$low_count" -gt 0 ]; then
    echo "spidercob: note — ${f} has ${low_count} secret-shaped match(es) with low context_score (looks like a doc/test fixture) — not blocking." >&2
  fi
done <<< "$staged"

if [ -n "$findings" ]; then
  reason=$(printf 'spidercob: high-confidence secrets detected in newly added lines — commit blocked.\n\n%s\nRemove the secret, or run `dlp-scan --redact <file>` before committing.' "$findings")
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
