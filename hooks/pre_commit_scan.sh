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
#
# Exit 2 blocks on unexpected errors even without onFailure support.
set -euo pipefail

block() {
  echo "spidercob: $1 — commit blocked (pre-commit secret scan could not complete)." >&2
  exit 2
}
trap 'block "unexpected error at line $LINENO"' ERR

deny_scan_error() {
  # Only pass fixed, JSON-safe messages: this also runs without jq.
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"spidercob: %s"}}\n' "$1"
  exit 0
}

if ! command -v jq >/dev/null 2>&1; then
  deny_scan_error "Cannot read the hook payload: jq is missing from PATH. Install jq to enable pre-commit secret scanning."
fi

if ! command=$(jq -ers '
  if length == 1 and (.[0].tool_input.command | type == "string")
  then .[0].tool_input.command
  else empty
  end
' 2>/dev/null); then
  deny_scan_error "Cannot read the hook payload: expected a single JSON object with a string tool_input.command."
fi

track_cd() {
  local i=1
  [[ ${words[1]:-} != -- ]] || i=2
  if (( ${#words[@]} != i + 1 )) ||
    [[ -z ${words[i]} || ${words[i]} == - || ( $i == 1 && ${words[i]} == -* ) ]] ||
    (( expansions[i] )); then
    cwd_unresolved=1
    return
  fi
  cwd_args+=(-C "${words[i]}")
}

scan_command() {
  local -a git_args=()
  local i=1 unresolved=0 arg
  [[ ${words[0]:-} == git ]] || return 0
  while (( i < ${#words[@]} )); do
    arg=${words[i]}
    case "$arg" in
      commit)
        if (( cwd_unresolved )); then
          deny_scan_error "Cannot resolve the Git repository after a cd command."
        fi
        if (( unresolved )); then
          deny_scan_error "Cannot resolve the Git repository from shell expansions in Git options."
        fi
        scan_staged ${cwd_args[@]+"${cwd_args[@]}"} ${git_args[@]+"${git_args[@]}"}
        return 0
        ;;
      -C|--git-dir|--work-tree|--namespace|--attr-source|--shallow-file|--super-prefix)
        (( i + 1 < ${#words[@]} )) || return 0
        git_args+=("$arg" "${words[i+1]}")
        unresolved=$((unresolved | expansions[i+1]))
        i=$((i + 1))
        ;;
      -C?*)
        git_args+=(-C "${arg:2}")
        unresolved=$((unresolved | expansions[i]))
        ;;
      --git-dir=*|--work-tree=*|--namespace=*|--attr-source=*|--super-prefix=*|--bare|--no-replace-objects|--no-lazy-fetch)
        git_args+=("$arg")
        unresolved=$((unresolved | expansions[i]))
        ;;
      -c)
        (( i + 1 < ${#words[@]} )) || return 0
        i=$((i + 1))
        case "${words[i]}" in
          [Ss][Aa][Ff][Ee].[Dd][Ii][Rr][Ee][Cc][Tt][Oo][Rr][Yy]=*)
            git_args+=(-c "${words[i]}")
            unresolved=$((unresolved | expansions[i]))
            ;;
        esac
        ;;
      -c[Ss][Aa][Ff][Ee].[Dd][Ii][Rr][Ee][Cc][Tt][Oo][Rr][Yy]=*)
        git_args+=(-c "${arg:2}")
        unresolved=$((unresolved | expansions[i]))
        ;;
      --config-env)
        (( i + 1 < ${#words[@]} )) || return 0
        i=$((i + 1))
        ;;
      --config-env=*|--exec-path=*|-p|-P|--paginate|--no-pager|--no-advice|--no-optional-locks|\
      --literal-pathspecs|--no-literal-pathspecs|--glob-pathspecs|--noglob-pathspecs|--icase-pathspecs)
        ;;
      *) return 0 ;;
    esac
    i=$((i + 1))
  done
}

# Read literal shell words without running the proposed command or expanding its arguments.
scan_commands() {
  local -a words=() expansions=() cwd_args=()
  local i ch quote='' word='' in_word=0 expansion=0 cwd_unresolved=0 previous_separator=''
  for (( i=0; i < ${#command}; i++ )); do
    ch=${command:i:1}
    if [[ $quote == "'" ]]; then
      if [[ $ch == "$quote" ]]; then quote=''; else word+=$ch; fi
      continue
    fi
    case "$ch" in
      \\)
        i=$((i + 1))
        ch=${command:i:1}
        [[ $ch == $'\n' ]] && continue
        if [[ $quote == '"' && $ch != [\"\$\`\\] ]]; then word+=\\; fi
        word+=$ch
        in_word=1
        ;;
      '"'|"'")
        if [[ -z $quote ]]; then
          quote=$ch
        elif [[ $ch == "$quote" ]]; then
          quote=''
        else
          word+=$ch
        fi
        in_word=1
        ;;
      ' '|$'\t'|$'\n'|';'|'&'|'|')
        if [[ -n $quote ]]; then
          word+=$ch
          continue
        fi
        if (( in_word )); then
          words+=("$word")
          expansions+=("$expansion")
          word='' in_word=0 expansion=0
        fi
        case "$ch" in
          $'\n'|';'|'&'|'|')
            if [[ $ch == [\&\|] && ${command:i+1:1} == "$ch" ]]; then
              ch+=$ch
              i=$((i + 1))
            fi
            if [[ ${words[0]:-} == cd ]]; then
              case "$previous_separator:$ch" in
                '|:'*|*':&'|*':|') ;;
                '||:'*|*':||') cwd_unresolved=1 ;;
                *) track_cd ;;
              esac
            else
              scan_command
            fi
            if (( ${#words[@]} )) || [[ $ch != $'\n' ]]; then previous_separator=$ch; fi
            words=() expansions=()
            ;;
        esac
        ;;
      '#')
        if [[ -z $quote ]] && (( ! in_word )); then
          while (( i + 1 < ${#command} )) && [[ ${command:i+1:1} != $'\n' ]]; do i=$((i + 1)); done
        else
          word+=$ch
        fi
        ;;
      *)
        case "$ch" in
          '$'|'`') expansion=1 ;;
          '~'|'*'|'?'|'['|'{') [[ -n $quote ]] || expansion=1 ;;
        esac
        word+=$ch
        in_word=1
        ;;
    esac
  done
  if (( in_word )); then
    words+=("$word")
    expansions+=("$expansion")
  fi
  scan_command
}

prepare_scan() {
  if ! command -v git >/dev/null 2>&1; then
    deny_scan_error "Cannot scan staged changes: git is missing from PATH. Install Git to enable pre-commit secret scanning."
  fi
  if ! command -v dlp-scan >/dev/null 2>&1; then
    deny_scan_error "Cannot scan staged changes: dlp-scan is missing from PATH. Install it with 'pip install dlp-patterns'."
  fi

  # dlp-patterns >= 0.3.0 gates its own exit code on context_score via
  # --min-confidence (the engine already computes this to separate real
  # secrets from doc/test fixtures — see the dlp-triage skill). Prefer that
  # over hand-rolling the same threshold with jq: it's the single source of
  # truth and fixes every other dlp-scan consumer too, not just this hook.
  # Feature-detected rather than assumed, so this hook still works correctly
  # — falling back to the old jq-based threshold, not silently skipping
  # scanning — against any dlp-patterns installed before 0.3.0.
  local help
  help=$(dlp-scan --help 2>/dev/null) || deny_scan_error "Cannot run dlp-scan. Check the dlp-patterns installation."
  if [[ "$help" == *--min-confidence* ]]; then
    has_min_confidence=1
  fi

  # NUL-separated so unusual paths aren't skipped; a file lets us check Git's exit status.
  staged_list=$(mktemp)
  trap 'rm -f "$staged_list"' EXIT
}

# Lockfiles are auto-generated and full of base64 integrity hashes that
# pattern-match dlp-patterns' secret regexes (e.g. AWS secret keys) —
# they're never a realistic place for a real leaked credential.
is_lockfile() {
  case "$(basename "$1")" in
    package-lock.json|yarn.lock|pnpm-lock.yaml|Cargo.lock|poetry.lock|Pipfile.lock|go.sum|composer.lock) return 0 ;;
    *) return 1 ;;
  esac
}

scan_staged() {
  local f diff added out json high low_count summary
  [[ -n $staged_list ]] || prepare_scan
  git "$@" diff --cached --no-relative --name-only -z --diff-filter=ACM >"$staged_list" 2>/dev/null \
    || deny_scan_error "Git could not list staged changes."

  # Scan the index (what git commit records), not the working tree.
  while IFS= read -r -d '' f; do
    is_lockfile "$f" && continue
    diff=$(git "$@" --no-literal-pathspecs diff --cached --no-relative --no-color --no-ext-diff --unified=0 -- ":(top,literal)$f" 2>/dev/null) \
      || deny_scan_error "Git could not read a staged diff."
    added=$(sed -n -e '/^+++/d' -e 's/^+//p' <<<"$diff")
    [ -z "$added" ] && continue

    if [ "$has_min_confidence" = "1" ]; then
      if out=$(printf '%s\n' "$added" | dlp-scan --secrets-only --min-confidence 0.5 2>/dev/null); then
        continue
      elif [ "$?" -eq 1 ] && [ -n "$out" ]; then
        findings="${findings}=== ${f} ===
${out}
"
      else
        deny_scan_error "dlp-scan failed to scan a staged diff. Check the dlp-patterns installation."
      fi
      continue
    fi

    # Fallback for dlp-patterns < 0.3.0 (no --min-confidence yet): replicate
    # the same context_score >= 0.5 threshold by hand via --json + jq. Gate
    # on context_score, not just severity — matching this same plugin's own
    # dlp-triage skill ("context_score < 0.3, keywords like example/
    # placeholder/test/fixture -> likely false positive").
    json=$(printf '%s\n' "$added" | dlp-scan --secrets-only --json 2>/dev/null) ||
      deny_scan_error "dlp-scan failed to scan a staged diff. Check the dlp-patterns installation."

    high=$(jq -es 'select(length == 1) | .[0] | objects | [.CRITICAL[]?, .HIGH[]?] | map(select(.context_score >= 0.5)) | length' <<<"$json" 2>/dev/null) ||
      deny_scan_error "dlp-scan did not return a valid JSON result."
    low_count=$(jq '[.CRITICAL[]?, .HIGH[]?] | map(select(.context_score < 0.5)) | length' <<<"$json")

    if [ "$high" -gt 0 ]; then
      summary=$(echo "$json" | jq -r '[.CRITICAL[]?, .HIGH[]?] | map(select(.context_score >= 0.5)) | .[] | "  \(.type)  value=\(.value)  context_score=\(.context_score)"')
      findings="${findings}=== ${f} ===
${summary}
"
    elif [ "$low_count" -gt 0 ]; then
      echo "spidercob: note — ${f} has ${low_count} secret-shaped match(es) with low context_score (looks like a doc/test fixture) — not blocking." >&2
    fi
  done <"$staged_list"
}

has_min_confidence=0
staged_list=''
findings=''
scan_commands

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
