#!/usr/bin/env bash
set -euo pipefail

# Explicit files exercise the same predicate as the repository scan.
pattern='si''lo|sp''ike|\bw[0-9]{2}[a-z]?\b|\bs1-'
check_file() {
  local status=0
  grep -nEi -- "$pattern" "$1" || status=$?
  case "$status" in
    0) return 1 ;;
    1) return 0 ;;
    *) return 2 ;;
  esac
}

if [ "$#" -gt 0 ]; then
  result=0
  for file in "$@"; do
    if check_file "$file"; then
      :
    else
      status=$?
      if [ "$status" -gt "$result" ]; then result=$status; fi
    fi
  done
  exit "$result"
fi

cd "$(dirname "$0")/.."
# Include new files so a local run checks the current tree before staging.
# The mobile glue's file types and go.mod are scanned too, so a product name in Kotlin, Swift, an
# Android manifest or a module requirement is refused as it is in Go.
files=$(git -c core.fsmonitor=false ls-files --cached --others --exclude-standard -- \
  '*.go' '*.md' '*.json' '*.sh' '*.kt' '*.kts' '*.swift' '*.xml' 'go.mod' '*/go.mod')
result=0
while IFS= read -r file; do
  case "$file" in
    ''|NOTICE|.github/workflows/ci.yml|scripts/testdata/names-bad.*) continue ;;
  esac
  if check_file "$file"; then
    :
  else
    status=$?
    printf 'name check refuses %s\n' "$file" >&2
    if [ "$status" -gt "$result" ]; then result=$status; fi
  fi
done <<< "$files"
exit "$result"
