#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# The tailscale.com requirement must equal the upstream version its fork replace tag is built on
# (v1.104.2-shunpike.2 is built on v1.104.2). Both come from go.mod itself, not from the build list,
# so a go.work replace does not change the answer and a bump needs no edit here.
# `go mod edit -json` indents with tabs: the Require and Replace lists sit under one-tab keys, their
# entries under two tabs. The awk prints "requirement|replace path|replace version", empty when absent.
pin=$(go mod edit -json | awk '
function val(s) { sub(/^[^:]*: "/, "", s); sub(/".*$/, "", s); return s }
/^\t"[A-Za-z]+":/ {
  sec = ""
  if ($0 ~ /^\t"Require": \[/) sec = "require"
  else if ($0 ~ /^\t"Replace": \[/) sec = "replace"
  next
}
sec == "require" {
  if ($0 ~ /^\t\t\{/) path = ""
  else if ($0 ~ /"Path":/) path = val($0)
  else if ($0 ~ /"Version":/ && path == "tailscale.com") req = val($0)
}
sec == "replace" {
  if ($0 ~ /^\t\t\{/) { old = ""; oldver = ""; new = ""; newver = ""; side = "" }
  else if ($0 ~ /"Old": \{/) side = "old"
  else if ($0 ~ /"New": \{/) side = "new"
  else if ($0 ~ /"Path":/) { if (side == "old") old = val($0); else new = val($0) }
  else if ($0 ~ /"Version":/) { if (side == "old") oldver = val($0); else newver = val($0) }
  else if ($0 ~ /^\t\t\}/ && old == "tailscale.com" && oldver == "") { repl = new; replver = newver }
}
END { printf "%s|%s|%s\n", req, repl, replver }
')
IFS='|' read -r required replace_path replace_version <<<"$pin"

if [ -z "$required" ]; then
  printf 'go.mod has no tailscale.com requirement\n' >&2
  exit 1
fi
if [ -z "$replace_path" ]; then
  printf 'go.mod has no replace for tailscale.com; want github.com/darthShadow/tailscale at a vX.Y.Z-shunpike.N version\n' >&2
  exit 1
fi
if [ "$replace_path" != github.com/darthShadow/tailscale ] ||
  ! [[ $replace_version =~ ^(v[0-9]+\.[0-9]+\.[0-9]+)-shunpike\.[0-9]+$ ]]; then
  printf 'tailscale.com is replaced by %s; want github.com/darthShadow/tailscale at a vX.Y.Z-shunpike.N version\n' \
    "$replace_path${replace_version:+ $replace_version}" >&2
  exit 1
fi
upstream=${BASH_REMATCH[1]}
if [ "$required" != "$upstream" ]; then
  printf 'tailscale.com requirement is %s; its replace tag %s names upstream %s\n' \
    "$required" "$replace_version" "$upstream" >&2
  exit 1
fi
printf 'tailscale.com requirement: %s\n' "$required"
printf 'tailscale.com replace: %s %s\n' "$replace_path" "$replace_version"

inventory=$(go run scripts/licenses.go)
printf '%s\n' "$inventory" | sed -n '/^Module: /p' | while IFS= read -r module; do
  if ! grep -Fqx -- "$module" NOTICE; then
    printf 'NOTICE is missing %s\n' "$module" >&2
    exit 1
  fi
done
printf 'NOTICE covers the Linux license inventory.\n'
