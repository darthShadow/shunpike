#!/usr/bin/env bash
# Checks the fork pins in go.mod, their copy in README.md, and NOTICE, and runs the lock
# checker over the module.
#
#   bash scripts/check-ci.sh
#
# Each fork module needs a requirement and a replace to its darthShadow fork at a fork tag vX.Y.Z-shunpike.N whose
# vX.Y.Z equals the requirement (v1.106.1-shunpike.9 is built on v1.106.1). A pin that names a commit, such as a Go
# pseudo-version, fails. A replace of one version of a fork module fails: Go would build that one instead of the checked
# pin. The examples module builds against its own go.mod, as Go ignores the replace lines of ../go.mod, so
# examples/go.mod needs the same requirement and the same one replace for each fork module. The pins come from go.mod
# itself, so a bump needs no edit here. GOWORK=off keeps a go.work from changing the modules that the go commands below
# load.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off

[ $# -eq 0 ] || {
  printf 'usage: bash scripts/check-ci.sh\n' >&2
  exit 2
}

tag='^(v[0-9]+\.[0-9]+\.[0-9]+)-shunpike\.[0-9]+$'

# mod_lines [FILE]: the requirements and replaces of go.mod, or of FILE.
# `go mod edit -json` indents with tabs: the Require and Replace lists sit under one-tab keys, their entries under two
# tabs. The awk prints "require|path|version" for each requirement, "replace|old path|new path|new version" for each
# replace of a whole module (no old version; the new version is empty for a directory), and "versioned|old path|old
# version" for each replace of one version.
mod_lines() {
  go mod edit -json "$@" | awk '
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
  else if ($0 ~ /"Version":/) printf "require|%s|%s\n", path, val($0)
}
sec == "replace" {
  if ($0 ~ /^\t\t\{/) { old = ""; oldver = ""; new = ""; newver = ""; side = "" }
  else if ($0 ~ /"Old": \{/) side = "old"
  else if ($0 ~ /"New": \{/) side = "new"
  else if ($0 ~ /"Path":/) { if (side == "old") old = val($0); else new = val($0) }
  else if ($0 ~ /"Version":/) { if (side == "old") oldver = val($0); else newver = val($0) }
  else if ($0 ~ /^\t\t\}/ && oldver == "") printf "replace|%s|%s|%s\n", old, new, newver
  else if ($0 ~ /^\t\t\}/) printf "versioned|%s|%s\n", old, oldver
}
'
}
mod=$(mod_lines)
examples=$(mod_lines examples/go.mod)

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

# readme_pin MODULE: "<path> <version>" of the module's replace line in README.md's "Using Shunpike" section.
readme_pin() {
  awk -v m="$1" '/^## /{in_sec = ($0 == "## Using Shunpike"); next}
    in_sec && $1 == "replace" && $2 == m && $3 == "=>" {print $4 " " $5; exit}' README.md
}

check_fork() { # MODULE FORK
  local module=$1 want="github.com/darthShadow/$2" required versioned pin replace_path replace_version readme
  local root_lines example_lines
  required=$(awk -F'|' -v m="$module" '$1 == "require" && $2 == m {print $3; exit}' <<<"$mod")
  versioned=$(awk -F'|' -v m="$module" '$1 == "versioned" && $2 == m {print $3; exit}' <<<"$mod")
  pin=$(awk -F'|' -v m="$module" '$1 == "replace" && $2 == m {print $3 "|" $4; exit}' <<<"$mod")
  IFS='|' read -r replace_path replace_version <<<"$pin"

  [ -n "$required" ] || fail "go.mod has no $module requirement"
  [ -z "$versioned" ] ||
    fail "go.mod has a replace for $module $versioned only; want one replace of the whole module to $want"
  [ -n "$replace_path" ] ||
    fail "go.mod has no replace for $module; want $want at a vX.Y.Z-shunpike.N tag"
  if [ "$replace_path" != "$want" ] || ! [[ $replace_version =~ $tag ]]; then
    fail "$module is replaced by $replace_path${replace_version:+ $replace_version}; want $want at a vX.Y.Z-shunpike.N tag, never a commit"
  fi
  if [ "$required" != "${BASH_REMATCH[1]}" ]; then
    fail "$module requirement is $required; its replace tag $replace_version names upstream ${BASH_REMATCH[1]}"
  fi
  printf '%s requirement: %s\n' "$module" "$required"
  printf '%s replace: %s %s\n' "$module" "$replace_path" "$replace_version"

  readme=$(readme_pin "$module")
  [ -n "$readme" ] || fail "README.md has no replace line for $module"
  [ "$readme" = "$replace_path $replace_version" ] ||
    fail "README.md replaces $module with $readme; go.mod has $replace_path $replace_version"

  # The root's lines passed above, so equal lines are one requirement and one replace of the whole module at a tag.
  root_lines=$(awk -F'|' -v m="$module" '$2 == m' <<<"$mod")
  example_lines=$(awk -F'|' -v m="$module" '$2 == m' <<<"$examples")
  [ "$example_lines" = "$root_lines" ] || {
    example_lines=${example_lines//|/ }
    fail "examples/go.mod differs from go.mod for $module.
go.mod has:
${root_lines//|/ }
examples/go.mod has:
${example_lines:-nothing}"
  }
}

check_fork github.com/quic-go/quic-go quic-go
check_fork tailscale.com tailscale
printf 'README.md and examples/go.mod match go.mod on both forks.\n'

inventory=$(go run scripts/licenses.go)
printf '%s\n' "$inventory" | sed -n '/^Module: /p' | while IFS= read -r module; do
  if ! grep -Fqx -- "$module" NOTICE; then
    printf 'NOTICE is missing %s\n' "$module" >&2
    exit 1
  fi
done
printf 'NOTICE covers the Linux license inventory.\n'

# Shunpike's examples and mobile facades reach the forks only through shunpike's own
# packages: no package, test or external test there imports a fork or its upstream path.
# A package whose files or imports do not load fails the check. go list reads only
# each file's package clause and imports, so a syntax error after the import block
# does not fail it; the build and test jobs catch that.
fork_imports() { # DIR PACKAGES...
  local dir=$1 list
  shift
  list=$(cd "$dir" && go list -f '{{range .Imports}}{{$.ImportPath}} {{.}}{{"\n"}}{{end}}{{range .TestImports}}{{$.ImportPath}} {{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{$.ImportPath}} {{.}}{{"\n"}}{{end}}' "$@") ||
    fail "go list failed in $dir"
  [ -n "$list" ] || fail "go list found no imports in $dir"
  awk '$2 ~ /^(github\.com\/quic-go\/quic-go|tailscale\.com|github\.com\/darthShadow\/(quic-go|tailscale))(\/|$)/' <<<"$list"
}
bad=$(fork_imports examples ./...)
[ -z "$bad" ] || fail "fork imports outside shunpike's own packages:
$bad"
printf 'examples import no fork package.\n'

# checklocks reads the "+checklocks" comments on guarded fields and on functions that
# need a lock held, and fails on an access without the lock. -test=false leaves test
# files out, as tests set up and inspect guarded fields without the lock.
# -inferred=false turns off the suggestions for further comments.
go tool checklocks -test=false -inferred=false ./...
printf 'checklocks passed.\n'
