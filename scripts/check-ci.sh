#!/usr/bin/env bash
# Checks the fork pins in go.mod, their copy in README.md, and NOTICE.
#
#   bash scripts/check-ci.sh            the rules for every commit
#   bash scripts/check-ci.sh --release  also the release rule; CI applies it when it builds a tag (GITHUB_REF_TYPE=tag)
#
# Each fork module needs a requirement and a replace to its darthShadow fork. The replace version is either a fork tag
# vX.Y.Z-shunpike.N whose vX.Y.Z equals the requirement (v1.106.1-shunpike.9 is built on v1.106.1), or a Go
# pseudo-version, which is checked for its form only. The release rule refuses a pseudo-version unless the pinned fork's
# PATCHES.md names an upstream head commit in its Base: line, not a release: that fork is under its fallback and has no
# tag to pin. A replace of one version of a fork module fails: Go would build that one instead of the checked pin. The
# pins come from go.mod itself, and GOWORK=off keeps a go.work from changing the fork the release rule reads, so a bump
# needs no edit here.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off

release=0
case ${1:-} in
'') ;;
--release) release=1 ;;
*)
  printf 'usage: bash scripts/check-ci.sh [--release]\n' >&2
  exit 2
  ;;
esac
[ "${GITHUB_REF_TYPE:-}" != tag ] || release=1
[ $release = 0 ] || printf 'Release rule on: a fork pin must be a fork tag unless the fork is under its fallback.\n'

# Go's pseudo-version pattern (golang.org/x/mod/module/pseudo.go), in ERE.
pseudo='^v[0-9]+\.(0\.0-|[0-9]+\.[0-9]+-([^+]*\.)?0\.)[0-9]{14}-[A-Za-z0-9]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
tag='^(v[0-9]+\.[0-9]+\.[0-9]+)-shunpike\.[0-9]+$'

# `go mod edit -json` indents with tabs: the Require and Replace lists sit under one-tab keys, their entries under two
# tabs. The awk prints "require|path|version" for each requirement, "replace|old path|new path|new version" for each
# replace of a whole module (no old version; the new version is empty for a directory), and "versioned|old path|old
# version" for each replace of one version.
mod=$(go mod edit -json | awk '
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
')

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

# readme_pin MODULE: "<path> <version>" of the module's replace line in README.md's "Using Shunpike" section.
readme_pin() {
  awk -v m="$1" '/^## /{in_sec = ($0 == "## Using Shunpike"); next}
    in_sec && $1 == "replace" && $2 == m && $3 == "=>" {print $4 " " $5; exit}' README.md
}

# base_token MODULE: the backticked token of the first Base: line in the pinned fork's PATCHES.md, read from the
# module's directory (downloaded first when the module cache lacks it); empty when there is none.
base_token() {
  local dir
  dir=$(go list -mod=readonly -m -f '{{.Dir}}' "$1" 2>/dev/null) || dir=""
  if [ -z "$dir" ] || [ ! -d "$dir" ]; then
    go mod download "$1" >&2 || { printf 'go mod download %s failed\n' "$1" >&2; exit 2; }
    dir=$(go list -mod=readonly -m -f '{{.Dir}}' "$1") || { printf 'go list -m %s failed\n' "$1" >&2; exit 2; }
  fi
  [ -f "$dir/PATCHES.md" ] || return 0
  local bq
  bq=$(printf '\140') # a backtick
  { grep -m1 -oE "Base: [A-Za-z-]+ ${bq}[^${bq}]+${bq}" "$dir/PATCHES.md" || true; } | awk -F "$bq" '{print $2}'
}

check_fork() { # MODULE FORK
  local module=$1 want="github.com/darthShadow/$2" required versioned pin replace_path replace_version readme base
  required=$(awk -F'|' -v m="$module" '$1 == "require" && $2 == m {print $3; exit}' <<<"$mod")
  versioned=$(awk -F'|' -v m="$module" '$1 == "versioned" && $2 == m {print $3; exit}' <<<"$mod")
  pin=$(awk -F'|' -v m="$module" '$1 == "replace" && $2 == m {print $3 "|" $4; exit}' <<<"$mod")
  IFS='|' read -r replace_path replace_version <<<"$pin"

  [ -n "$required" ] || fail "go.mod has no $module requirement"
  [ -z "$versioned" ] ||
    fail "go.mod has a replace for $module $versioned only; want one replace of the whole module to $want"
  [ -n "$replace_path" ] ||
    fail "go.mod has no replace for $module; want $want at a vX.Y.Z-shunpike.N tag or a pseudo-version"
  if [ "$replace_path" != "$want" ] || ! [[ $replace_version =~ $tag || $replace_version =~ $pseudo ]]; then
    fail "$module is replaced by $replace_path${replace_version:+ $replace_version}; want $want at a vX.Y.Z-shunpike.N tag or a pseudo-version"
  fi
  if [[ $replace_version =~ $tag ]] && [ "$required" != "${BASH_REMATCH[1]}" ]; then
    fail "$module requirement is $required; its replace tag $replace_version names upstream ${BASH_REMATCH[1]}"
  fi
  printf '%s requirement: %s\n' "$module" "$required"
  printf '%s replace: %s %s\n' "$module" "$replace_path" "$replace_version"

  readme=$(readme_pin "$module")
  [ -n "$readme" ] || fail "README.md has no replace line for $module"
  [ "$readme" = "$replace_path $replace_version" ] ||
    fail "README.md replaces $module with $readme; go.mod has $replace_path $replace_version"

  if [ $release = 1 ] && ! [[ $replace_version =~ $tag ]]; then
    base=$(base_token "$module")
    [ -n "$base" ] || fail "$module: the pinned fork's PATCHES.md has no Base: line"
    if [[ $base =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      fail "$module is replaced by pseudo-version $replace_version; a shunpike release needs a vX.Y.Z-shunpike.N tag"
    fi
    printf '%s: the pinned fork is under its fallback (Base: %s), so a pseudo-version is allowed.\n' "$module" "$base"
  fi
}

check_fork github.com/quic-go/quic-go quic-go
check_fork tailscale.com tailscale
printf 'README.md replace lines match go.mod.\n'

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
