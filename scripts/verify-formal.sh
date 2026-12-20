#!/usr/bin/env bash
# Checks the direct-path publication model: first that the model is not stale against the code it describes, then
# TLC (the TLA+ model checker) v1.7.4 on formal/path_publication/PathPublication.tla.
#
#   bash scripts/verify-formal.sh [CONFIG.cfg]   check staleness, then run TLC (default Pushed.cfg, a file in the model dir)
#   bash scripts/verify-formal.sh --fingerprint  print the covered files' hashes and the Fingerprint line for README.md
#   bash scripts/verify-formal.sh --print-jar    download the jar and print its size, sha256 and manifest, to pin it
#
# The covered files are the backticked engine/<file>.go and tailscale.com/wgengine/magicsock/<file>.go names in the
# "Covered Code" section of formal/path_publication/README.md. The fork files come from the module that
# `go list -m tailscale.com` names, so a replace in go.mod (as a check of a fork candidate sets) is followed. The fingerprint is the
# sha256 of the manifest of "<sha256>  <name>" lines, sorted by name with LC_ALL=C.
#
# The script downloads one pinned TLC release, refuses a jar whose sha256 is not the pinned one, and runs TLC with one
# worker so a counterexample is the same every run. It does not pass -deadlock (that flag turns deadlock checking off).
# TLC needs Java 11 or newer. Exit status: 0 no error found; 12 TLC found an invariant violation and 13 a property
# violation (TLC's own statuses); 2 a FAULT of this script; 3 the covered files changed since the README's fingerprint.
set -euo pipefail

readonly TLC_VERSION="1.7.4"
readonly TLC_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar"
readonly TLC_BYTES="2274532"
readonly TLC_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
readonly FORK_MODULE="tailscale.com"

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
model="$root/formal/path_publication"
readme="$model/README.md"

fault() { echo "FAULT: $*" >&2; exit 2; }

sha256_of() { # FILE
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

sha256_stdin() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi
}

fetch_jar() { # DEST
	if command -v curl >/dev/null 2>&1; then
		curl --fail --silent --show-error --location --retry 3 --output "$1" "$TLC_URL"
	elif command -v wget >/dev/null 2>&1; then
		wget --quiet --tries=3 --output-document="$1" "$TLC_URL"
	else
		fault "neither curl nor wget is available to download $TLC_URL"
	fi
}

manifest_of() { # JAR: the jar's META-INF/MANIFEST.MF
	if command -v python3 >/dev/null 2>&1; then
		python3 -I -c 'import sys, zipfile; sys.stdout.write(zipfile.ZipFile(sys.argv[1]).read("META-INF/MANIFEST.MF").decode())' "$1"
	elif command -v unzip >/dev/null 2>&1; then
		unzip -p "$1" META-INF/MANIFEST.MF
	else
		echo "(no python3 or unzip: the manifest was not read)"
	fi
}

# covered_names prints the covered file names from the README's "Covered Code" section, one per line, sorted.
covered_names() {
	[ -f "$readme" ] || fault "no $readme"
	awk '/^## /{in_sec = ($0 == "## Covered Code"); next} in_sec' "$readme" |
		{ grep -oE '`(engine/[a-z_]+\.go|tailscale\.com/wgengine/magicsock/[a-z_]+\.go)' || true; } |
		tr -d '`' | LC_ALL=C sort -u
}

fork_dir() {
	local dir
	dir=$(cd "$root" && go list -mod=readonly -m -f '{{.Dir}}' "$FORK_MODULE" 2>/dev/null) || dir=""
	if [ -z "$dir" ] || [ ! -d "$dir" ]; then
		(cd "$root" && go mod download "$FORK_MODULE") >&2 || fault "go mod download $FORK_MODULE failed"
		dir=$(cd "$root" && go list -mod=readonly -m -f '{{.Dir}}' "$FORK_MODULE") || fault "go list -m $FORK_MODULE failed"
	fi
	[ -d "$dir" ] || fault "the module $FORK_MODULE has no directory ($dir)"
	printf '%s\n' "$dir"
}

# manifest prints "<sha256>  <name>" for each covered file.
manifest() {
	command -v go >/dev/null 2>&1 || fault "go is not installed (it locates the pinned $FORK_MODULE module)"
	local names name path forkdir=""
	names=$(covered_names)
	[ -n "$names" ] || fault "$readme lists no covered files"
	while IFS= read -r name; do
		case "$name" in
		engine/*) path="$root/$name" ;;
		"$FORK_MODULE"/*)
			[ -n "$forkdir" ] || forkdir=$(fork_dir)
			path="$forkdir/${name#"$FORK_MODULE"/}"
			;;
		*) fault "unexpected covered name $name" ;;
		esac
		[ -f "$path" ] || fault "covered file $name is missing ($path)"
		printf '%s  %s\n' "$(sha256_of "$path")" "$name"
	done <<<"$names"
}

mode=${1:-Pushed.cfg}

if [ "$mode" = "--print-jar" ]; then
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	fetch_jar "$work/tla2tools.jar" || fault "the download of $TLC_URL failed"
	echo "url=$TLC_URL"
	echo "bytes=$(wc -c <"$work/tla2tools.jar" | tr -d ' ')"
	echo "sha256=$(sha256_of "$work/tla2tools.jar")"
	manifest_of "$work/tla2tools.jar"
	exit 0
fi

lines=$(manifest)
got=$(printf '%s\n' "$lines" | sha256_stdin)

if [ "$mode" = "--fingerprint" ]; then
	printf '%s\n' "$lines"
	echo "Fingerprint: $got"
	exit 0
fi

cfg=$mode
[ -f "$model/$cfg" ] || fault "no configuration $model/$cfg"

want=$(sed -n 's/^Fingerprint: \([0-9a-f]\{64\}\)$/\1/p' "$readme" | head -n 1)
[ -n "$want" ] || fault "$readme has no 'Fingerprint: <64 hex digits>' line"
if [ "$got" != "$want" ]; then
	cat >&2 <<-EOF
		formal staleness: the covered files changed since the fingerprint recorded in $readme
		  expected: $want
		  actual:   $got
		The commit that recorded the expected fingerprint (the last resync):
		  git log -1 -S'Fingerprint: $want' -- ':(top)formal/path_publication/README.md'
		Review the diff of the covered files since that commit, update the model, run the red runs, and update README.md.
	EOF
	exit 3
fi
echo "formal fingerprint matches: $got"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
jar="$work/tla2tools.jar"
fetch_jar "$jar" || fault "the download of $TLC_URL failed"
size=$(wc -c <"$jar" | tr -d ' ')
jar_sha=$(sha256_of "$jar")
[ "$size" = "$TLC_BYTES" ] || fault "tla2tools.jar is $size bytes, expected $TLC_BYTES"
[ "$jar_sha" = "$TLC_SHA256" ] || fault "tla2tools.jar sha256 is $jar_sha, expected $TLC_SHA256"
echo "tla2tools.jar v$TLC_VERSION sha256 verified: $jar_sha"

command -v java >/dev/null 2>&1 || fault "java is not installed (TLC needs Java 11 or newer)"
java -version 2>&1 | head -n 1

rc=0
(cd "$work" && java -cp "$jar" tlc2.TLC -workers 1 -metadir "$work/states" -config "$model/$cfg" "$model/PathPublication.tla") || rc=$?
exit "$rc"
