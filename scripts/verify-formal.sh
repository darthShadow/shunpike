#!/usr/bin/env bash
# Checks the formal models under formal/ with TLC (the TLA+ model checker) v1.7.4. A folder formal/NAME that holds a
# .tla file is a model, and its model.conf says how it is checked. No model is checked before it is compared with the
# code it describes, and one whose code changed is refused.
#
#   bash scripts/verify-formal.sh                             every model, each configuration in configs and edges
#   bash scripts/verify-formal.sh --model NAME                one model, the same
#   bash scripts/verify-formal.sh --model NAME CONFIG.cfg     one configuration from the model's folder; a file that
#                                                             configs and edges do not list gets TLC alone
#   bash scripts/verify-formal.sh --model NAME --config CONFIG.cfg
#                       the same for a file in configs, edges or wide_configs, refusing any other (one CI job)
#   bash scripts/verify-formal.sh --model NAME --wide         each configuration in wide_configs, with TLC alone
#   bash scripts/verify-formal.sh --model NAME --fingerprint  the covered files' hashes and the Fingerprint line
#   bash scripts/verify-formal.sh --list-jobs-json            a JSON array of {"model","config"}, one for each file in
#                                                             configs and edges
#   bash scripts/verify-formal.sh --list-jobs-json --wide     the same after one {"model","config","wide":true} for each
#                                                             file in wide_configs
#   bash scripts/verify-formal.sh --fetch-jar PATH            download the pinned jar to PATH
#   bash scripts/verify-formal.sh --print-jar                 download the jar and print its size, sha256 and manifest
# Every call that runs TLC takes --jar PATH, which uses the pinned jar at PATH instead of downloading it.
#
# model.conf holds key=value lines. Each key is there exactly once, except workers, which may be left out. An empty
# list has nothing after "=".
#   module            the TLA+ module that defines Next
#   configs           the configurations of every check, at least one
#   disabled_<cfg>    for each of configs, the steps of Next that never happen under it
#   witnesses_<cfg>   for each of configs, <cfg>:<12 or 13>:<name>: TLC on <cfg> must end with that status on that
#                     invariant or property
#   wide_configs      larger configurations, which --wide runs and --list-jobs-json --wide lists as jobs
#   edges             the configuration of <module>Edges.tla, which prints every edge TLC generates
#   replay            <package>:<test> entries that replay those edges on the code
#   traces            <package>:<test>:<cfg> entries, each a recorded run that <module>Trace.tla must accept
#   workers           <cfg>:<n> entries: TLC runs <cfg>, one of configs, wide_configs or edges, on n workers. A witness
#                     or trace run has one worker, as does a configuration without an entry.
# A package without a module prefix is in this repository. A package of a fork is tested in a writable copy of the
# pinned module.
#
# Under each of configs, TLC finds no error, every step of Next happens unless disabled_<cfg> names it, a named step
# never happens, and every witness holds. Next is a disjunction of single steps, a quantifier over a set that depends
# on the state holds one step, and the initial predicate's name ends in Init. edges is a CI job of its own, which runs
# replay and traces. A model without edges runs its traces with the first of configs. A call that runs all of configs
# refuses a step of Next that all of them disable. A search of a configuration other than edges that ends with exit 0
# and no distinct state searched nothing and is refused, a release search too.
#
# A model's covered files are the backticked paths in the "Covered Code" section of formal/NAME/README.md: .go and .tla
# files under coordination/, device/, engine/ and host/ here, and under tailscale.com/ and github.com/quic-go/quic-go/,
# which come from the module that `go list -m` names, so a replace in go.mod (as a check of a fork candidate sets) is
# followed. Every backticked word there (no blank in it) that holds a "/" and names a .go or .tla file is read as such a
# path, without the line list after it, and one that is not such a path is refused. A word with "<" or ">" is a template
# and is skipped. The fingerprint is the sha256 of the "<sha256>  <name>" lines, sorted by name with LC_ALL=C. A covered
# .tla file is a table generated from the code: TLC reads it beside the model.
#
# The script downloads one pinned TLC release, refuses a jar whose sha256 is not the pinned one, and runs TLC with one
# worker unless workers gives a configuration more. It does not pass -deadlock (that flag turns deadlock checking off).
# TLC needs Java 11 or newer. Exit status: 0 no error found; 1 a replay or trace test did not pass, or TLC did not
# accept a trace; 2 a FAULT of the script, of a model.conf, of a coverage or witness check, or of a search that found
# no state; 3 the covered files changed since the README's fingerprint; any other status is TLC's own, such as 12 for
# an invariant violation and 13 for a property violation.
set -euo pipefail

readonly TLC_VERSION="1.7.4"
readonly TLC_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar"
readonly TLC_BYTES="2274532"
readonly TLC_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
readonly TS_MODULE="tailscale.com"
readonly QG_MODULE="github.com/quic-go/quic-go"

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)

fault() { echo "FAULT: $*" >&2; exit 2; }
failed() { echo "FAILED: $*" >&2; exit 1; }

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

jar_manifest_of() { # JAR: the jar's META-INF/MANIFEST.MF
	if command -v python3 >/dev/null 2>&1; then
		python3 -I -c 'import sys, zipfile; sys.stdout.write(zipfile.ZipFile(sys.argv[1]).read("META-INF/MANIFEST.MF").decode())' "$1"
	elif command -v unzip >/dev/null 2>&1; then
		unzip -p "$1" META-INF/MANIFEST.MF
	else
		echo "(no python3 or unzip: the manifest was not read)"
	fi
}

verify_jar() { # JAR
	local size sum
	[ -f "$1" ] || fault "no jar at $1"
	size=$(wc -c <"$1" | tr -d ' ') || fault "cannot read $1"
	[ "$size" = "$TLC_BYTES" ] || fault "tla2tools.jar is $size bytes, expected $TLC_BYTES"
	sum=$(sha256_of "$1") || fault "cannot hash $1"
	[ "$sum" = "$TLC_SHA256" ] || fault "tla2tools.jar sha256 is $sum, expected $TLC_SHA256"
	echo "tla2tools.jar v$TLC_VERSION sha256 verified: $sum"
}

# has_word succeeds when WORD is one of the space-separated words of LIST.
has_word() { # LIST WORD
	case " $1 " in
	*" $2 "*) return 0 ;;
	esac
	return 1
}

valid_name() { # NAME
	local form='^[A-Za-z0-9_]+$'
	[[ $1 =~ $form ]]
}

list_models() { # the names of the folders of formal/ that hold a model
	local dir name tla found=0
	for dir in "$root"/formal/*/; do
		dir=${dir%/}
		name=${dir##*/}
		tla=("$dir"/*.tla)
		[ -f "$dir/model.conf" ] || [ -e "${tla[0]}" ] || continue
		valid_name "$name" || fault "formal/$name: a model's name holds letters, digits and _ only"
		printf '%s ' "$name"
		found=1
	done
	[ "$found" = 1 ] || fault "no model under formal/"
}

# covered_names prints the covered file names from the README's "Covered Code" section, one per line, sorted.
covered_names() { # MODEL
	local readme="$root/formal/$1/README.md" names
	[ -f "$readme" ] || fault "no $readme"
	# Every text between two neighboring backticks is looked at, so no count of backticks before it can hide a path.
	names=$(awk -v readme="$readme" '
		/^## / { in_sec = ($0 == "## Covered Code"); next }
		!in_sec { next }
		{
			n = split($0, part, "`")
			for (i = 2; i < n; i++) {
				word = part[i]
				sub(/:[0-9,-]+$/, "", word)
				if (word ~ /[ \t<>]/ || word !~ /\// || word !~ /[.](go|tla)([^A-Za-z0-9_]|$)/) continue
				if (word ~ /[.][.]/ || word !~ /^[A-Za-z0-9_.\/-]+[.](go|tla)$/ ||
						word !~ /^(coordination|device|engine|host|tailscale[.]com|github[.]com\/quic-go\/quic-go)\//) {
					printf "FAULT: %s: %s is not a covered path\n", readme, word >"/dev/stderr"
					exit 2
				}
				print word
			}
		}' "$readme" | LC_ALL=C sort -u) || fault "no list of covered files from $readme"
	printf '%s\n' "$names"
}

module_dir() { # MODULE: the directory of the module this repository builds against
	command -v go >/dev/null 2>&1 || fault "go is not installed (it locates the pinned $1 module)"
	local dir
	dir=$(cd "$root" && go list -mod=readonly -m -f '{{.Dir}}' "$1" 2>/dev/null) || dir=""
	if [ -z "$dir" ] || [ ! -d "$dir" ]; then
		(cd "$root" && go mod download "$1") >&2 || fault "go mod download $1 failed"
		dir=$(cd "$root" && go list -mod=readonly -m -f '{{.Dir}}' "$1") || fault "go list -m $1 failed"
	fi
	[ -d "$dir" ] || fault "the module $1 has no directory ($dir)"
	printf '%s\n' "$dir"
}

ts_dir="" qg_dir=""
# locate sets path to the covered file of that name, resolving each module once.
locate() { # NAME
	case "$1" in
	coordination/* | device/* | engine/* | host/*) path="$root/$1" ;;
	"$TS_MODULE"/*)
		[ -n "$ts_dir" ] || ts_dir=$(module_dir "$TS_MODULE") || exit 2
		path="$ts_dir/${1#"$TS_MODULE"/}"
		;;
	"$QG_MODULE"/*)
		[ -n "$qg_dir" ] || qg_dir=$(module_dir "$QG_MODULE") || exit 2
		path="$qg_dir/${1#"$QG_MODULE"/}"
		;;
	*) fault "unexpected covered name $1" ;;
	esac
	[ -f "$path" ] || fault "covered file $1 is missing ($path)"
}

# fingerprint_lines prints "<sha256>  <name>" for each covered file.
fingerprint_lines() { # MODEL
	local names name path sum
	names=$(covered_names "$1") || exit 2
	[ -n "$names" ] || fault "$root/formal/$1/README.md lists no covered files"
	while IFS= read -r name; do
		locate "$name"
		sum=$(sha256_of "$path") || fault "cannot hash covered file $name ($path)"
		printf '%s  %s\n' "$sum" "$name"
	done <<<"$names"
}

# check_fingerprint sets stale, saying why, when the model's covered files are not those its README records.
check_fingerprint() { # MODEL
	local readme="$root/formal/$1/README.md" lines got want
	lines=$(fingerprint_lines "$1") || exit 2
	got=$(printf '%s\n' "$lines" | sha256_stdin) || fault "cannot hash the list of covered files of $1"
	want=$(sed -n 's/^Fingerprint: \([0-9a-f]\{64\}\)$/\1/p' "$readme" | head -n 1) || fault "cannot read $readme"
	[ -n "$want" ] || fault "$readme has no 'Fingerprint: <64 hex digits>' line"
	if [ "$got" = "$want" ]; then
		echo "formal fingerprint matches: $got ($1)"
		return 0
	fi
	cat >&2 <<-EOF
		formal staleness: the covered files changed since the fingerprint recorded in $readme
		  expected: $want
		  actual:   $got
		The commit that recorded the expected fingerprint (the last resync):
		  git log -1 -S'Fingerprint: $want' -- ':(top)formal/$1/README.md'
		Review the diff of the covered files since that commit, update the model, and update README.md.
	EOF
	stale=1
}

# check_manifest faults unless the loaded model's model.conf has each of its keys once, each value in its form.
check_manifest() {
	local conf="$root/formal/$model/model.conf"
	[ -f "$conf" ] || fault "no formal/$model/model.conf (every folder of formal/ with a .tla file needs one)"
	awk -v file="formal/$model/model.conf" '
		function bad(message) { printf "FAULT: %s: %s\n", file, message >"/dev/stderr"; failed = 1 }
		# need checks that key is there and each of its words has the form, and returns how many words it has.
		function need(key, form,    word, seen, n, i) {
			if (!(key in value)) { bad("no " key "= line"); return 0 }
			used[key] = 1
			n = split(value[key], word, " ")
			for (i = 1; i <= n; i++) {
				if (word[i] !~ form || word[i] ~ /[.][.]/) bad(key ": cannot read " word[i])
				if (word[i] in seen) bad(key " names " word[i] " twice")
				seen[word[i]] = 1
			}
			return n
		}
		/^[ \t]*$/ { next }
		{
			eq = index($0, "=")
			if (!eq) { bad("line " NR " is not key=value"); next }
			key = substr($0, 1, eq - 1)
			if (key in value) bad("two " key "= lines")
			value[key] = substr($0, eq + 1)
		}
		END {
			name = "^[A-Za-z0-9_]+$"
			cfg = "^[A-Za-z0-9_]+[.]cfg$"
			test = "^[A-Za-z0-9_./-]+:Test[A-Za-z0-9_]*"
			if (need("module", name) != 1) bad("module wants one name")
			if (!need("configs", cfg)) bad("configs wants at least one configuration")
			n = ("configs" in value) ? split(value["configs"], config, " ") : 0
			for (i = 1; i <= n; i++) {
				need("disabled_" config[i], name)
				need("witnesses_" config[i], "^[A-Za-z0-9_]+[.]cfg:1[23]:[A-Za-z0-9_]+$")
			}
			need("wide_configs", cfg)
			edges = need("edges", cfg)
			replay = need("replay", test "$")
			need("traces", test ":[A-Za-z0-9_]+[.]cfg$")
			if ("workers" in value) {
				need("workers", "^[A-Za-z0-9_]+[.]cfg:[1-9][0-9]*$")
				split((("configs" in value) ? value["configs"] : "") " " (("wide_configs" in value) ? value["wide_configs"] : "") \
					" " (("edges" in value) ? value["edges"] : ""), word, " ")
				for (i in word) runs[word[i]] = 1
				n = split(value["workers"], entry, " ")
				for (i = 1; i <= n; i++) {
					sub(/:.*/, "", entry[i])
					if (!(entry[i] in runs)) bad("workers names " entry[i] ", which is not one of configs, wide_configs or edges")
					if (entry[i] in counted) bad("workers names " entry[i] " twice")
					counted[entry[i]] = 1
				}
			}
			if (edges > 1) bad("edges wants one configuration at most")
			if ((edges > 0) != (replay > 0)) bad("edges and replay go together")
			for (key in value) if (!(key in used)) bad("unknown key " key)
			exit failed
		}' "$conf" || exit 2
}

conf_value() { # KEY: the words of the loaded model's KEY, with one space between them
	awk -v key="$1" '{ eq = index($0, "=") }
		eq && substr($0, 1, eq - 1) == key { $0 = substr($0, eq + 1); $1 = $1; print }' "$root/formal/$model/model.conf" ||
		fault "cannot read formal/$model/model.conf"
}

workers_of() { # CONFIG: the TLC workers that model.conf gives it
	local entry listed
	listed=$(conf_value workers) || exit 2
	for entry in $listed; do
		if [ "${entry%:*}" = "$1" ]; then
			echo "${entry#*:}"
			return 0
		fi
	done
	echo 1
}

# next_steps prints the names of the steps in the module's Next. It faults on a Next that is more than a disjunction of
# steps, each possibly under \E.
next_steps() {
	awk -v where="formal/$model/$module.tla" '
		function bad(message) { printf "FAULT: %s: %s\n", where, message >"/dev/stderr"; exit 2 }
		# code drops the comments and the text of strings from a line; depth counts block comments left open.
		function code(line,    out, i, c, two, string) {
			for (i = 1; i <= length(line); i++) {
				c = substr(line, i, 1)
				two = substr(line, i, 2)
				if (depth) {
					if (two == "*)") { depth--; i++ } else if (two == "(*") { depth++; i++ }
				} else if (string) {
					if (c == "\\") i++
					else if (c == "\"") { string = 0; out = out c }
				} else if (two == "(*") { depth++; i++; out = out " " }
				else if (two == "\\*") break
				else { if (c == "\"") string = 1; out = out c }
			}
			return out
		}
		# past returns the index after the first stop that no bracket encloses, or with stop "" after the bracket that
		# closes the one at i.
		function past(i, stop,    c, two, open) {
			for (; i <= length(body); i++) {
				c = substr(body, i, 1)
				two = substr(body, i, 2)
				if (two == "<<") { open++; i++ }
				else if (two == ">>") { open--; i++ }
				else if (index("([{", c)) open++
				else if (index(")]}", c)) { open--; if (stop == "" && !open) return i + 1 }
				else if (c == stop && !open) return i + 1
			}
			bad("cannot read Next: it ends inside " (stop == "" ? "brackets" : "a quantifier"))
		}
		{
			line = code($0)
			if (!found && line ~ /^Next[ \t]*==/) {
				sub(/^Next[ \t]*==/, "", line)
				found = inside = 1
				body = line
			} else if (inside) {
				if (line ~ /^[^ \t\r\\]/) inside = 0
				else body = body " " line
			}
		}
		END {
			if (!found) bad("no definition of Next")
			for (i = 1; i <= length(body); ) {
				rest = substr(body, i)
				c = substr(rest, 1, 1)
				two = substr(rest, 1, 2)
				if (match(rest, /^[ \t\r]+/)) i += RLENGTH
				else if (two == "\\/") i += 2
				else if (two == "\\E") i = past(i + 2, ":")
				else if (match(rest, /^[A-Za-z0-9_]+/)) {
					name = substr(rest, 1, RLENGTH)
					if (name ~ /^(UNCHANGED|IF|CASE|LET|ENABLED|CHOOSE|TRUE|FALSE)$/) bad("Next is not a list of steps: it holds " name)
					if (!(name in seen)) { seen[name] = 1; steps = steps (steps == "" ? "" : " ") name }
					i += RLENGTH
					if (match(substr(body, i), /^[ \t\r]*[(]/)) i = past(i + RLENGTH - 1, "")
				} else if (c == "(") { open++; i++ }
				else if (c == ")" && open) { open--; i++ }
				else bad("Next is not a list of steps at: " substr(rest, 1, 40))
			}
			if (open || steps == "") bad("Next is not a list of steps")
			print steps
		}' "$root/formal/$model/$module.tla"
}

# load_model reads a model's manifest and Next, and faults on a name that does not fit the folder or Next.
load_model() { # NAME
	local file files entry step listed
	model=$1
	check_manifest
	module=$(conf_value module)
	configs=$(conf_value configs)
	wide=$(conf_value wide_configs)
	edges=$(conf_value edges)
	replay=$(conf_value replay)
	traces=$(conf_value traces)

	files="$module.tla $configs $wide $edges"
	for file in $configs; do
		listed=$(conf_value "witnesses_$file") || exit 2
		for entry in $listed; do files="$files ${entry%%:*}"; done
	done
	for entry in $traces; do files="$files ${entry##*:}"; done
	[ -z "$edges" ] || files="$files ${module}Edges.tla"
	[ -z "$traces" ] || files="$files ${module}Trace.tla"
	for file in $files; do
		[ -f "$root/formal/$model/$file" ] || fault "formal/$model has no $file, which its model.conf needs"
	done

	steps=$(next_steps) || exit 2
	for file in $configs; do
		listed=$(conf_value "disabled_$file") || exit 2
		for step in $listed; do
			has_word "$steps" "$step" || fault "formal/$model/model.conf: disabled_$file names $step, which is not a step of Next"
		done
	done
}

# check_enabled faults when every configuration of the loaded model disables some step of Next.
check_enabled() {
	local step config off never=""
	for step in $steps; do
		for config in $configs; do
			off=$(conf_value "disabled_$config") || exit 2
			has_word "$off" "$step" || continue 2
		done
		never="$never $step"
	done
	[ -z "$never" ] || fault "formal/$model: no configuration enables these steps of Next:$never"
}

# prepare makes rundir a new folder with the loaded model, its configurations and its generated tables: TLC resolves
# EXTENDS there, and TLC 1.7.4 does not open a configuration named by an absolute path outside the model's folder.
prepare() {
	local names name path
	rundir=$(mktemp -d "$work/run.XXXXXX") || fault "cannot make a folder for $model"
	cp "$root/formal/$model"/*.tla "$root/formal/$model"/*.cfg "$rundir/" || fault "cannot copy formal/$model to $rundir"
	names=$(covered_names "$model") || exit 2
	while IFS= read -r name; do
		case "$name" in
		*.tla)
			locate "$name"
			[ ! -e "$rundir/${name##*/}" ] || fault "formal/$model has two modules named ${name##*/}"
			cp "$path" "$rundir/" || fault "cannot copy $name to $rundir"
			;;
		esac
	done <<<"$names"
}

tlc_workers=1 # a call that wants more sets it for itself alone: tlc_workers=N tlc ...
tlc() { # FOLDER CONFIG MODULE.tla [TLC option ...]: TLC's output and status
	local dir=$1 config=$2 spec=$3 meta
	shift 3
	meta=$(mktemp -d "$work/states.XXXXXX") || fault "cannot make a folder for TLC's states"
	# No checkpoints: the folder goes when the script exits, so no run resumes from one, and without them TLC
	# deletes the files of its queue once it has read them.
	(cd "$dir" && java -cp "$jar" tlc2.TLC -workers "$tlc_workers" -lncheck final -checkpoint 0 "$@" \
		-metadir "$meta/states" -config "$config" "$spec" 2>&1)
}

# check_coverage reads TLC's last coverage block: a step of Next that TLC does not count never happened. TLC does not
# split a quantifier over a set that depends on the state. It counts that part of Next under the name Next and says
# where the part is in the module, and the one step written there gets the count.
check_coverage() { # CONFIG OUTPUT
	local disabled
	disabled=$(conf_value "disabled_$1")
	awk -v steps="$steps" -v disabled="$disabled" -v module="$module" -v where="$model ($1)" '
		function bad(message) { printf "FAULT: coverage of %s: %s\n", where, message >"/dev/stderr"; failed = 1 }
		# step_at returns the step that a line of TLC under the name Next counts, or "" after a fault.
		function step_at(line,    at, row, part, place, word, n, i, held, found, names) {
			place = steps
			if (match(line, /\([0-9]+ [0-9]+ [0-9]+ [0-9]+\)>/)) {
				split(substr(line, RSTART + 1, RLENGTH - 3), at, " ")
				place = ""
				for (row = at[1] + 0; row <= at[3] + 0; row++) {
					part = text[row]
					if (row == at[3] + 0) part = substr(part, 1, at[4])
					if (row == at[1] + 0) part = substr(part, at[2])
					sub(/\\\*.*/, "", part)
					place = place " " part
				}
				if (index(line, " of module " module " ") == 0 || place !~ /^ *\\E/) {
					bad("cannot find the part of Next that TLC counts in the line " line)
					return ""
				}
			}
			n = split(place, word, /[^A-Za-z0-9_]+/)
			for (i = 1; i <= n; i++)
				if ((word[i] in listed) && !(word[i] in held)) {
					held[word[i]] = 1
					found++
					names = names " " word[i]
				}
			if (found == 1) return substr(names, 2)
			if (!found) bad("no step of Next is in the part that TLC counts in the line " line)
			else bad("TLC counts these steps together:" names " (a quantifier over a set that depends on the state holds one step)")
			return ""
		}
		BEGIN { n = split(steps, step, " "); for (i = 1; i <= n; i++) listed[step[i]] = 1 }
		# The first file is the module of Next.
		NR == FNR { text[FNR] = $0; next }
		/^The coverage statistics/ { split("", total); split("", unread); inside = 1; complete = 0; next }
		/^End of statistics([.]| [(]please note )/ { if (inside) complete = 1; inside = 0; next }
		inside && /^</ {
			if ($0 !~ /^<[A-Za-z0-9_]+ line [0-9]+, col [0-9]+ to line [0-9]+, col [0-9]+ of module [A-Za-z0-9_]+( \([0-9 ]+\))?>(: [0-9]+:[0-9]+)?$/)
				unread[$0] = 1
			else if ($0 ~ />: [0-9]+:[0-9]+$/) {
				n = split($0, part, ":")
				name = substr($1, 2)
				if (name == "Next") name = step_at($0)
				if (name != "") total[name] += part[n]
			}
		}
		END {
			if (!complete) bad("TLC printed no complete coverage block")
			n = split(steps, step, " ")
			m = split(disabled, declared, " ")
			for (i = 1; i <= m; i++) off[declared[i]] = 1
			for (line in unread) bad("cannot read the line " line)
			for (s in total)
				if (!(s in listed) && s !~ /Init$/)
					bad("TLC lists " s ", which is not a step of Next (a condition written in Next, or an operator that groups steps)")
			for (i = 1; i <= n; i++) {
				s = step[i]
				if (s in off) { if (total[s] + 0 > 0) bad("step " s " is declared disabled and happens") }
				else if (!(total[s] + 0 > 0)) bad("step " s " never happens")
			}
			exit failed
		}' "$root/formal/$model/$module.tla" "$2" || exit 2
	echo "coverage: $model ($1): every step of Next happens but the disabled: ${disabled:-none}"
}

properties_of() { # CONFIG: the names under its PROPERTY and PROPERTIES
	awk '{
		sub(/\\\*.*/, "")
		for (i = 1; i <= NF; i++) {
			if ($i == "PROPERTY" || $i == "PROPERTIES") on = 1
			else if ($i ~ /^(SPECIFICATION|INIT|NEXT|INVARIANT|INVARIANTS|CONSTANT|CONSTANTS|CONSTRAINT|CONSTRAINTS|ACTION_CONSTRAINT|ACTION_CONSTRAINTS|SYMMETRY|VIEW|CHECK_DEADLOCK|POSTCONDITION|ALIAS)$/) on = 0
			else if (on) print $i
		}
	}' "$1"
}

# run_witness runs a configuration in rundir that must fail: exit 12 on the named invariant, or 13 on the named
# property. TLC does not name a violated temporal property, so its configuration holds that property alone.
run_witness() { # CONFIG:EXIT:NAME
	local config=${1%%:*} name=${1##*:} want=${1#*:} out rc found=0
	want=${want%:*}
	out=$(mktemp "$work/witness.XXXXXX") || fault "cannot make a file for TLC's output"
	if tlc "$rundir" "$config" "$module.tla" >"$out"; then rc=0; else rc=$?; fi
	if [ "$rc" = "$want" ]; then
		if [ "$want" = 12 ]; then
			if grep -qxF "Error: Invariant $name is violated." "$out"; then found=1; fi
		elif grep -qxF "Error: Action property $name is violated." "$out"; then
			found=1
		elif grep -qxF 'Error: Temporal properties were violated.' "$out" && [ "$(properties_of "$rundir/$config")" = "$name" ]; then
			found=1
		fi
	fi
	if [ "$found" != 1 ]; then
		cat "$out"
		fault "witness $config of $model: TLC exit $rc, expected exit $want on $name"
	fi
	echo "witness: $model ($config) exit $rc on $name"
}

go_test() { # PACKAGE TEST VARIABLE VALUE: TEST runs with VARIABLE=VALUE, and it must run, pass and skip nothing
	local pkg=$1 test=$2 dir=$root sub=$1 prefix="" copy source out
	case "$pkg" in
	"$TS_MODULE" | "$TS_MODULE"/*) prefix=$TS_MODULE ;;
	"$QG_MODULE" | "$QG_MODULE"/*) prefix=$QG_MODULE ;;
	esac
	if [ -n "$prefix" ]; then
		copy="$work/module-${prefix##*/}"
		if [ ! -d "$copy" ]; then
			source=$(module_dir "$prefix") || exit 2
			{ cp -R "$source" "$copy" && chmod -R u+w "$copy"; } || fault "cannot copy the module $prefix"
		fi
		dir=$copy
		sub=${pkg#"$prefix"}
		sub=${sub#/}
	fi
	[ -d "$dir/${sub:-.}" ] || fault "no package $pkg"
	command -v go >/dev/null 2>&1 || fault "go is not installed (replay and trace tests need it)"
	out=$(mktemp "$work/test.XXXXXX") || fault "cannot make a file for the test's output"
	(cd "$dir" && env "$3=$4" go test -trimpath -count=1 -timeout 20m -run "^$test\$" -v "./${sub:-.}" 2>&1) |
		tee "$out" || failed "$pkg $test did not pass"
	if grep -qE '^[[:space:]]*--- SKIP:' "$out"; then fault "$pkg $test skipped"; fi
	grep -q "^--- PASS: $test (" "$out" || fault "$pkg has no test $test that ran"
}

check_trace() { # CONFIG FOLDER: TLC accepts the trace that the test wrote for CONFIG into FOLDER
	local config=$1 data="$2/${1%.cfg}/TraceData.tla" out rc
	[ -f "$data" ] || failed "the test wrote no ${config%.cfg}/TraceData.tla"
	prepare
	cp "$data" "$rundir/" || fault "cannot copy the trace of $config"
	out=$(mktemp "$work/trace.XXXXXX") || fault "cannot make a file for TLC's output"
	if tlc "$rundir" "$config" "${module}Trace.tla" >"$out"; then rc=0; else rc=$?; fi
	if [ "$rc" != 12 ] || ! grep -qxF 'Error: Invariant TraceNotDone is violated.' "$out"; then
		cat "$out"
		failed "TLC did not accept the trace of $config (exit $rc)"
	fi
	echo "trace accepted: $model ($config)"
}

# run_code_ties replays TLC's edges on the code, and has TLC accept the runs that the tests record.
run_code_ties() {
	local graph entry other key ran=" " folder workers
	if [ -n "$replay" ]; then
		workers=$(workers_of "$edges") || exit 2
		echo "== $model ($edges, edges)"
		prepare
		graph="$work/edges-$model.txt"
		tlc_workers=$workers tlc "$rundir" "$edges" "${module}Edges.tla" >"$graph" || {
			local rc=$?
			tail -n 40 "$graph"
			exit "$rc"
		}
		# The replay test judges whether the search finished; this line only reports its size.
		grep 'states generated' "$graph" | tail -n 1 || true
		for entry in $replay; do
			go_test "${entry%:*}" "${entry##*:}" SHUNPIKE_FORMAL_GRAPH "$graph"
		done
		rm -f "$graph"
	fi
	for entry in $traces; do
		key=${entry%:*}
		! has_word "$ran" "$key" || continue
		ran="$ran$key "
		folder=$(mktemp -d "$work/traces.XXXXXX") || fault "cannot make a folder for the traces"
		echo "== $model (traces of $key)"
		go_test "${key%:*}" "${key##*:}" SHUNPIKE_FORMAL_TRACES "$folder"
		for other in $traces; do
			if [ "${other%:*}" = "$key" ]; then check_trace "${other##*:}" "$folder"; fi
		done
	done
}

run_config() { # CONFIG: the code ties for edges; else TLC, and for one of configs the coverage and the witnesses
	local config=$1 out rc witness listed workers
	if [ "$config" = "$edges" ]; then
		run_code_ties
		return
	fi
	prepare
	workers=$(workers_of "$config") || exit 2
	echo "== $model ($config)"
	out=$(mktemp "$work/tlc.XXXXXX") || fault "cannot make a file for TLC's output"
	set --
	if has_word "$configs" "$config"; then set -- -coverage 1; fi
	if tlc_workers=$workers tlc "$rundir" "$config" "$module.tla" "$@" | tee "$out"; then rc=0; else rc=$?; fi
	[ "$rc" = 0 ] || exit "$rc"
	grep -qE '^[1-9][0-9]* states generated, [1-9][0-9]* distinct states found' "$out" ||
		fault "$model ($config): TLC searched nothing: its summary names no distinct state"
	has_word "$configs" "$config" || return 0
	check_coverage "$config" "$out"
	listed=$(conf_value "witnesses_$config") || exit 2
	for witness in $listed; do
		run_witness "$witness"
	done
	# A model without edges has no job of its own for its traces.
	if [ -z "$edges" ] && [ "$config" = "${configs%% *}" ]; then run_code_ties; fi
}

action="" model_arg="" cfg="" only_listed=0 wide_run=0 jar_arg="" jar_out=""
set_action() { # NAME
	[ -z "$action" ] || fault "--$action and --$1 do not go together"
	action=$1
}
while [ $# -gt 0 ]; do
	case "$1" in
	--model | --config | --jar | --fetch-jar)
		{ [ $# -ge 2 ] && [ -n "$2" ]; } || fault "$1 needs a value"
		case "$1" in
		--model) model_arg=$2 ;;
		--jar) jar_arg=$2 ;;
		--fetch-jar)
			set_action fetch-jar
			jar_out=$2
			;;
		--config)
			[ -z "$cfg" ] || fault "more than one configuration: $cfg and $2"
			cfg=$2
			only_listed=1
			;;
		esac
		shift
		;;
	--wide) wide_run=1 ;;
	--fingerprint | --list-jobs-json | --print-jar) set_action "${1#--}" ;;
	-*) fault "unknown option $1" ;;
	*)
		[ -z "$cfg" ] || fault "more than one configuration: $cfg and $1"
		cfg=$1
		;;
	esac
	shift
done
action=${action:-run}

case "$action" in
run) ;;
list-jobs-json) [ -z "$cfg$jar_arg" ] || fault "--$action takes no configuration or --jar" ;;
*) { [ -z "$cfg$jar_arg" ] && [ "$wide_run" = 0 ]; } || fault "--$action takes no configuration, --wide or --jar" ;;
esac
case "$action" in
fingerprint) [ -n "$model_arg" ] || fault "--fingerprint needs --model NAME" ;;
run) ;;
*) [ -z "$model_arg" ] || fault "--$action takes no --model" ;;
esac
if [ -n "$model_arg" ]; then
	{ valid_name "$model_arg" && [ -d "$root/formal/$model_arg" ]; } || fault "no model $model_arg (no folder formal/$model_arg)"
else
	[ -z "$cfg" ] || fault "a configuration needs --model NAME"
	[ "$wide_run" = 0 ] || [ "$action" = list-jobs-json ] || fault "--wide needs --model NAME"
fi
if [ -n "$cfg" ]; then
	[ "$wide_run" = 0 ] || fault "--wide takes no configuration"
	form='^[A-Za-z0-9_.-]+\.cfg$'
	[[ $cfg =~ $form ]] || fault "$cfg is not the name of a .cfg file in the model's folder"
fi

if [ "$action" = fingerprint ]; then
	lines=$(fingerprint_lines "$model_arg") || exit 2
	printf '%s\n' "$lines"
	got=$(printf '%s\n' "$lines" | sha256_stdin) || fault "cannot hash the list of covered files of $model_arg"
	echo "Fingerprint: $got"
	exit 0
fi

if [ "$action" = list-jobs-json ]; then
	models=$(list_models) || exit 2
	json="" searches=""
	for m in $models; do
		load_model "$m"
		check_enabled
		for c in $configs $edges; do
			json="$json,{\"model\":\"$model\",\"config\":\"$c\"}"
		done
		[ "$wide_run" = 1 ] || continue
		for c in $wide; do
			searches="$searches,{\"model\":\"$model\",\"config\":\"$c\",\"wide\":true}"
		done
	done
	# The release searches come first, so that the longest of them start early.
	json=$searches$json
	printf '[%s]\n' "${json#,}"
	exit 0
fi

work=$(mktemp -d) || fault "cannot make a folder to work in"
trap 'rm -rf "$work"' EXIT

if [ "$action" = print-jar ]; then
	fetch_jar "$work/tla2tools.jar" || fault "the download of $TLC_URL failed"
	echo "url=$TLC_URL"
	size=$(wc -c <"$work/tla2tools.jar" | tr -d ' ') || fault "cannot read the downloaded jar"
	sum=$(sha256_of "$work/tla2tools.jar") || fault "cannot hash the downloaded jar"
	echo "bytes=$size"
	echo "sha256=$sum"
	jar_manifest_of "$work/tla2tools.jar"
	exit 0
fi

if [ "$action" = fetch-jar ]; then
	fetch_jar "$work/tla2tools.jar" || fault "the download of $TLC_URL failed"
	verify_jar "$work/tla2tools.jar"
	cp "$work/tla2tools.jar" "$jar_out" || fault "cannot write $jar_out"
	exit 0
fi

if [ -n "$model_arg" ]; then
	models=$model_arg
else
	models=$(list_models) || exit 2
fi

# Every model is read and every fingerprint compared before the TLC jar is downloaded.
for m in $models; do
	load_model "$m"
	if [ -z "$cfg" ] && [ "$wide_run" = 0 ]; then check_enabled; fi
done
if [ -n "$cfg" ]; then
	[ -f "$root/formal/$model/$cfg" ] || fault "no configuration $root/formal/$model/$cfg"
	[ "$only_listed" = 0 ] || has_word "$configs $edges $wide" "$cfg" ||
		fault "--config takes one of configs, edges or wide_configs ($configs $edges $wide), not $cfg"
fi
stale=0
for m in $models; do
	check_fingerprint "$m"
done
[ "$stale" = 0 ] || exit 3
if [ "$wide_run" = 1 ] && [ -z "$wide" ]; then
	echo "$model has no wide configuration"
	exit 0
fi

if [ -n "$jar_arg" ]; then
	# TLC runs in another folder, so the path is made absolute.
	case "$jar_arg" in
	/*) jar=$jar_arg ;;
	*) jar=$PWD/$jar_arg ;;
	esac
else
	jar="$work/tla2tools.jar"
	fetch_jar "$jar" || fault "the download of $TLC_URL failed"
fi
verify_jar "$jar"

command -v java >/dev/null 2>&1 || fault "java is not installed (TLC needs Java 11 or newer)"
# Java says "Picked up JAVA_TOOL_OPTIONS: ..." before its version where that variable is set.
java -version 2>&1 | awk '!/^Picked up / && !seen++'

for m in $models; do
	load_model "$m"
	if [ "$wide_run" = 1 ]; then
		for c in $wide; do
			run_config "$c"
		done
	elif [ -n "$cfg" ]; then
		run_config "$cfg"
	else
		for c in $configs $edges; do
			run_config "$c"
		done
	fi
done
