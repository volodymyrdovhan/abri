#!/bin/sh
# Generate and check THIRD_PARTY_NOTICES from the modules linked into a Go binary (spec FR-706).
#
#   notices.sh [--release] generate BINARY > FILE   write the notices for the binary
#   notices.sh [--release] check BINARY FILE        fail unless FILE is what generate would write
#
# The modules come from `go version -m` of the binary, so a module that is in go.mod but not linked
# is not listed. Each module's licence text (and NOTICE text, which the Apache licence asks to be
# kept) is copied from the module cache; the Go toolchain's licence comes first. Nothing is
# downloaded: a module missing from the cache is an error. With --release a module replaced by a
# local directory is an error, since a release build has none. Run it in the dev container.
# The script deletes nothing; its working folder is in the container's temporary area.
set -eu

# Offline: the module cache is the only source.
GOPROXY=off
GOFLAGS=-mod=mod
export GOPROXY GOFLAGS

tab=$(printf '\t')
release=0
if [ "${1:-}" = "--release" ]; then
	release=1
	shift
fi

fail() {
	echo "notices.sh: $*" >&2
	exit 1
}

usage() {
	echo "usage: notices.sh [--release] generate BINARY | check BINARY FILE" >&2
	exit 2
}

# modules prints one line per linked module, sorted: path, version, replacement path, replacement
# version ("-" where there is none; a replacement version of "(devel)" is a local directory).
modules() {
	info=$(go version -m "$1" 2>/dev/null) || fail "$1 is not a Go binary with build information"
	printf '%s\n' "$info" | awk -F'\t' '
		function flush() { if (have) print path "\t" ver "\t" rp "\t" rv; have = 0 }
		$2 == "dep" { flush(); path = $3; ver = $4; rp = "-"; rv = "-"; have = 1 }
		$2 == "=>" && have { rp = $3; rv = ($4 == "" ? "-" : $4) }
		END { flush() }
	' | LC_ALL=C sort
}

# module_dir prints the directory that holds a module's files.
module_dir() {
	if [ "$3" = "-" ]; then
		target="$1@$2"
	elif [ "$4" = "(devel)" ]; then
		[ "$release" -eq 0 ] || fail "$1 is replaced by the local directory $3, and a release build has none"
		[ -d "$3" ] || fail "the local directory $3 that replaces $1 does not exist"
		printf '%s\n' "$3"
		return
	else
		target="$3@$4"
	fi
	go list -m -f '{{.Dir}}' "$target" 2>/dev/null || fail "$target is not in the module cache"
}

# first_file prints the first of the named files that exists in the directory.
first_file() {
	dir=$1
	shift
	for name in "$@"; do
		if [ -f "$dir/$name" ]; then
			printf '%s\n' "$dir/$name"
			return 0
		fi
	done
	return 1
}

section() {
	printf '=== %s ===\n\n' "$1"
	cat "$2"
	printf '\n'
}

generate() {
	binary=$1
	listing=$(modules "$binary")
	goversion=$(go version -m "$binary" | awk 'NR == 1 { print $2 }')
	printf 'Abri third-party notices\n\n'
	printf 'Abri is licensed under the Apache License 2.0 (see LICENSE). It links the Go standard\n'
	printf 'library and the modules below, each under its own licence, reproduced here.\n\n'
	section "Go standard library and toolchain ($goversion)" "$(go env GOROOT)/LICENSE"
	while IFS=$tab read -r path ver rp rv; do
		[ -n "$path" ] || continue
		dir=$(module_dir "$path" "$ver" "$rp" "$rv")
		licence=$(first_file "$dir" LICENSE LICENSE.txt LICENSE.md LICENCE COPYING) || fail "$path $ver has no licence file"
		title="$path $ver"
		if [ "$rp" != "-" ]; then
			if [ "$rv" = "(devel)" ]; then
				title="$title (replaced by the local directory $rp)"
			else
				title="$title (replaced by $rp $rv)"
			fi
		fi
		section "$title" "$licence"
		if notice=$(first_file "$dir" NOTICE NOTICE.txt NOTICE.md); then
			section "$title, NOTICE" "$notice"
		fi
	done <<EOF
$listing
EOF
}

headers() { grep '^=== ' "$1" | LC_ALL=C sort; }

check() {
	binary=$1
	file=$2
	[ -f "$file" ] || fail "$file does not exist; write it with: make notices"
	work=$(mktemp -d)
	generate "$binary" >"$work/new"
	if cmp -s "$work/new" "$file"; then
		return 0
	fi
	headers "$file" >"$work/have"
	headers "$work/new" >"$work/want"
	gone=$(comm -23 "$work/have" "$work/want")
	added=$(comm -13 "$work/have" "$work/want")
	[ -z "$gone" ] || printf 'in the notices but no longer linked:\n%s\n' "$gone" >&2
	[ -z "$added" ] || printf 'linked but not in the notices:\n%s\n' "$added" >&2
	if [ -z "$gone" ] && [ -z "$added" ]; then
		echo "the modules match; a licence text or the Go version changed" >&2
		diff "$file" "$work/new" | head -n 20 >&2 || true
	fi
	fail "$file is out of date; regenerate it with: make notices"
}

[ "$#" -ge 1 ] || usage
command=$1
shift
case "$command" in
generate)
	[ "$#" -eq 1 ] || usage
	generate "$1"
	;;
check)
	[ "$#" -eq 2 ] || usage
	check "$1" "$2"
	;;
*) usage ;;
esac
