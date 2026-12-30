#!/bin/sh
# Test scripts/release-check.sh (spec FR-702, SC-701): malformed tags, a valid tag, a tag on an older
# main commit and one off main. Run it in the dev container: make release-check-test.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
script="$here/release-check.sh"
tip=0123456789abcdef0123456789abcdef01234567
older=89abcdef0123456789abcdef0123456789abcdef
work=$(mktemp -d)
failures=0

bad() {
	failures=$((failures + 1))
	echo "release-check_test: FAIL: $*" >&2
}

accepts() {
	label=$1
	tag=$2
	want=$3
	if ! out=$(sh "$script" "$tag" "$tip" "$tip" 2>"$work/err"); then
		bad "$label: refused ($(cat "$work/err"))"
		return
	fi
	[ "$out" = "$want" ] || bad "$label: printed $out, want $want"
}

refuses() {
	label=$1
	shift
	if sh "$script" "$@" >"$work/out" 2>"$work/err"; then
		bad "$label: accepted, want a refusal"
		return
	fi
	[ ! -s "$work/out" ] || bad "$label: printed output on refusal"
}

accepts "a release candidate" v0.1.0-rc.2 "version=0.1.0-rc.2
stamp=0.1.0-rc.2+0123456789ab
prerelease=true"
accepts "a release" v1.20.3 "version=1.20.3
stamp=1.20.3+0123456789ab
prerelease=false"

for tag in v0.1 0.1.0 v0.1.0-rc.0 v0.1.0-rc v0.1.0-beta.1 v01.2.3 v1.02.3 v1.2.3-rc.01 'v1.2.3 ' ' v1.2.3' 'v1.2.3;echo' 'v1.2.3$(id)' 'v1.2.3-rc.1-extra' V1.2.3 v1.2.3+meta ''; do
	refuses "tag [$tag]" "$tag" "$tip" "$tip"
done

refuses "a tag on an older main commit" v0.1.0-rc.2 "$older" "$tip"
refuses "a tag off main" v0.1.0-rc.2 fedcba9876543210fedcba9876543210fedcba98 "$tip"
refuses "a short commit" v0.1.0-rc.2 0123456 0123456
refuses "an upper-case commit" v0.1.0-rc.2 0123456789ABCDEF0123456789ABCDEF01234567 0123456789ABCDEF0123456789ABCDEF01234567
refuses "too few arguments" v0.1.0-rc.2 "$tip"
refuses "no arguments"

if [ "$failures" -ne 0 ]; then
	echo "release-check_test: $failures failure(s)" >&2
	exit 1
fi
echo "release-check_test: all checks passed"
