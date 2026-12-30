#!/bin/sh
# Test scripts/notices.sh on small fixture programs (spec FR-706, SC-704). Three fixture programs
# link local fixture modules: p1 links a and b, p2 links a and c, p3 links a and d, and d has no
# licence file. Nothing is downloaded. Run it in the dev container: make notices-test.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
script="$here/notices.sh"
work=$(mktemp -d)
cp -R "$here/testdata/notices/." "$work/"
GOPROXY=off
GOFLAGS=-mod=mod
export GOPROXY GOFLAGS

failures=0
note() { echo "notices_test: $*"; }
bad() {
	failures=$((failures + 1))
	echo "notices_test: FAIL: $*" >&2
}

# build compiles a fixture program the way a release is built.
build() {
	(cd "$work/$1" && CGO_ENABLED=0 go build -o "$work/$1.bin" .) || bad "could not build $1"
}
for program in p1 p2 p3; do build "$program"; done

# in_program runs the script from a fixture program's folder, where its local replacements resolve.
in_program() {
	program=$1
	shift
	(cd "$work/$program" && sh "$script" "$@")
}

# expect_fail runs a command that must fail and must say something that contains each argument
# after the first (the first is a label).
expect_fail() {
	label=$1
	shift
	if "$@" >"$work/out" 2>"$work/err"; then
		bad "$label: succeeded, want a failure"
		return
	fi
}
mentions() {
	label=$1
	shift
	for text in "$@"; do
		grep -qF -- "$text" "$work/err" || bad "$label: the message does not mention $text: $(cat "$work/err")"
	done
}

# 1. Notices generated from p1 hold the Go licence, both modules and a's NOTICE text.
in_program p1 generate "$work/p1.bin" >"$work/p1.notices" 2>"$work/err" || bad "generate p1 failed: $(cat "$work/err")"
for text in "=== Go standard library and toolchain (go" "=== example.test/a v0.0.0 (replaced by the local directory ../a) ===" \
	"=== example.test/a v0.0.0 (replaced by the local directory ../a), NOTICE ===" "=== example.test/b v0.0.0 (replaced by the local directory ../b) ===" \
	"Fixture licence text for module a." "Fixture notice text for module a." "Fixture licence text for module b."; do
	grep -qF -- "$text" "$work/p1.notices" || bad "the notices for p1 lack: $text"
done
if grep -qF "example.test/c" "$work/p1.notices"; then bad "the notices for p1 name a module p1 does not link"; fi

# 2. The same binary passes its own check.
in_program p1 check "$work/p1.bin" "$work/p1.notices" >/dev/null 2>"$work/err" || bad "check p1 against its own notices failed: $(cat "$work/err")"

# 3. A binary with b removed and c added fails and names both.
expect_fail "p2 against the notices of p1" in_program p2 check "$work/p2.bin" "$work/p1.notices"
mentions "p2 against the notices of p1" "no longer linked" "example.test/b" "linked but not in the notices" "example.test/c" "make notices"

# 4. A changed licence text fails and says the modules match.
cp "$work/p1.notices" "$work/p1.changed"
echo "an extra line" >>"$work/p1.changed"
expect_fail "changed text" in_program p1 check "$work/p1.bin" "$work/p1.changed"
mentions "changed text" "the modules match" "make notices"

# 5. A missing notices file fails.
expect_fail "missing file" in_program p1 check "$work/p1.bin" "$work/absent"
mentions "missing file" "does not exist" "make notices"

# 6. A module without a licence file fails generation and is named.
expect_fail "module without a licence" in_program p3 generate "$work/p3.bin"
mentions "module without a licence" "example.test/d" "no licence file"

# 7. Release mode refuses a local replacement.
expect_fail "release mode" in_program p1 --release generate "$work/p1.bin"
mentions "release mode" "example.test/a" "local directory" "a release build has none"

# 8. A file that is not a Go binary is refused.
expect_fail "not a Go binary" in_program p1 generate "$script"
mentions "not a Go binary" "not a Go binary"

if [ "$failures" -ne 0 ]; then
	echo "notices_test: $failures failure(s)" >&2
	exit 1
fi
note "all checks passed"
