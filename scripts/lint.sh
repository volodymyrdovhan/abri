#!/bin/sh
# Lints the packages given for Linux, where the dev container runs, and for macOS, so files that
# build on macOS only are checked too. Both runs always happen; either failing fails the script.
set -eu

status=0
for os in linux darwin; do
	echo "lint: GOOS=$os"
	GOOS=$os golangci-lint run "$@" || status=1
done
exit "$status"
