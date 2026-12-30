#!/bin/sh
# Runs the darwin test binaries `make test-darwin` built in the container, each from its package
# directory as `go test` would, and stops at the first failure. Runs on the macOS host.
set -eu

bindir=$(cd "$1" && pwd)
root=$(pwd)
count=0
while read -r name dir; do
	echo "== $dir"
	(cd "$root/$dir" && "$bindir/$name.test" -test.count=1) || {
		echo "test-darwin: $dir failed" >&2
		exit 1
	}
	count=$((count + 1))
done <"$bindir/manifest"
echo "test-darwin: $count packages passed"
