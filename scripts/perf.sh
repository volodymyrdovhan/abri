#!/bin/sh
# Time `abri scan` on the generated performance fixture (spec FR-605, SC-605): one warm run, then
# five timed runs. It prints each time, the best and the median, and fails when the best is 5.00
# seconds or more. HOME points into the fixture folder, so the scan never sees the real home. The
# script deletes nothing; the folder is left for the maintainer to move to the Trash.
#
# Usage: sh scripts/perf.sh <binary> <folder>
set -eu

if [ "$#" -ne 2 ]; then
	echo "usage: perf.sh <binary> <folder>" >&2
	exit 2
fi
binary=$1
folder=$2
home="$folder/user"
if [ ! -x "$binary" ] || [ ! -d "$home/.claude" ]; then
	echo "perf.sh: $binary must be the abri binary and $folder a generated fixture folder" >&2
	exit 2
fi

# A clean environment: only HOME, so the scan sees nothing of the maintainer's PATH or
# CLAUDE_CONFIG_DIR.
scan() {
	env -i HOME="$home" PATH=/usr/bin:/bin /usr/bin/time -p sh -c '"$0" "$@" >/dev/null 2>&1' "$binary" scan --no-snapshot \
		--config-dir "$home/.claude" \
		--project "$home/projects/p1" --project "$home/projects/p2" --project "$home/projects/p3" \
		--project "$home/projects/p4" --project "$home/projects/p5"
}

scan 2>/dev/null
times="$folder/times.txt"
: >"$times"
for run in 1 2 3 4 5; do
	seconds=$(scan 2>&1 | awk '$1 == "real" { print $2 }')
	echo "run $run: $seconds s"
	echo "$seconds" >>"$times"
done
best=$(sort -n "$times" | head -n 1)
median=$(sort -n "$times" | sed -n 3p)
echo "best $best s, median $median s (fixture: $folder)"
if awk -v best="$best" 'BEGIN { exit !(best >= 5.00) }'; then
	echo "perf.sh: the best run took 5.00 s or more" >&2
	exit 1
fi
