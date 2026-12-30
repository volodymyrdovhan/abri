#!/bin/sh
# Prove the scan needs no network and starts no process (spec FR-606, SC-606). It runs the scan of
# the generated fixture unrestricted and under a sandbox profile that kills a process (SIGKILL) as
# soon as it tries either, and passes only when each probe (one operation) succeeds without the
# sandbox and is killed under it, both scans exit 0, the sandboxed scan wrote its snapshot and report,
# and the two JSON reports are equal apart from the scan time. diff, version and a scan with proxy,
# registry and index variables survive too, as does --check-latest answered no; answered yes, on a
# fixture with one made-up name, it prints the name and is killed. It does not read the system
# log: macOS 27 writes no entry for these denials. The script deletes nothing; the folder is left
# for the maintainer to move to the Trash.
#
# Usage: sh scripts/verify-offline.sh <binary> <folder> [profile]
# The profile defaults to scripts/offline.sb; another one is for the negative self-test only.
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
	echo "usage: verify-offline.sh <binary> <folder> [profile]" >&2
	exit 2
fi
binary=$1
profile=${3:-scripts/offline.sb}
if [ ! -d "$2" ]; then
	echo "verify-offline.sh: $2 is not a folder" >&2
	exit 2
fi
# Absolute, because ABRI_STATE_DIR must be.
folder=$(CDPATH='' cd -- "$2" && pwd -P)
home="$folder/user"
if [ ! -x "$binary" ] || [ ! -d "$home/.claude" ]; then
	echo "verify-offline.sh: $binary must be the abri binary and $folder a generated fixture folder" >&2
	exit 2
fi
if [ ! -f "$profile" ] || [ -L "$profile" ]; then
	echo "verify-offline.sh: the profile $profile must be a regular file" >&2
	exit 2
fi
# Absolute, because the probes run inside the output folder.
profile=$(CDPATH='' cd -- "$(dirname -- "$profile")" && pwd -P)/$(basename -- "$profile")
if [ ! -x /usr/bin/jq ]; then
	echo "verify-offline.sh: /usr/bin/jq is missing, so the reports cannot be compared" >&2
	exit 1
fi
# The only folder the sandboxed scan writes to; the profile's OUT. It is never reused.
out=$(mktemp -d "$folder/sandboxed.XXXXXX")

# 1. Probes, one operation each. A probe counts only when the same command succeeds without the
# sandbox (the control) and is killed under the profile (137, 128 + SIGKILL), so the kill is that
# one operation's. A profile that only denies (the call fails and the program goes on) does not pass.
# The socket probes use short names inside OUT, because a socket path holds at most 104 bytes.
listeners=''
# shellcheck disable=SC2086 # one process id per word
trap 'kill $listeners 2>/dev/null || :' EXIT
cd "$out"
exit_of() {
	probed=0
	{ "$@" </dev/null >/dev/null 2>&1; } 2>/dev/null || probed=$?
	printf '%s\n' "$probed"
}
boxed() { sandbox-exec -D "OUT=$out" -f "$profile" "$@"; }
require() { # <operation> <control exit> <sandboxed exit>
	if [ "$2" -ne 0 ] || [ "$3" -ne 137 ]; then
		echo "verify-offline.sh: probe \"$1\": exit $2 without the sandbox (must be 0), $3 under it (must be 137, killed); the offline check cannot be trusted" >&2
		exit 1
	fi
	echo "probe: $1: succeeds without the sandbox, killed under it"
}
probe() { # <operation> <command...>
	operation=$1
	shift
	control=$(exit_of "$@")
	require "$operation" "$control" "$(exit_of boxed "$@")"
}
await() { # <command...>: retry for up to 5 seconds
	tries=0
	until "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		[ "$tries" -lt 50 ] || return 1
		sleep 0.1
	done
}

port=$((20000 + $$ % 20000))
/usr/bin/nc -lk 127.0.0.1 "$port" >/dev/null 2>&1 &
listeners="$listeners $!"
/usr/bin/nc -lkU s >/dev/null 2>&1 &
listeners="$listeners $!"
await /usr/bin/nc -z -w 1 127.0.0.1 "$port" || :
await test -S s || :
probe "IP connection" /usr/bin/nc -z -w 1 127.0.0.1 "$port"
probe "system socket connection" /usr/bin/nc -U -w 1 /private/var/run/mDNSResponder
probe "socket connection inside the output folder" /usr/bin/nc -U -w 1 s
probe "new process" /bin/sh -c '/usr/bin/true; /usr/bin/true'

# A listening nc does not return, so binding is judged by whether the socket appears.
/usr/bin/nc -lU c >/dev/null 2>&1 &
listener=$!
listeners="$listeners $listener"
control=0
await test -S c || control=1
kill "$listener" 2>/dev/null || :
{ wait "$listener"; } 2>/dev/null || :
sandbox-exec -D "OUT=$out" -f "$profile" /usr/bin/nc -lU b </dev/null >/dev/null 2>&1 &
listener=$!
listeners="$listeners $listener"
bound=0
# The group hides the shell's own "Killed" message.
{
	tries=0
	while [ ! -S b ] && kill -0 "$listener" && [ "$tries" -lt 50 ]; do
		tries=$((tries + 1))
		sleep 0.1
	done
	kill "$listener" || :
	wait "$listener" || bound=$?
} 2>/dev/null
require "socket bind inside the output folder" "$control" "$bound"
cd "$OLDPWD"

# 2. Scans: the same scan unrestricted and sandboxed, each with its own state directory.
scan_args() {
	set -- --config-dir "$home/.claude"
	for p in 1 2 3 4 5; do
		set -- "$@" --project "$home/projects/p$p"
	done
	printf '%s\n' "$@"
}
open_state="$folder/state-unrestricted"
boxed_state="$out/state"
open_exit=0
# Both scans run in a clean environment: only HOME, the state directory and a fixed PATH, so
# neither sees the maintainer's PATH or CLAUDE_CONFIG_DIR.
clean_env() { env -i HOME="$home" PATH=/usr/bin:/bin "$@"; }
# shellcheck disable=SC2046 # the arguments are fixture paths without spaces or wildcards
clean_env ABRI_STATE_DIR="$open_state" "$binary" scan --json "$folder/unrestricted.json" $(scan_args) >/dev/null || open_exit=$?
boxed_exit=0
# shellcheck disable=SC2046 # as above
clean_env ABRI_STATE_DIR="$boxed_state" sandbox-exec -D "OUT=$out" -f "$profile" "$binary" scan --json "$out/report.json" $(scan_args) >/dev/null || boxed_exit=$?
if [ "$boxed_exit" -eq 137 ]; then
	echo "verify-offline.sh: the sandbox killed the scan: it tried something the profile denies" >&2
	exit 1
fi
if [ "$open_exit" -ne 0 ] || [ "$boxed_exit" -ne 0 ]; then
	echo "verify-offline.sh: the scans exited $open_exit unrestricted and $boxed_exit sandboxed" >&2
	exit 1
fi

if [ -z "$(find "$boxed_state" -type f -name 'snapshot-*.json')" ]; then
	echo "verify-offline.sh: the sandboxed scan wrote no snapshot" >&2
	exit 1
fi

# 3. Compare: the reports must be equal once each one's own scan time is replaced.
normalise() {
	at=$(/usr/bin/jq -r '.scannedAt' "$1")
	/usr/bin/jq --arg at "$at" 'walk(if . == $at then "{scannedAt}" else . end)' "$1"
}
normalise "$folder/unrestricted.json" >"$folder/unrestricted.normal.json"
normalise "$out/report.json" >"$folder/sandboxed.normal.json"
if ! cmp -s "$folder/unrestricted.normal.json" "$folder/sandboxed.normal.json"; then
	echo "verify-offline.sh: the sandboxed report differs from the unrestricted one" >&2
	exit 1
fi
echo "offline: the scan was not killed; the two reports match (fixture: $folder)"

# 4. The other commands, and the scan with proxy, registry and index variables set: all survive.
expect() { # <wanted exit> <actual exit> <what>
	if [ "$2" -ne "$1" ]; then
		echo "verify-offline.sh: $3: exit $2, wanted $1" >&2
		exit 1
	fi
	echo "offline: $3"
}
sandboxed() { clean_env ABRI_STATE_DIR="$boxed_state" "$@"; }
box="sandbox-exec -D OUT=$out -f $profile"
# shellcheck disable=SC2046,SC2086 # fixture paths and the profile hold no spaces or wildcards
{
	code=0
	sandboxed $box "$binary" diff $(scan_args) >/dev/null 2>&1 || code=$?
	expect 0 "$code" "diff was not killed"
	code=0
	sandboxed $box "$binary" version >/dev/null || code=$?
	expect 0 "$code" "version was not killed"
	code=0
	sandboxed HTTP_PROXY=http://127.0.0.1:1 HTTPS_PROXY=http://127.0.0.1:1 npm_config_registry=https://registry.example/ PIP_INDEX_URL=https://index.example/ \
		$box "$binary" scan $(scan_args) >/dev/null || code=$?
	expect 0 "$code" "scan with proxy, registry and index variables was not killed"
}

# 5. --check-latest on a fixture with one made-up package name. Answered no, the scan survives.
# Answered yes, it prints the name and is killed when it connects, so the flag is the one thing
# that reaches the network.
latest_home=$(mktemp -d "$folder/latest.XXXXXX")
mkdir "$latest_home/.claude"
printf '{"mcpServers":{"a":{"command":"npx","args":["abri-offline-probe"]}}}\n' >"$latest_home/.claude.json"
check_latest() { # <answer>
	printf '%s\n' "$1" | env -i HOME="$latest_home" PATH=/usr/bin:/bin sandbox-exec -D "OUT=$out" -f "$profile" \
		"$binary" scan --no-snapshot --check-latest --config-dir "$latest_home/.claude" >/dev/null 2>"$out/latest-$1.txt"
}
code=0
{ check_latest n; } 2>/dev/null || code=$?
expect 0 "$code" "--check-latest answered no was not killed"
code=0
{ check_latest y; } 2>/dev/null || code=$?
expect 137 "$code" "--check-latest answered yes was killed"
if ! grep -q 'abri-offline-probe' "$out/latest-y.txt"; then
	echo "verify-offline.sh: the name was not shown before the connection" >&2
	exit 1
fi
