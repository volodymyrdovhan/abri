#!/bin/sh
# Decide whether a tag may be released (spec FR-702, SC-701).
#
#   release-check.sh TAG TAG_COMMIT MAIN_COMMIT
#
# The tag must be v<major>.<minor>.<patch>, optionally with -rc.<n>, and its commit must be the
# current tip of main. It prints version, stamp (the version and the first 12 characters of the
# commit, as `abri version` shows them) and prerelease as key=value lines, for $GITHUB_OUTPUT.
# Nothing is read from the environment and the tag reaches no shell: it is only compared.
set -eu

if [ "$#" -ne 3 ]; then
	echo "usage: release-check.sh TAG TAG_COMMIT MAIN_COMMIT" >&2
	exit 2
fi
tag=$1
tag_commit=$2
main_commit=$3

if ! printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$'; then
	echo "release-check: the tag is not v<major>.<minor>.<patch> or v<major>.<minor>.<patch>-rc.<n>" >&2
	exit 1
fi
if ! printf '%s\n' "$tag_commit" | grep -Eq '^[0-9a-f]{40}$' || ! printf '%s\n' "$main_commit" | grep -Eq '^[0-9a-f]{40}$'; then
	echo "release-check: a commit ID is not 40 lower-case hexadecimal characters" >&2
	exit 1
fi
if [ "$tag_commit" != "$main_commit" ]; then
	echo "release-check: the tag is on $tag_commit, which is not the tip of main ($main_commit)" >&2
	exit 1
fi

version=${tag#v}
prerelease=false
case "$tag" in *-rc.*) prerelease=true ;; esac
printf 'version=%s\nstamp=%s+%s\nprerelease=%s\n' "$version" "$version" "$(printf '%s' "$tag_commit" | cut -c1-12)" "$prerelease"
