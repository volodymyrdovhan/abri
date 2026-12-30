package linux

import (
	"regexp"
	"strings"
)

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
	versionPattern = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,3}$`)
)

// release reads ID and VERSION_ID from an os-release file and returns "ubuntu 24.04", the ID alone
// for a rolling distribution, or "unknown". Only plain values reach an output.
func release(data []byte) string {
	values := map[string]string{}
	for line := range strings.Lines(string(data)) {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			values[key] = strings.Trim(value, `"'`)
		}
	}
	id, version := values["ID"], values["VERSION_ID"]
	switch {
	case !idPattern.MatchString(id):
		return "unknown"
	case versionPattern.MatchString(version):
		return id + " " + version
	}
	return id
}
