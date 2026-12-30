#!/bin/sh
# Proves the lint guards fail when they should (V0.1-1 SC-104, V0.1-4 FR-405): copies the
# checkout to a temporary directory, plants an os/exec import in a domain package, a
# syscall.ForkExec call in cmd/abri, an html/template unsafe type conversion and a text/template
# import in internal/report, a write-capable os.Root open in internal/safefs, an os.WriteFile call
# in internal/report, and an os.Root Mkdir, Link and Remove call in internal/report (V0.1-5
# FR-519), an agent import and a report import in internal/snapshot, and a syscall.ForkExec call in a
# file that builds on macOS only, a net/http import and a crypto/tls import outside
# internal/registry and an import of internal/registry outside cmd/abri, runs scripts/lint.sh (the check of `make lint`) there, and
# passes only when lint reports each plant with the linter that owns it. Runs in the dev
# container.
set -eu

# The container is removed after the run (docker compose run --rm), so the copy needs no clean-up.
work=$(mktemp -d)

tar --exclude=./bin --exclude=./coverage --exclude=./.git --exclude=./ai-system \
	--exclude=./.ai-system -cf - . | tar -xf - -C "$work"

# Each plant breaks only the guard under test: golangci-lint reports one issue per line, so a
# second linter firing on the same line would hide the one this script checks.
cat >"$work/internal/facts/zz_plant_exec.go" <<'PLANT'
package facts

import _ "os/exec" // plant for lint-guards: depguard must refuse this import
PLANT

cat >"$work/cmd/abri/zz_plant_fork.go" <<'PLANT'
package main

import "syscall"

var _ = func() error {
	_, err := syscall.ForkExec("/bin/true", nil, nil)
	return err
}
PLANT

cat >"$work/internal/safefs/zz_plant_darwin.go" <<'PLANT'
package safefs

import "syscall"

var _ = func() error {
	_, err := syscall.ForkExec("/bin/true", nil, nil)
	return err
}
PLANT

cat >"$work/internal/report/zz_plant_unsafe.go" <<'PLANT'
package report

import "html/template"

var _ = template.HTML("<b>plant</b>")
PLANT

cat >"$work/internal/report/zz_plant_text.go" <<'PLANT'
package report

import _ "text/template" // plant for lint-guards: depguard must refuse this import
PLANT

cat >"$work/internal/safefs/zz_plant_write.go" <<'PLANT'
package safefs

import "os"

var _ = func(root *os.Root) error {
	f, err := root.OpenFile("plant", os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
PLANT

cat >"$work/internal/report/zz_plant_write.go" <<'PLANT'
package report

import "os"

var _ = func() error {
	return os.WriteFile("plant", nil, 0o600)
}
PLANT

for call in Mkdir:'"plant", 0o700' Link:'"plant", "plant2"' Remove:'"plant"'; do
	name=${call%%:*}
	args=${call#*:}
	lower=$(printf '%s' "$name" | tr 'A-Z' 'a-z')
	cat >"$work/internal/report/zz_plant_$lower.go" <<PLANT
package report

import "os"

var _ = func(root *os.Root) error {
	return root.$name($args)
}
PLANT
done

cat >"$work/internal/snapshot/zz_plant_agent.go" <<'PLANT'
package snapshot

import _ "github.com/volodymyrdovhan/abri/internal/agents/claudecode" // plant for lint-guards: depguard must refuse this import
PLANT

cat >"$work/internal/snapshot/zz_plant_report.go" <<'PLANT'
package snapshot

import _ "github.com/volodymyrdovhan/abri/internal/report" // plant for lint-guards: depguard must refuse this import
PLANT

# The one door to the network (ADR 0021): a networking import outside internal/registry, and an
# import of internal/registry outside cmd/abri.
cat >"$work/internal/facts/zz_plant_net.go" <<'PLANT'
package facts

import _ "net/http" // plant for lint-guards: depguard must refuse this import
PLANT

cat >"$work/internal/app/zz_plant_tls.go" <<'PLANT'
package app

import _ "crypto/tls" // plant for lint-guards: depguard must refuse this import
PLANT

cat >"$work/internal/report/zz_plant_registry.go" <<'PLANT'
package report

import _ "github.com/volodymyrdovhan/abri/internal/registry" // plant for lint-guards: depguard must refuse this import
PLANT

if (cd "$work" && sh scripts/lint.sh ./... >"$work/lint.out" 2>&1); then
	echo "lint-guards: golangci-lint passed with planted violations" >&2
	exit 1
fi

status=0
grep -q 'zz_plant_exec.go.*depguard' "$work/lint.out" || {
	echo "lint-guards: depguard did not report the planted os/exec import" >&2
	status=1
}
grep -q 'zz_plant_fork.go.*forbidigo' "$work/lint.out" || {
	echo "lint-guards: forbidigo did not report the planted syscall.ForkExec call" >&2
	status=1
}
grep -q 'zz_plant_darwin.go.*forbidigo' "$work/lint.out" || {
	echo "lint-guards: lint did not check the file planted for macOS only" >&2
	status=1
}
grep -q 'zz_plant_unsafe.go.*forbidigo' "$work/lint.out" || {
	echo "lint-guards: forbidigo did not report the planted template.HTML conversion" >&2
	status=1
}
grep -q 'zz_plant_text.go.*depguard' "$work/lint.out" || {
	echo "lint-guards: depguard did not report the planted text/template import" >&2
	status=1
}
grep -q 'internal/safefs/zz_plant_write.go.*forbidigo' "$work/lint.out" || {
	echo "lint-guards: forbidigo did not report the write-capable open planted in internal/safefs" >&2
	status=1
}
grep -q 'internal/report/zz_plant_write.go.*forbidigo' "$work/lint.out" || {
	echo "lint-guards: forbidigo did not report the os.WriteFile planted in internal/report" >&2
	status=1
}
for name in mkdir link remove; do
	grep -q "internal/report/zz_plant_$name.go.*forbidigo" "$work/lint.out" || {
		echo "lint-guards: forbidigo did not report the os.Root $name call planted outside internal/reportfile" >&2
		status=1
	}
done
grep -q 'internal/snapshot/zz_plant_agent.go.*depguard' "$work/lint.out" || {
	echo "lint-guards: depguard did not report the agent import planted in internal/snapshot" >&2
	status=1
}
grep -q 'internal/snapshot/zz_plant_report.go.*depguard' "$work/lint.out" || {
	echo "lint-guards: depguard did not report the report import planted in internal/snapshot" >&2
	status=1
}
for plant in facts/zz_plant_net.go app/zz_plant_tls.go report/zz_plant_registry.go; do
	grep -q "internal/$plant.*depguard" "$work/lint.out" || {
		echo "lint-guards: depguard did not report the networking plant $plant" >&2
		status=1
	}
done
if [ "$status" -ne 0 ]; then
	cat "$work/lint.out" >&2
	exit "$status"
fi
echo "lint-guards: all planted violations were reported"
