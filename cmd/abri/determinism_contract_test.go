package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"testing"
)

// scopeKey matches a snapshot scope key: a hash of the absolute homes and projects, so it differs
// with the temporary folder.
var (
	scopeKeyField  = regexp.MustCompile(`"scopeKey": "[0-9a-f]{16}"`)
	scopeKeyFolder = regexp.MustCompile(`snapshots/[0-9a-f]{16}/`)
)

// suiteManifest is every output the three suites assert on, one line per output with its length
// and digest, in a fixed order. The bytes themselves are not kept: two runs of them are several
// hundred megabytes under the race detector. The temporary folders of each run, and the scope keys made from them, are
// replaced by placeholders, because they are the only thing that differs between two runs by
// design.
func suiteManifest(t *testing.T) []string {
	t.Helper()
	var lines []string
	add := func(name string, data []byte, folders ...string) {
		for i, f := range folders {
			data = bytes.ReplaceAll(data, []byte(f), []byte(fmt.Sprintf("{folder%d}", i)))
		}
		data = scopeKeyField.ReplaceAll(data, []byte(`"scopeKey": "{scope}"`))
		data = scopeKeyFolder.ReplaceAll(data, []byte("snapshots/{scope}/"))
		name = scopeKeyFolder.ReplaceAllString(name, "snapshots/{scope}/")
		lines = append(lines, fmt.Sprintf("%s: %d bytes, sha256 %x", name, len(data), sha256.Sum256(data)))
	}
	for _, r := range produceReference(t) {
		add("reference:"+r.fixture+":report", r.report, r.root)
		add("reference:"+r.fixture+":stderr", r.stderr, r.root)
		add("reference:"+r.fixture+":exit", []byte(fmt.Sprint(r.code)))
		for i, s := range r.snapshots {
			add(fmt.Sprintf("reference:%s:snapshot%d", r.fixture, i), s, r.root)
		}
	}
	for _, r := range produceCanaries(t, loadCanaries(t)) {
		for _, name := range namesOf(r) {
			add("canary:"+r.fixture+":"+name, r.surfaces[name], r.root, r.out)
		}
		for _, l := range slices.Sorted(maps.Keys(r.exits)) {
			add("canary:"+r.fixture+":exit:"+l, []byte(fmt.Sprint(r.exits[l])))
		}
	}
	bases, cells := produceHostile(t, loadHostile(t))
	for _, group := range []map[string]hostileRun{bases, cells} {
		for _, id := range slices.Sorted(maps.Keys(group)) {
			run := group[id]
			for _, name := range []string{"stdout", "stderr", "json", "html"} {
				add("hostile:"+id+":"+name, run.surfaces[name], run.root, run.outside, run.out)
			}
			add("hostile:"+id+":exit", []byte(fmt.Sprint(run.code)))
			for i, s := range run.snapshots {
				add(fmt.Sprintf("hostile:%s:snapshot%d", id, i), s, run.root, run.outside, run.out)
			}
		}
	}
	return lines
}

// TestNFR603Determinism (spec NFR-603): the reference, canary and hostile suites, run twice from
// scratch, produce the same bytes in every output they assert on.
func TestNFR603Determinism(t *testing.T) {
	first := suiteManifest(t)
	// The second run loads and compiles the pack for every scan, as the binary does, so a
	// difference between two loads shows here too.
	freshRules.Store(true)
	defer freshRules.Store(false)
	second := suiteManifest(t)
	if slices.Equal(first, second) {
		return
	}
	for i := range min(len(first), len(second)) {
		if first[i] != second[i] {
			t.Fatalf("the two runs differ first at:\n%s\n%s", first[i], second[i])
		}
	}
	t.Fatalf("the two runs list %d and %d outputs", len(first), len(second))
}
