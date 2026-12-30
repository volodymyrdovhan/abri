package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// forbiddenPackages must never be linked into the abri binary (NFR-001, research R19).
var forbiddenPackages = []string{"os/exec", "plugin", "os/signal", "syscall/js"}

// networkPackages are linked for `scan --check-latest` alone and reached through one package (ADR
// 0021). net/url and net/netip only parse text and are not among them.
var networkPackages = []string{"net", "net/http", "net/rpc", "net/smtp", "crypto/tls"}

const (
	module    = "github.com/volodymyrdovhan/abri"
	theDoor   = module + "/internal/registry"
	theCaller = module + "/cmd/abri"
)

type listed struct {
	ImportPath string
	Imports    []string
	Standard   bool
}

// packageGraph lists the packages linked into the main package at path, with their imports.
func packageGraph(t *testing.T, path, goos, goarch string) map[string]listed {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-json=ImportPath,Imports,Standard", path)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps %s (%s/%s): %v", path, goos, goarch, err)
	}
	graph := map[string]listed{}
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var p listed
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		graph[p.ImportPath] = p
	}
	return graph
}

// doorViolations are the ways the binary rooted at root could reach the network other than through
// theDoor called by theCaller.
func doorViolations(root string, graph map[string]listed) []string {
	var out []string
	for path, p := range graph {
		for _, imported := range p.Imports {
			if !p.Standard && path != theDoor && slices.Contains(networkPackages, imported) {
				out = append(out, path+" imports "+imported)
			}
			if imported == theDoor && path != theCaller {
				out = append(out, path+" imports the networking package")
			}
		}
	}
	// With the door shut, nothing that networks may be reachable at all.
	seen := map[string]bool{theDoor: true}
	for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
		path := queue[0]
		if seen[path] {
			continue
		}
		seen[path] = true
		if slices.Contains(networkPackages, path) {
			out = append(out, path+" is reachable without the networking package")
		}
		queue = append(queue, graph[path].Imports...)
	}
	slices.Sort(out)
	return out
}

func TestNetworkStaysBehindOneDoor(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go binary on PATH (test-darwin host run); the container and CI run this test")
	}
	for _, target := range [][2]string{{"darwin", "arm64"}, {"darwin", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}} {
		t.Run(target[0]+"/"+target[1], func(t *testing.T) {
			graph := packageGraph(t, theCaller, target[0], target[1])
			if _, ok := graph["net/http"]; !ok {
				t.Fatal("the graph holds no net/http, so the check would prove nothing")
			}
			if got := doorViolations(theCaller, graph); len(got) > 0 {
				t.Fatalf("the binary can reach the network elsewhere: %v", got)
			}
		})
	}
	plants := map[string]string{
		"plant-net":      module + "/cmd/abri/testdata/plant-net imports net/http",
		"plant-registry": module + "/cmd/abri/testdata/plant-registry imports the networking package",
		"plant-bypass":   "net is reachable without the networking package",
	}
	for dir, want := range plants {
		t.Run("the check catches "+dir, func(t *testing.T) {
			path := theCaller + "/testdata/" + dir
			if got := doorViolations(path, packageGraph(t, path, "darwin", "arm64")); !slices.Contains(got, want) {
				t.Fatalf("planted violation not reported; found %v", got)
			}
		})
	}
}

// listDeps lists the packages linked into the main package at path for one target.
func listDeps(t *testing.T, path, goos, goarch string) []string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", path)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps %s (%s/%s): %v", path, goos, goarch, err)
	}
	return strings.Fields(string(out))
}

func forbiddenIn(list []string) []string {
	var hits []string
	for _, p := range forbiddenPackages {
		if slices.Contains(list, p) {
			hits = append(hits, p)
		}
	}
	return hits
}

func TestBinaryDependencies(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go binary on PATH (test-darwin host run); the container and CI run this test")
	}
	const binary = "github.com/volodymyrdovhan/abri/cmd/abri"
	targets := [][2]string{{"darwin", "arm64"}, {"darwin", "amd64"}, {"linux", "amd64"}, {"linux", "arm64"}}
	for _, target := range targets {
		t.Run(target[0]+"/"+target[1], func(t *testing.T) {
			if hits := forbiddenIn(listDeps(t, binary, target[0], target[1])); len(hits) > 0 {
				t.Fatalf("the abri binary links %v", hits)
			}
		})
	}

	plants := map[string]string{"plant-exec": "os/exec"}
	for dir, want := range plants {
		t.Run("the check catches "+want, func(t *testing.T) {
			if hits := forbiddenIn(listDeps(t, binary+"/testdata/"+dir, "darwin", "arm64")); !slices.Contains(hits, want) {
				t.Fatalf("planted %s not reported; found %v", want, hits)
			}
		})
	}
}
