package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
	"github.com/volodymyrdovhan/abri/internal/pkgconfig"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/registry"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// newRegistry builds the one client that connects anywhere. It is reached only from checkLatest,
// which runs only for `scan --check-latest`.
func newRegistry() app.Fetcher { return registry.New() }

// checkLatest is everything --check-latest adds to a scan: it reads the package manager
// configuration, shows the names that would be sent, asks, and only after a yes asks the
// registries. The scan is complete before it runs, so no answer can reach a fact, a finding or a
// snapshot.
func (d deps) checkLatest(outcome app.Outcome, home string, lookupEnv func(string) (string, bool), a access, stderr io.Writer) facts.LatestReport {
	named := func(variable string) string { v, _ := lookupEnv(variable); return v }
	home = safefs.OnDisk(home, a.observe)
	codexHomes := protect.Homes(protect.CodexDir, []string{home}, append(slices.Clone(d.codexHomes), named("CODEX_HOME")))
	antigravityHomes := protect.Homes(protect.AntigravityDir, []string{home}, d.antigravityHomes)
	credential, codex, antigravity := protect.Matcher(outcome.Sensitive, home), protect.Codex(codexHomes), protect.Antigravity(antigravityHomes)

	var variables []string
	for _, entry := range d.environ() {
		// Only the name of a variable is looked at.
		name, _, _ := strings.Cut(entry, "=")
		variables = append(variables, name)
	}
	holds := pkgconfig.Holds(pkgconfig.Request{
		OS: platform.OS(outcome.Scan.Platform.OS), Root: filepath.Clean(d.root), Home: home,
		Projects: outcome.Projects, Prefix: named("PREFIX"),
		Protected: func(p string) bool { return credential(p) || codex(p) || antigravity(p) },
		Observe:   a.observe, Opened: a.opened,
	})
	selection := latest.Select(outcome.Packages, variables, holds)
	if len(selection.Send) == 0 {
		_, _ = fmt.Fprintln(stderr, "abri: --check-latest: there is no package name to send, so nothing is asked.")
	}
	confirm := func() bool { return confirmSend(stderr, d.stdin, selection) }
	return app.CheckLatest(context.Background(), selection, confirm, d.newFetcher, d.now)
}

// confirmSend prints every host and every name that would be sent and reads one line. Only "y" or
// "yes" is a yes, and only when the whole list and the question were written.
func confirmSend(stderr io.Writer, stdin io.Reader, selection latest.Selection) bool {
	var b strings.Builder
	n := len(selection.Send)
	names := "names"
	if n == 1 {
		names = "name"
	}
	_, _ = fmt.Fprintf(&b, "abri: --check-latest would send %d package %s to these public registries:\n", n, names)
	for _, host := range selection.Hosts() {
		_, _ = fmt.Fprintf(&b, "  host  %s\n", host)
	}
	for _, p := range selection.Send {
		_, _ = fmt.Fprintf(&b, "  %-5s %s\n", p.Registry, report.Escape(p.Name))
	}
	b.WriteString("Only these names are sent. Each registry also sees your computer's IP address and the time of the request.\n")
	b.WriteString("Send them? [y/N] ")
	question := b.String()
	if written, err := io.WriteString(stderr, question); err != nil || written != len(question) {
		return false
	}
	answer, ok := readLine(stdin)
	if !ok {
		_, _ = fmt.Fprintln(stderr, "\nabri: no answer was read, so nothing was sent.")
		return false
	}
	// Not EqualFold, which also takes look-alike letters such as the long s.
	switch strings.TrimSpace(answer) {
	case "y", "Y", "yes", "Yes", "YES":
		return true
	}
	_, _ = fmt.Fprintln(stderr, "abri: not confirmed, so nothing was sent.")
	return false
}

// maxAnswer is more than any answer needs; a longer line is not a yes.
const maxAnswer = 64

// readLine reads up to the first end of line, a byte at a time so that nothing after it is taken.
// Input that ends first, or a longer line, is no answer.
func readLine(r io.Reader) (string, bool) {
	if r == nil {
		return "", false
	}
	var line []byte
	one := make([]byte, 1)
	for len(line) <= maxAnswer {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return string(line), true
			}
			line = append(line, one[0])
		}
		if err != nil {
			break
		}
	}
	return "", false
}
