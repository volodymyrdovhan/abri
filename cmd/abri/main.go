// Command abri (AI Blast Radius Inspector) shows what the AI agents on this computer can do,
// what changed, and why it matters.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// version is stamped at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit statuses (FR-041).
const (
	exitOK      = 0
	exitFailed  = 1
	exitUsage   = 2
	exitPartial = 3
)

const usage = `usage: abri scan [--project DIR]... [--config-dir DIR]... [--codex-home DIR]... [--antigravity-home DIR]... [--versions] [--json PATH|-] [--html PATH]
                  [--no-snapshot] [--check-latest] [--debug]
       abri diff [--project DIR]... [--config-dir DIR]... [--codex-home DIR]... [--antigravity-home DIR]...
                  [--json PATH|-] [--html PATH] [--debug]
       abri version
`

func main() {
	os.Exit(run(os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr, hostDeps()))
}

func hostDeps() deps {
	stat, err := os.Stdout.Stat()
	return deps{
		goos:       runtime.GOOS,
		root:       "/",
		home:       os.UserHomeDir,
		getwd:      os.Getwd,
		now:        time.Now,
		rules:      rulefiles.Files,
		isTerminal: err == nil && stat.Mode()&os.ModeCharDevice != 0,
		stdin:      os.Stdin,
		environ:    os.Environ,
		newFetcher: newRegistry,
	}
}

func run(args []string, lookupEnv func(string) (string, bool), stdout, stderr io.Writer, d deps) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "version":
		if len(args) != 1 {
			_, _ = io.WriteString(stderr, usage)
			return exitUsage
		}
		if _, err := fmt.Fprintf(stdout, "abri %s\n", version); err != nil {
			return exitFailed
		}
		return exitOK
	case "scan":
		return scan(args[1:], lookupEnv, stdout, stderr, d)
	case "diff":
		return diff(args[1:], lookupEnv, stdout, stderr, d)
	default:
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
}
