// Package mcpversion builds the version record of one MCP server, the same for every agent. It
// reads what the launch command says and nothing else: no package store is opened and nothing is
// looked up, so the installed and the latest version are never known.
package mcpversion

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Component is the component name of a server's version record.
const Component = "mcp-server"

const (
	stateConfigured = "configured"
	stateUnknown    = "unknown"
	stateWithheld   = "withheld"
)

// Launch is what a server's launch command says about the program it starts.
type Launch struct {
	// Launcher is the package runner's name, such as "npx" or "pipx run".
	Launcher string
	// Result is the package runner's verdict on whether the reference can change: "" when no
	// runner was recognised, else yes, no or unknown.
	Result, Package string
	// Unreadable says why the entry itself could not be read; the launch is then not judged.
	Unreadable facts.Reason
}

// Record is the version record of the server a fact describes. Plugin is the plugin that brings
// the server, "" when it has none.
func Record(ctx facts.Context, server facts.Fact, plugin string, launch Launch) facts.Fact {
	name, _ := server.Attrs["name"].(string)
	state, reference, reason := judge(launch)
	installed := facts.ReasonStoreLayoutUnverified
	if launch.Result == "" {
		installed = facts.ReasonVersionNotRecorded
	}
	attrs := map[string]any{
		"component": Component, "name": name, "plugin": plugin, "version": reference,
		"source": "launch command", "conflict": false, "of": server.Subject,
		"state": state, "installed": stateUnknown, "installedReason": string(installed),
		"session": string(ctx.Session), "contentIdentity": string(facts.ContentIdentityNone),
	}
	evidence := facts.EvidenceUnknown
	if state == stateConfigured {
		attrs["ecosystem"] = reduce.Ecosystem(launch.Launcher)
		evidence = facts.EvidenceConfigured
	} else {
		attrs["reason"] = string(reason)
	}
	ev := server.Evidence
	ev.State, ev.Method, ev.Sources = evidence, facts.MethodFileParse, slices.Clone(server.Evidence.Sources)
	return facts.NewFact(facts.KindComponentVersion, ctx.ID, "version:server:"+server.Subject, attrs, ev)
}

func judge(l Launch) (state, reference string, reason facts.Reason) {
	switch {
	case l.Unreadable != "":
		return stateUnknown, "", l.Unreadable
	case l.Result == "":
		return stateUnknown, "", facts.ReasonVersionNotRecorded
	case l.Result == "yes":
		return stateUnknown, "", facts.ReasonVersionNotFixed
	case l.Result != "no" || l.Package == "" || l.Package == stateUnknown:
		return stateUnknown, "", facts.ReasonUnsupported
	case reduce.ProtectIdentity(l.Package) != l.Package || strings.Contains(l.Package, reduce.IdentityPlaceholder):
		// A digest or commit used as the version is withheld, never shown.
		return stateWithheld, "", facts.ReasonIdentityWithheld
	case strings.Contains(l.Package, "<"):
		// A masked word is not a version.
		return stateUnknown, "", facts.ReasonUnsupported
	}
	return stateConfigured, l.Package, ""
}
