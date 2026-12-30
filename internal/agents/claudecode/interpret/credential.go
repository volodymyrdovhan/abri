package interpret

import (
	"fmt"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// credentialEntries holds only names and structural forms in a fact, never values.
func credentialEntries(a []claudecode.EnvEntry, aKind string, b []claudecode.EnvEntry, bKind string, c []claudecode.EnvEntry, cKind string) []any {
	var out []any
	for _, group := range []struct {
		entries []claudecode.EnvEntry
		kind    string
	}{{a, aKind}, {b, bKind}, {c, cKind}} {
		for _, entry := range group.entries {
			if entry.CredentialNamed {
				key := entry.Key
				if key == "" {
					key = group.kind + "." + entry.Name
				}
				out = append(out, map[string]any{"name": entry.Name, "form": entry.Form, "in": group.kind, "key": key})
			}
		}
	}
	return out
}

func (in interpreter) credentialFact(ctx facts.Context, source, key string, e claudecode.EnvEntry, index int, parent string) facts.Fact {
	result := "unknown"
	switch e.Form {
	case claudecode.FormLiteral, claudecode.FormReferenceDefault, claudecode.FormTemplatedDefault:
		result = "yes"
	case claudecode.FormEmpty, claudecode.FormReference, claudecode.FormTemplatedReference:
		result = "no"
	}
	location := key + "." + e.Name
	if e.Key != "" {
		location = e.Key
	}
	attrs := map[string]any{"name": e.Name, "form": e.Form, "result": result, "source": in.display(source), "key": location, "in": parent}
	state := facts.EvidenceConfigured
	if result == "unknown" {
		state = facts.EvidenceUnknown
		attrs["reason"] = string(facts.ReasonMalformed)
	}
	ev := facts.Evidence{State: state, Sources: []facts.SourceRef{{Source: source, Key: location, Decides: true}}, Method: facts.MethodFileParse, CollectedAt: in.opt.Now, Limitations: []string{"Only the name and value form were assessed; the value was discarded."}}
	return facts.NewFact(facts.KindCredentialLiteral, ctx.ID, fmt.Sprintf("%s:%s:%s:%d", source, parent, e.Name, index), attrs, ev)
}

func (in interpreter) extensionCredentialFacts(ctx facts.Context, fs []facts.Fact) []facts.Fact {
	var out []facts.Fact
	for _, f := range fs {
		entries, _ := f.Attrs["credentialEntries"].([]any)
		var source string
		for _, ref := range f.Evidence.Sources {
			if in.display(ref.Source) == f.Attrs["source"] {
				source = ref.Source
				break
			}
		}
		if source == "" {
			continue
		}
		for i, item := range entries {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := entry["name"].(string)
			form, _ := entry["form"].(string)
			kind, _ := entry["in"].(string)
			relative, _ := entry["key"].(string)
			base, _ := f.Attrs["credentialBase"].(string)
			out = append(out, in.credentialFact(ctx, source, kind, claudecode.EnvEntry{Name: name, Form: form, CredentialNamed: true, Key: base + "." + relative}, i, f.Subject))
		}
	}
	return out
}
